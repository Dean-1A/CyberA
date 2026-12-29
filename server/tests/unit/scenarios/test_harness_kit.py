"""Unit tests for P2-C2: Project Harness Kit."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import (
    Column,
    Integer,
    MetaData,
    Table,
    UniqueConstraint,
    create_engine,
    insert,
    select,
)

from cyber_agent.core.errors import (
    DomainError,
    InvalidInput,
    ResourceMissing,
    StateConflict,
)
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import harness_kit

PROJECT_A = "proj_" + "a" * 32
PROJECT_B = "proj_" + "b" * 32

VALID_SIGNING_SCRIPT_V1 = """
import hashlib
import hmac

def sign_request(req):
    body = req.get("body") or ""
    sig = hmac.new(b"demo-algo-key", body.encode("utf-8"), hashlib.sha256).hexdigest()
    headers = dict(req.get("headers") or {})
    headers["X-Signature"] = sig
    headers["X-Harness-Version"] = "v1"
    req["headers"] = headers
    return req
""".strip()

VALID_SIGNING_SCRIPT_V2 = """
import hashlib
import hmac

def sign_request(req):
    body = req.get("body") or ""
    sig = hmac.new(b"demo-algo-key-v2", body.encode("utf-8"), hashlib.sha256).hexdigest()
    headers = dict(req.get("headers") or {})
    headers["X-Signature"] = sig
    headers["X-Harness-Version"] = "v2"
    req["headers"] = headers
    return req
""".strip()

NOOP_SIGNING_SCRIPT = """
def sign_request(req):
    return req
""".strip()

SYNTAX_ERROR_SCRIPT = "def sign_request(req:\n    return req\n"

CODEC_SCRIPT = """
import base64

def encode_request(req):
    raw = (req.get("body") or "").encode("utf-8")
    req["body"] = base64.b64encode(raw).decode("ascii")
    headers = dict(req.get("headers") or {})
    headers["X-Encoded"] = "base64"
    req["headers"] = headers
    return req
""".strip()

HELPER_SCRIPT = """
def canonical_query(params):
    return "&".join(f"{k}={v}" for k, v in sorted(params.items()))
""".strip()


@pytest.fixture
def db_engine():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False})
    metadata = MetaData()
    for source in (t.investigation_projects, t.investigation_harnesses):
        columns = []
        for column in source.c:
            kind = Integer() if column.name == "pk_id" else column.type.as_generic()
            if hasattr(kind, "collation"):
                kind.collation = None
            columns.append(
                Column(column.name, kind, primary_key=column.primary_key, nullable=True)
            )
        constraints = [
            UniqueConstraint(*(col.name for col in c.columns), name=c.name)
            for c in source.constraints
            if isinstance(c, UniqueConstraint)
        ]
        Table(source.name, metadata, *columns, *constraints)
    metadata.create_all(engine)
    with engine.begin() as conn:
        for pid in (PROJECT_A, PROJECT_B):
            conn.execute(
                insert(t.investigation_projects).values(
                    project_id=pid,
                    capability_flags_json=None,
                )
            )
    return engine


def test_register_version_increment_and_storage_permissions(db_engine, tmp_path):
    with db_engine.begin() as conn:
        v1 = harness_kit.register_harness(
            conn,
            PROJECT_A,
            name="api_signer",
            harness_kind="signing",
            script_content=VALID_SIGNING_SCRIPT_V1,
            source_fact_id="f001",
            metadata={"algorithm": "HMAC-SHA256", "signature_header": "X-Signature"},
            data_dir=tmp_path,
        )
        v2 = harness_kit.register_harness(
            conn,
            PROJECT_A,
            name="api_signer",
            harness_kind="signing",
            script_content=VALID_SIGNING_SCRIPT_V2,
            source_fact_id="f002",
            metadata={"algorithm": "HMAC-SHA256-v2"},
            data_dir=tmp_path,
        )
        other = harness_kit.register_harness(
            conn,
            PROJECT_A,
            name="body_codec",
            harness_kind="codec",
            script_content=CODEC_SCRIPT,
            filename="codec.py",
            data_dir=tmp_path,
        )

    assert v1["version"] == 1
    assert v2["version"] == 2
    assert other["version"] == 1
    assert v1["self_test_status"] == "passed"
    assert v2["self_test_status"] == "passed"
    assert other["self_test_status"] == "passed"

    p1 = tmp_path / "harnesses" / PROJECT_A / "api_signer" / "v1" / "harness.py"
    p2 = tmp_path / "harnesses" / PROJECT_A / "api_signer" / "v2" / "harness.py"
    assert p1.is_file()
    assert p2.is_file()
    assert stat.S_IMODE(p1.stat().st_mode) == 0o600
    assert v1["script_sha256"] == hashlib.sha256(VALID_SIGNING_SCRIPT_V1.encode()).hexdigest()

    # list_harnesses returns latest active version per name.
    with db_engine.connect() as conn:
        active = harness_kit.list_harnesses(conn, PROJECT_A)
        assert [h["name"] for h in active] == ["api_signer", "body_codec"]
        by_name = {h["name"]: h for h in active}
        assert by_name["api_signer"]["version"] == 2
        assert by_name["body_codec"]["version"] == 1

        signing_only = harness_kit.list_harnesses(
            conn, PROJECT_A, harness_kind="signing"
        )
        assert [h["name"] for h in signing_only] == ["api_signer"]


def test_self_test_pass_vs_fail_gating_preserves_last_good_version(db_engine, tmp_path):
    # v1 passes callback reproducing 200 OK; v2 fails callback returning 401.
    def pass_checker(transformed_req):
        assert "X-Signature" in transformed_req["headers"]
        return {"status_code": 200, "matched": True}

    def fail_checker(_transformed_req):
        return {"status_code": 401, "reason": "invalid signature"}

    with db_engine.begin() as conn:
        v1 = harness_kit.register_harness(
            conn,
            PROJECT_A,
            name="order_signer",
            harness_kind="signing",
            script_content=VALID_SIGNING_SCRIPT_V1,
            self_test_fn=pass_checker,
            data_dir=tmp_path,
        )
        v2_failed = harness_kit.register_harness(
            conn,
            PROJECT_A,
            name="order_signer",
            harness_kind="signing",
            script_content=VALID_SIGNING_SCRIPT_V2,
            self_test_fn=fail_checker,
            data_dir=tmp_path,
        )
        noop_failed = harness_kit.register_harness(
            conn,
            PROJECT_A,
            name="noop_signer",
            harness_kind="signing",
            script_content=NOOP_SIGNING_SCRIPT,
            data_dir=tmp_path,
        )
        syntax_failed = harness_kit.register_harness(
            conn,
            PROJECT_A,
            name="broken_signer",
            harness_kind="signing",
            script_content=SYNTAX_ERROR_SCRIPT,
            data_dir=tmp_path,
        )
        helper_ok = harness_kit.register_harness(
            conn,
            PROJECT_A,
            name="query_helper",
            harness_kind="helper",
            script_content=HELPER_SCRIPT,
            data_dir=tmp_path,
        )

    assert v1["self_test_status"] == "passed"
    assert v2_failed["self_test_status"] == "failed"
    assert noop_failed["self_test_status"] == "failed"
    assert syntax_failed["self_test_status"] == "failed"
    assert helper_ok["self_test_status"] == "passed"

    with db_engine.connect() as conn:
        # only_passed=True excludes failed harnesses AND keeps v1 active for order_signer!
        active = harness_kit.list_harnesses(conn, PROJECT_A, only_passed=True)
        by_name = {h["name"]: h for h in active}
        assert set(by_name) == {"order_signer", "query_helper"}
        assert by_name["order_signer"]["version"] == 1

        # only_passed=False shows latest version including failed ones.
        all_latest = harness_kit.list_harnesses(conn, PROJECT_A, only_passed=False)
        all_by_name = {h["name"]: h for h in all_latest}
        assert all_by_name["order_signer"]["version"] == 2
        assert all_by_name["order_signer"]["self_test_status"] == "failed"
        assert all_by_name["noop_signer"]["self_test_status"] == "failed"
        assert all_by_name["broken_signer"]["self_test_status"] == "failed"

        # Applying a failed harness spec must raise StateConflict (DomainError).
        loaded_failed = harness_kit.load_harness_script(
            conn, PROJECT_A, "order_signer", version=2, data_dir=tmp_path
        )
        with pytest.raises(StateConflict):
            harness_kit.apply_signing_harness(
                loaded_failed,
                {"method": "POST", "url": "https://app.test/api", "headers": {}, "body": "{}"},
            )


def test_sha256_tamper_and_missing_file_detection(db_engine, tmp_path):
    with db_engine.begin() as conn:
        reg = harness_kit.register_harness(
            conn,
            PROJECT_A,
            name="integrity_signer",
            harness_kind="signing",
            script_content=VALID_SIGNING_SCRIPT_V1,
            data_dir=tmp_path,
        )

    script_file = Path(reg["absolute_path"])
    # Tamper with file contents on disk -> must raise DomainError / StateConflict.
    script_file.write_text(VALID_SIGNING_SCRIPT_V1 + "\n# tampered\n", encoding="utf-8")
    with db_engine.connect() as conn:
        with pytest.raises(DomainError) as exc_info:
            harness_kit.load_harness_script(
                conn, PROJECT_A, "integrity_signer", data_dir=tmp_path
            )
        assert isinstance(exc_info.value, StateConflict)
        assert "sha256" in str(exc_info.value).lower()

    # Replace file with a symlink -> rejected.
    other_file = tmp_path / "outside.py"
    other_file.write_text(VALID_SIGNING_SCRIPT_V1, encoding="utf-8")
    script_file.unlink()
    os.symlink(other_file, script_file)
    with db_engine.connect() as conn:
        with pytest.raises(StateConflict):
            harness_kit.load_harness_script(
                conn, PROJECT_A, "integrity_signer", data_dir=tmp_path
            )

    # Delete file completely -> raises ResourceMissing (DomainError).
    script_file.unlink()
    with db_engine.connect() as conn:
        with pytest.raises(ResourceMissing):
            harness_kit.load_harness_script(
                conn, PROJECT_A, "integrity_signer", data_dir=tmp_path
            )

    # Non-existent harness name -> raises ResourceMissing.
    with db_engine.connect() as conn:
        with pytest.raises(ResourceMissing):
            harness_kit.load_harness_script(
                conn, PROJECT_A, "does_not_exist", data_dir=tmp_path
            )


def test_path_traversal_symlink_and_invalid_kind_rejection(db_engine, tmp_path):
    with db_engine.begin() as conn:
        with pytest.raises(InvalidInput):
            harness_kit.register_harness(
                conn,
                PROJECT_A,
                name="bad_kind",
                harness_kind="exploit",
                script_content=VALID_SIGNING_SCRIPT_V1,
                data_dir=tmp_path,
            )
        for bad_filename in ("../escape.py", "sub/harness.py", "..", ".hidden.py", "a\\b.py"):
            with pytest.raises(InvalidInput):
                harness_kit.register_harness(
                    conn,
                    PROJECT_A,
                    name="safe_name",
                    harness_kind="signing",
                    script_content=VALID_SIGNING_SCRIPT_V1,
                    filename=bad_filename,
                    data_dir=tmp_path,
                )
        for bad_name in ("../escape", "dir/name", "a..b", ""):
            with pytest.raises(InvalidInput):
                harness_kit.register_harness(
                    conn,
                    PROJECT_A,
                    name=bad_name,
                    harness_kind="signing",
                    script_content=VALID_SIGNING_SCRIPT_V1,
                    data_dir=tmp_path,
                )

    # Pre-planted symlink directory inside harnesses root must be rejected on register.
    planted_dir = tmp_path / "harnesses" / PROJECT_A
    planted_dir.mkdir(parents=True, exist_ok=True)
    outside = tmp_path / "outside_dir"
    outside.mkdir()
    os.symlink(outside, planted_dir / "symlink_harness")
    with db_engine.begin() as conn:
        with pytest.raises(InvalidInput):
            harness_kit.register_harness(
                conn,
                PROJECT_A,
                name="symlink_harness",
                harness_kind="signing",
                script_content=VALID_SIGNING_SCRIPT_V1,
                data_dir=tmp_path,
            )


def test_credential_scrubbing_in_metadata_and_self_test_json(db_engine, tmp_path):
    raw_cookie = "JSESSIONID=top-secret-session-value-999"
    raw_bearer = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYWRtaW4ifQ.signature1234567890"
    raw_password = "SuperSecretPassword!234"
    raw_apikey = "sk-live-secret-api-key-9999"

    def leaky_checker(_req):
        return {
            "status_code": 200,
            "cookie": raw_cookie,
            "Authorization": f"Bearer {raw_bearer}",
            "note": f"Used Bearer {raw_bearer} and Cookie: {raw_cookie}",
            "headers": {"Set-Cookie": raw_cookie, "X-Api-Key": raw_apikey},
        }

    with db_engine.begin() as conn:
        reg = harness_kit.register_harness(
            conn,
            PROJECT_A,
            name="scrubbed_signer",
            harness_kind="signing",
            script_content=VALID_SIGNING_SCRIPT_V1,
            metadata={
                "algorithm": "HMAC-SHA256",
                "cookie": raw_cookie,
                "authorization": f"Bearer {raw_bearer}",
                "account_password": raw_password,
                "x-api-key": raw_apikey,
                "nested": {"access_token": raw_bearer, "safe_info": "ok"},
            },
            self_test_fn=leaky_checker,
            data_dir=tmp_path,
        )

    assert reg["self_test_status"] == "passed"
    assert reg["metadata_json"]["algorithm"] == "HMAC-SHA256"
    assert reg["metadata_json"]["cookie"] == "<redacted>"
    assert reg["metadata_json"]["authorization"] == "<redacted>"
    assert reg["metadata_json"]["account_password"] == "<redacted>"
    assert reg["metadata_json"]["x-api-key"] == "<redacted>"
    assert reg["metadata_json"]["nested"]["access_token"] == "<redacted>"
    assert reg["metadata_json"]["nested"]["safe_info"] == "ok"

    # Verify persisted DB row contains ZERO raw credential strings.
    with db_engine.connect() as conn:
        row = conn.execute(
            select(t.investigation_harnesses).where(
                t.investigation_harnesses.c.id == reg["id"]
            )
        ).mappings().one()
    dumped = json.dumps(
        {"meta": row["metadata_json"], "self_test": row["self_test_json"]}
    )
    for secret in (raw_cookie, raw_bearer, raw_password, raw_apikey):
        assert secret not in dumped
    assert secret not in json.dumps(reg)


def test_downstream_reuse_without_re_reversing_and_non_mutation(db_engine, tmp_path):
    # Step 1 discovers signing logic and registers the harness once.
    with db_engine.begin() as conn:
        harness_kit.register_harness(
            conn,
            PROJECT_A,
            name="checkout_signer",
            harness_kind="signing",
            script_content=VALID_SIGNING_SCRIPT_V1,
            source_fact_id="f010",
            data_dir=tmp_path,
        )

    # Downstream Step 2 discovers active harnesses, loads verified script, and signs requests.
    with db_engine.connect() as conn:
        active = harness_kit.list_harnesses(conn, PROJECT_A, only_passed=True)
        assert len(active) == 1
        assert active[0]["name"] == "checkout_signer"
        loaded = harness_kit.load_harness_script(
            conn, PROJECT_A, active[0]["name"], data_dir=tmp_path, only_passed=True
        )

    original_req = {
        "method": "POST",
        "url": "https://shop.target.test/api/v1/checkout",
        "headers": {"Content-Type": "application/json"},
        "body": '{"item_id":42,"qty":1}',
    }
    signed = harness_kit.apply_signing_harness(loaded, original_req)
    # Original dict is never mutated.
    assert "X-Signature" not in original_req["headers"]
    assert signed["headers"]["X-Harness-Version"] == "v1"
    assert len(signed["headers"]["X-Signature"]) == 64

    # Deterministic: applying again to the same request produces identical signature.
    signed_again = harness_kit.apply_signing_harness(loaded, original_req)
    assert signed_again["headers"]["X-Signature"] == signed["headers"]["X-Signature"]

    # Also works directly with a raw Python callable.
    direct = harness_kit.apply_signing_harness(
        lambda r: {**r, "headers": {**r["headers"], "X-Custom": "1"}},
        original_req,
    )
    assert direct["headers"]["X-Custom"] == "1"


def test_live_tool_specs_handlers_and_capability_flag_rollback(db_engine, tmp_path):
    spec_names = {s["name"] for s in harness_kit.HARNESS_TOOL_SPECS}
    assert spec_names == {"register_project_harness", "list_project_harnesses"}
    for spec in harness_kit.HARNESS_TOOL_SPECS:
        assert spec["description"]
        assert spec["input_schema"]["type"] == "object"

    project_obj = SimpleNamespace(id=PROJECT_A)
    with db_engine.begin() as conn:
        reg = harness_kit.handle_harness_tool(
            conn,
            project_obj,
            "register_project_harness",
            {
                "name": "tool_signer",
                "harness_kind": "signing",
                "script_content": VALID_SIGNING_SCRIPT_V1,
                "source_fact_id": "f007",
                "metadata": {"cookie": "must-be-redacted", "owner": "step-1"},
            },
            data_dir=tmp_path,
        )
        assert reg["self_test_status"] == "passed"
        assert reg["metadata_json"]["cookie"] == "<redacted>"

        # Invocation object calling style.
        inv = SimpleNamespace(
            tool_name="list_project_harnesses",
            arguments={"only_passed": True, "harness_kind": "signing"},
        )
        listed = harness_kit.handle_harness_tool(conn, project_obj, inv, data_dir=tmp_path)
        assert listed["count"] == 1
        assert listed["harnesses"][0]["name"] == "tool_signer"

        # Unknown tool name returns None.
        assert harness_kit.handle_harness_tool(conn, project_obj, "other_tool", {}) is None

        # Invalid arguments raise InvalidInput (DomainError).
        with pytest.raises(InvalidInput):
            harness_kit.handle_harness_tool(
                conn,
                project_obj,
                "register_project_harness",
                {"name": "../bad", "harness_kind": "signing", "script_content": "x=1"},
                data_dir=tmp_path,
            )

    # Capability flag rollback disables new harness registration cleanly.
    with db_engine.begin() as conn:
        conn.execute(
            t.investigation_projects.update()
            .where(t.investigation_projects.c.project_id == PROJECT_A)
            .values(capability_flags_json={"harness_kit": False})
        )
        with pytest.raises(StateConflict):
            harness_kit.register_harness(
                conn,
                PROJECT_A,
                name="disabled_signer",
                harness_kind="signing",
                script_content=VALID_SIGNING_SCRIPT_V1,
                data_dir=tmp_path,
            )


def test_gateway_hook_exception_handling_and_project_isolation(db_engine, tmp_path):
    hook_script = """
def hook(req):
    headers = dict(req.get("headers") or {})
    headers["X-Gateway-Hook"] = "active"
    req["headers"] = headers
    return req
""".strip()

    def raising_checker(_req):
        raise RuntimeError("baseline gateway unreachable")

    with db_engine.begin() as conn:
        hook_reg = harness_kit.register_harness(
            conn,
            PROJECT_A,
            name="egress_hook",
            harness_kind="gateway_hook",
            script_content=hook_script,
            data_dir=tmp_path,
        )
        exc_reg = harness_kit.register_harness(
            conn,
            PROJECT_A,
            name="flaky_hook",
            harness_kind="gateway_hook",
            script_content=hook_script,
            self_test_fn=raising_checker,
            data_dir=tmp_path,
        )

    assert hook_reg["self_test_status"] == "passed"
    assert exc_reg["self_test_status"] == "failed"
    assert "baseline gateway unreachable" in exc_reg["self_test_json"]["error"]

    # Project B cannot see or load Project A's harnesses.
    with db_engine.connect() as conn:
        assert harness_kit.list_harnesses(conn, PROJECT_B) == []
        with pytest.raises(ResourceMissing):
            harness_kit.load_harness_script(conn, PROJECT_B, "egress_hook", data_dir=tmp_path)


def test_register_harness_ascii_nan_string_flags_and_rollback_safety(db_engine, tmp_path):
    # 1. Non-ASCII source_fact_id rejected cleanly
    with db_engine.begin() as conn:
        with pytest.raises(InvalidInput):
            harness_kit.register_harness(
                conn,
                PROJECT_A,
                name="ascii_check",
                harness_kind="signing",
                script_content=VALID_SIGNING_SCRIPT_V1,
                source_fact_id="事实001",
                data_dir=tmp_path,
            )

        # 2. NaN and Infinity floats in metadata rejected cleanly
        for bad_float in (float("nan"), float("inf"), float("-inf")):
            with pytest.raises(InvalidInput):
                harness_kit.register_harness(
                    conn,
                    PROJECT_A,
                    name="nan_check",
                    harness_kind="signing",
                    script_content=VALID_SIGNING_SCRIPT_V1,
                    metadata={"score": bad_float},
                    data_dir=tmp_path,
                )

    # 3. Rolled-back transaction cleans up newly written script file on disk
    with pytest.raises(RuntimeError, match="abort txn"):
        with db_engine.begin() as conn:
            reg = harness_kit.register_harness(
                conn,
                PROJECT_A,
                name="rollback_signer",
                harness_kind="signing",
                script_content=VALID_SIGNING_SCRIPT_V1,
                data_dir=tmp_path,
            )
            assert Path(reg["absolute_path"]).is_file()
            raise RuntimeError("abort txn")

    rolled_back_path = tmp_path / "harnesses" / PROJECT_A / "rollback_signer" / "v1" / "harness.py"
    assert not rolled_back_path.exists()

    # 4. Stringified capability_flags_json is parsed safely
    with db_engine.begin() as conn:
        conn.execute(
            t.investigation_projects.update()
            .where(t.investigation_projects.c.project_id == PROJECT_A)
            .values(capability_flags_json=json.dumps({"harness_kit": False}))
        )
        with pytest.raises(StateConflict):
            harness_kit.register_harness(
                conn,
                PROJECT_A,
                name="string_flag_signer",
                harness_kind="signing",
                script_content=VALID_SIGNING_SCRIPT_V1,
                data_dir=tmp_path,
            )

