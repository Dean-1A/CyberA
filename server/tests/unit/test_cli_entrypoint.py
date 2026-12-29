"""Unit tests for the unified `cyber-agent` CLI entrypoint and all subcommands."""

from __future__ import annotations

import io
import json
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from dispatcher_contracts.model_faults import (
    BindingFaultList,
    BindingFaultView,
    ModelFault,
)
from dispatcher_contracts.models import Approval, ApprovalStatus, RunEvent
from dispatcher_contracts.registry import (
    LlmLeaseList,
    LlmLeaseView,
    LlmRegistryStatus,
)

from cyber_agent import cli
from cyber_agent.cli_app.parser import build_parser, run_cli


class _Recorder:
    """In-memory MockTransport that records every HTTP request for assertions."""

    def __init__(self, handler):
        self.handler = handler
        self.requests: list[httpx.Request] = []

    def client(self, base_url: str = "http://127.0.0.1:8000") -> httpx.Client:
        def _dispatch(request: httpx.Request) -> httpx.Response:
            self.requests.append(request)
            return self.handler(request)

        return httpx.Client(
            base_url=base_url,
            transport=httpx.MockTransport(_dispatch),
            trust_env=False,
            follow_redirects=False,
        )


def _run(
    argv: list[str],
    *,
    recorder: _Recorder | None = None,
    base_url: str = "http://127.0.0.1:8000",
) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    http_client = recorder.client(base_url) if recorder is not None else None
    try:
        code = run_cli(
            argv,
            http_client=http_client,
            stdout=out,
            stderr=err,
            load_env=False,
        )
    finally:
        if http_client is not None:
            http_client.close()
    return code, out.getvalue(), err.getvalue()


def _sample_registry_status(
    *,
    version: int = 3,
    loaded_version: int | None = 3,
    ready: bool = True,
    admission_paused: bool = False,
    reason: str | None = None,
) -> dict[str, Any]:
    return LlmRegistryStatus(
        version=version,
        loaded_version=loaded_version,
        ready=ready,
        admission_paused=admission_paused,
        reason=reason,
    ).model_dump(mode="json")


def _sample_binding_fault_list() -> dict[str, Any]:
    now = datetime(2026, 4, 1, 12, 0, tzinfo=UTC)
    return BindingFaultList(
        bindings=[
            BindingFaultView(
                key_id="key-primary",
                model_id="claude-sonnet",
                binding_revision=2,
                credential_version=1,
                state_revision=7,
                state="quota_exhausted",
                fault=ModelFault(
                    kind="quota_exhausted",
                    source="model_request",
                    http_status=429,
                    upstream_code="rate_limit_exceeded",
                    message="TPM limit exceeded",
                    retry_after="60",
                ),
                run_id="p1/exec/1",
                attempt=1,
                created_at=now,
                updated_at=now,
            )
        ]
    ).model_dump(mode="json")


def _sample_lease_list() -> dict[str, Any]:
    now = datetime(2026, 4, 1, 12, 0, tzinfo=UTC)
    return LlmLeaseList(
        leases=[
            LlmLeaseView(
                run_id="p1/exec/9",
                attempt=2,
                key_id="key-primary",
                model_id="claude-sonnet",
                upstream_model="claude-sonnet-4",
                binding_revision=1,
                credential_version=1,
                state="running",
                lease_expires_at=now + timedelta(minutes=5),
                environment_id="env-1",
                created_at=now,
                released_at=None,
            )
        ]
    ).model_dump(mode="json")


def _sample_approval() -> dict[str, Any]:
    now = datetime(2026, 4, 1, 12, 0, tzinfo=UTC)
    return Approval(
        id="app-42",
        run_id="p1/exec/3",
        attempt=1,
        tool="bash",
        command="curl -X POST https://app.example.test/admin/reset",
        rationale="Verify CSRF protection on admin reset",
        audit_reason="State-modifying request to target",
        status=ApprovalStatus.PENDING,
        created_at=now,
        expires_at=now + timedelta(minutes=10),
    ).model_dump(mode="json")


def test_cli_help_uses_public_brand_and_keeps_installed_command():
    parser = build_parser()
    help_text = parser.format_help()
    assert parser.prog == "cyber-agent"
    assert "CyberA CLI" in help_text
    assert "Fact-Goal-Step" in help_text


# --- 1. Backwards-compatible `serve` ---


def test_serve_invokes_uvicorn_with_exact_legacy_flags(monkeypatch):
    calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    monkeypatch.setenv("CYBER_AGENT_DATABASE_URL", "mysql+pymysql://u:p@127.0.0.1/db")
    monkeypatch.setattr(cli.uvicorn, "run", lambda *a, **kw: calls.append((a, kw)))
    monkeypatch.setattr(cli, "load_dotenv", lambda *a, **kw: None)

    cli.main(["serve", "--host", "0.0.0.0", "--port", "9001"])
    assert calls == [
        (
            ("cyber_agent.app:app",),
            {"host": "0.0.0.0", "port": 9001, "workers": 1, "proxy_headers": False},
        )
    ]


def test_serve_requires_database_url(monkeypatch):
    monkeypatch.delenv("CYBER_AGENT_DATABASE_URL", raising=False)
    monkeypatch.setattr(cli, "load_dotenv", lambda *a, **kw: None)
    with pytest.raises(SystemExit) as exc:
        cli.main(["serve"])
    assert exc.value.code == 2


# --- 2. Security, Auth, Validation, Error Envelopes, Output Formats ---


def test_admin_refuses_non_loopback_plaintext_http(monkeypatch):
    monkeypatch.setenv("CYBER_AGENT_ADMIN_TOKEN", "secret-admin-tok")
    rec = _Recorder(lambda req: httpx.Response(200, json=_sample_registry_status()))
    code, _, err = _run(
        ["--url", "http://remote.example.com:8000", "model", "status"],
        recorder=rec,
        base_url="http://remote.example.com:8000",
    )
    assert code == 1
    assert "non-loopback HTTP" in err
    assert rec.requests == []


def test_admin_reads_custom_env_and_omits_origin_headers(monkeypatch):
    monkeypatch.setenv("MY_CUSTOM_ADMIN_TOK", "tok-12345")
    status_payload = _sample_registry_status()
    rec = _Recorder(lambda req: httpx.Response(200, json=status_payload))
    code, out, err = _run(
        ["--admin-token-env", "MY_CUSTOM_ADMIN_TOK", "--json", "model", "status"],
        recorder=rec,
    )
    assert code == 0, err
    assert len(rec.requests) == 1
    req = rec.requests[0]
    assert req.headers["authorization"] == "Bearer tok-12345"
    assert "origin" not in req.headers
    assert "sec-fetch-site" not in req.headers
    assert json.loads(out) == status_payload


def test_validation_rejects_bad_port_timeout_and_url_encodes_segments():
    # Invalid port -> exit 2 (UsageError, no traceback)
    code, _, err = _run(["--url", "http://127.0.0.1:99999", "project", "list"])
    assert code == 2
    assert "Invalid port" in err

    # Non-positive / NaN / inf timeout -> exit 2
    for bad_timeout in ("0", "-3", "nan", "inf"):
        code, _, err = _run(["--timeout", bad_timeout, "project", "list"])
        assert code == 2
        assert "finite positive" in err

    # URL-encoding dynamic path segments prevents traversal and query injection
    rec = _Recorder(lambda req: httpx.Response(200, json={"project": {"id": "p1"}}))
    code, _, err = _run(["project", "get", "../admin?x=1#frag"], recorder=rec)
    assert code == 0, err
    assert rec.requests[0].url.raw_path == b"/api/projects/..%2Fadmin%3Fx%3D1%23frag"

    rec_run = _Recorder(lambda req: httpx.Response(200, json={"run_id": "p1/exec/1"}))
    code, _, err = _run(["graph", "step", "input", "p1", "p1/exec/1"], recorder=rec_run)
    assert code == 0, err
    assert rec_run.requests[0].url.raw_path == b"/api/projects/p1/runs/p1%2Fexec%2F1/input"


def test_error_envelopes_and_mutually_exclusive_output_flags():
    # JSON + YAML together -> exit 2
    code, _, err = _run(["--json", "--yaml", "project", "list"])
    assert code == 2
    assert "mutually exclusive" in err

    # Server {"error": {"code", "message"}} envelope
    rec = _Recorder(
        lambda req: httpx.Response(
            409,
            json={"error": {"code": "solving_conflict", "message": "already busy"}},
        )
    )
    code, _, err = _run(["project", "finalize", "p1"], recorder=rec)
    assert code == 1
    assert "409" in err and "solving_conflict" in err and "already busy" in err

    # FastAPI {"detail": "..."} envelope
    rec2 = _Recorder(lambda req: httpx.Response(404, json={"detail": "project missing"}))
    code, _, err = _run(["project", "get", "p_missing"], recorder=rec2)
    assert code == 1
    assert "404" in err and "project missing" in err


# --- 3. Project commands (including multipart ZIP + policy pre-validation) ---


def test_project_create_validates_policy_dict_before_post(tmp_path):
    bad_policy = tmp_path / "bad_policy.yaml"
    bad_policy.write_text("- not-a-dict\n", encoding="utf-8")
    empty_policy = tmp_path / "empty_policy.yaml"
    empty_policy.write_text("", encoding="utf-8")

    rec = _Recorder(lambda req: httpx.Response(201, json={"id": "p_should_not_exist"}))
    for path in (bad_policy, empty_policy):
        code, _, err = _run(
            [
                "project",
                "create",
                "--title",
                "Demo",
                "--url",
                "https://target.example.test",
                "--policy",
                str(path),
            ],
            recorder=rec,
        )
        assert code == 2
        assert "JSON/YAML object" in err
    assert rec.requests == []


def test_project_create_with_material_zip_and_policy(tmp_path):
    zip_path = tmp_path / "materials.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("readme.txt", "hello")
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text(
        yaml.safe_dump({"token_budget_limit": 500000, "wall_clock_limit_seconds": 1800}),
        encoding="utf-8",
    )

    def _handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST" and req.url.path == "/api/projects/dast":
            return httpx.Response(
                201,
                json={"id": "p_new", "title": "Demo", "status": "active"},
            )
        if req.method == "PUT" and req.url.path == "/api/projects/p_new/policy":
            return httpx.Response(
                200,
                json={"version": 1, "policy": json.loads(req.content)},
            )
        return httpx.Response(404)

    rec = _Recorder(_handler)
    code, out, err = _run(
        [
            "--url",
            "http://127.0.0.1:8000",
            "--json",
            "project",
            "create",
            "--title",
            "Demo",
            "--url",
            "https://target.example.test",
            "--account",
            "dual",
            "--pacing",
            "balanced",
            "--attended",
            "--quiet-mode",
            "--hint",
            "check admin routes",
            "--material",
            str(zip_path),
            "--policy",
            str(policy_path),
        ],
        recorder=rec,
    )
    assert code == 0, err
    assert [r.url.path for r in rec.requests] == [
        "/api/projects/dast",
        "/api/projects/p_new/policy",
    ]
    assert b"https://target.example.test" in rec.requests[0].content
    assert b"materials.zip" in rec.requests[0].content
    parsed = json.loads(out)
    assert parsed["id"] == "p_new"
    assert parsed["applied_policy"]["version"] == 1


def test_project_list_renders_real_reported_count_and_finding_count():
    def _handler(req: httpx.Request) -> httpx.Response:
        if req.method == "GET" and req.url.path == "/api/projects":
            return httpx.Response(
                200,
                json=[
                    {
                        "id": "proj_a",
                        "status": "completed",
                        "project_type": "dast",
                        "title": "WithSummary",
                        "finding_count": 2,
                        "completion_summary": {"reported_count": 4},
                        "created_at": "2026-04-01T00:00:00Z",
                    },
                    {
                        "id": "proj_b",
                        "status": "active",
                        "project_type": "dast",
                        "title": "CountOnly",
                        "finding_count": 3,
                        "created_at": "2026-04-02T00:00:00Z",
                    },
                ],
            )
        return httpx.Response(404)

    rec = _Recorder(_handler)
    code, out, err = _run(["project", "list"], recorder=rec)
    assert code == 0, err
    lines = [line for line in out.splitlines() if "proj_" in line]
    assert len(lines) == 2
    assert "WithSummary" in lines[0] and "4" in lines[0]
    assert "CountOnly" in lines[1] and "3" in lines[1]


def test_project_lifecycle_settings_capabilities_and_delete():
    def _handler(req: httpx.Request) -> httpx.Response:
        if req.method == "GET" and req.url.path == "/api/projects":
            return httpx.Response(
                200,
                json=[
                    {
                        "id": "p1",
                        "status": "active",
                        "project_type": "dast",
                        "title": "T",
                        "finding_count": 0,
                    }
                ],
            )
        if req.method == "DELETE" and req.url.path == "/api/projects/p1":
            return httpx.Response(204)
        return httpx.Response(200, json={"ok": True, "status": "paused", "title": "Renamed"})

    rec = _Recorder(_handler)
    assert _run(["project", "list", "--status", "active", "--q", "T"], recorder=rec)[0] == 0
    assert _run(["project", "rename", "p1", "--title", "Renamed"], recorder=rec)[0] == 0
    assert _run(["project", "pause", "p1"], recorder=rec)[0] == 0
    assert _run(["project", "resume", "p1"], recorder=rec)[0] == 0
    assert _run(["project", "recover", "p1"], recorder=rec)[0] == 0
    assert _run(["project", "finalize", "p1"], recorder=rec)[0] == 0
    assert (
        _run(
            ["project", "reopen", "p1", "--claim", "New endpoint", "--evidence", "GET /v2"],
            recorder=rec,
        )[0]
        == 0
    )
    assert (
        _run(
            ["project", "settings", "set", "p1", "--attended", "true", "--pacing", "quiet"],
            recorder=rec,
        )[0]
        == 0
    )
    assert (
        _run(
            [
                "project",
                "capabilities",
                "set",
                "p1",
                "skeptic_verifier=true",
                "skeptic_verifier_mode=enforce",
            ],
            recorder=rec,
        )[0]
        == 0
    )

    # Delete without --yes refuses in non-tty
    code_no_yes, _, err = _run(["project", "delete", "p1"], recorder=rec)
    assert code_no_yes == 2
    assert "--yes" in err

    # Delete with --yes handles 204 cleanly
    code_yes, out, err = _run(["project", "delete", "p1", "--yes", "--yaml"], recorder=rec)
    assert code_yes == 0, err
    assert yaml.safe_load(out) == {"deleted": True, "project_id": "p1"}

    # Verify strict bool serialization on settings & capabilities
    settings_req = next(r for r in rec.requests if r.url.path == "/api/projects/p1/settings")
    assert json.loads(settings_req.content) == {
        "operator_attended": True,
        "egress_pacing": "quiet",
    }
    caps_req = next(r for r in rec.requests if r.url.path == "/api/projects/p1/capabilities")
    assert json.loads(caps_req.content) == {
        "skeptic_verifier": True,
        "skeptic_verifier_mode": "enforce",
    }


# --- 4. Watch command (seq==0, content, multi-page drain, timed_out, yaml, nonexistent run) ---


def test_watch_follow_handles_seq_zero_content_pagination_and_timed_out(monkeypatch):
    monkeypatch.setattr("cyber_agent.cli_app.commands.watch.time.sleep", lambda _: None)
    now = datetime(2026, 4, 1, 12, 0, tzinfo=UTC)
    poll_count = {"n": 0}

    # 205 real RunEvent items starting at seq=0 (spanning 2 pages of limit=200)
    run1_events = [
        RunEvent(
            seq=i,
            kind="status" if i == 0 else ("tool_use" if i == 2 else "think"),
            content=f"event-body-{i}",
            tool_name="traffic_search" if i == 2 else None,
            recorded_at=now + timedelta(seconds=i),
        ).model_dump(mode="json")
        for i in range(205)
    ]
    # Already-finished run present on first poll
    run0_events = [
        RunEvent(
            seq=0,
            kind="phase",
            content="already-done-run-event",
            recorded_at=now,
        ).model_dump(mode="json")
    ]

    def _handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/api/projects/p1":
            poll_count["n"] += 1
            status = "active" if poll_count["n"] == 1 else "timed_out"
            return httpx.Response(
                200,
                json={
                    "project": {"id": "p1", "title": "WatchMe", "status": status},
                    "phase": "solving",
                    "goals": [{"id": "g1"}],
                    "facts": [{"id": "f1"}],
                    "intents": [],
                },
            )
        if req.url.path == "/api/projects/p1/runs":
            st = "running" if poll_count["n"] == 1 else "timed_out"
            return httpx.Response(
                200,
                json={
                    "runs": [
                        {"run_id": "r0", "task_kind": "decide", "status": "succeeded"},
                        {"run_id": "r1", "task_kind": "execute", "status": st},
                    ]
                },
            )
        if req.url.path == "/api/projects/p1/runs/r0/events":
            since = int(req.url.params.get("since", "0"))
            limit = int(req.url.params.get("limit", "200"))
            matching = [e for e in run0_events if e["seq"] >= since]
            return httpx.Response(200, json={"events": matching[:limit]})
        if req.url.path == "/api/projects/p1/runs/r1/events":
            since = int(req.url.params.get("since", "0"))
            limit = int(req.url.params.get("limit", "200"))
            matching = [e for e in run1_events if e["seq"] >= since]
            return httpx.Response(200, json={"events": matching[:limit]})
        if req.url.path == "/api/projects/p1/approvals":
            return httpx.Response(200, json=[])
        if req.url.path == "/api/projects/p1/operator-requests":
            return httpx.Response(200, json={"requests": []})
        if req.url.path == "/api/projects/p1/login":
            return httpx.Response(200, json={"sessions": []})
        return httpx.Response(404)

    rec = _Recorder(_handler)
    code, out, err = _run(["watch", "p1", "--follow", "--interval", "0.2"], recorder=rec)
    assert code == 0, err
    # seq == 0 emitted for both runs, content rendered, multi-page drained through #204
    assert "[r0 #0]" in out and "already-done-run-event" in out
    assert "[r1 #0]" in out and "event-body-0" in out
    assert "[r1 #2]" in out and "traffic_search: event-body-2" in out
    assert "[r1 #204]" in out and "event-body-204" in out
    assert out.count("[r1 #0]") == 1
    assert out.count("[r1 #199]") == 1
    assert out.count("[r1 #204]") == 1


def test_watch_follow_yaml_and_nonexistent_run_on_terminal_project(monkeypatch):
    monkeypatch.setattr("cyber_agent.cli_app.commands.watch.time.sleep", lambda _: None)
    now = datetime(2026, 4, 1, 12, 0, tzinfo=UTC)
    ev0 = RunEvent(seq=0, kind="warning", content="watch yaml test", recorded_at=now).model_dump(mode="json")

    def _handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/api/projects/p1":
            return httpx.Response(
                200,
                json={"project": {"id": "p1", "title": "Done", "status": "completed"}, "phase": "done"},
            )
        if req.url.path == "/api/projects/p1/runs":
            return httpx.Response(
                200, json={"runs": [{"run_id": "r1", "task_kind": "execute", "status": "succeeded"}]}
            )
        if req.url.path == "/api/projects/p1/runs/r1/events":
            return httpx.Response(200, json={"events": [ev0]})
        if req.url.path == "/api/projects/p1/runs/missing-run/events":
            return httpx.Response(404, json={"detail": "run not found"})
        if req.url.path == "/api/projects/p1/approvals":
            return httpx.Response(200, json=[])
        if req.url.path == "/api/projects/p1/operator-requests":
            return httpx.Response(200, json={"requests": []})
        if req.url.path == "/api/projects/p1/login":
            return httpx.Response(200, json={"sessions": []})
        return httpx.Response(404)

    # --yaml emits clean multi-doc YAML stream
    rec_yaml = _Recorder(_handler)
    code, out, err = _run(["--yaml", "watch", "p1", "--follow"], recorder=rec_yaml)
    assert code == 0, err
    docs = list(yaml.safe_load_all(out))
    assert any(d.get("type") == "status" and d.get("status") == "completed" for d in docs)
    assert any(
        d.get("type") == "event"
        and d.get("run_id") == "r1"
        and d["event"]["seq"] == 0
        and d["event"]["content"] == "watch yaml test"
        for d in docs
    )

    # --run nonexistent on terminal project exits cleanly with code 1
    rec_missing = _Recorder(_handler)
    code, _, err = _run(
        ["watch", "p1", "--follow", "--run", "missing-run"], recorder=rec_missing
    )
    assert code == 1
    assert "missing-run" in err
    assert "completed" in err


# --- 5. Contract-verified Doctor, Model, Asset Intercept, HITL, OOB ---


def test_asset_intercept_list_flattens_real_nested_dict_and_legacy_list():
    real_payload = {
        "rules": {
            "block": {
                "domain_suffix": ["cdn.example.test", "analytics.example.test"],
                "cidr": ["10.0.0.0/8"],
            },
            "allow": {
                "domain_suffix": ["api.cdn.example.test"],
                "cidr": [],
            },
        }
    }
    rec = _Recorder(lambda req: httpx.Response(200, json=real_payload))

    code, out, err = _run(["asset", "intercept", "list"], recorder=rec)
    assert code == 0, err
    assert "domain_suffix" in out
    assert "cdn.example.test" in out
    assert "10.0.0.0/8" in out
    assert "api.cdn.example.test" in out
    assert "block" in out and "allow" in out

    code_j, out_j, err_j = _run(["--json", "asset", "intercept", "list"], recorder=rec)
    assert code_j == 0, err_j
    assert json.loads(out_j) == real_payload

    code_y, out_y, err_y = _run(["--yaml", "asset", "intercept", "list"], recorder=rec)
    assert code_y == 0, err_y
    assert yaml.safe_load(out_y) == real_payload

    # Legacy list-of-dicts still works
    legacy_payload = {
        "rules": [
            {"kind": "cidr", "value": "192.168.0.0/16", "action": "block", "note": "lan"}
        ]
    }
    rec_legacy = _Recorder(lambda req: httpx.Response(200, json=legacy_payload))
    code_l, out_l, err_l = _run(["asset", "intercept", "list"], recorder=rec_legacy)
    assert code_l == 0, err_l
    assert "192.168.0.0/16" in out_l and "lan" in out_l


def test_doctor_checks_real_registry_status_faults_and_sanitizes_dispatcher_url(
    monkeypatch,
):
    monkeypatch.setenv("CYBER_AGENT_ADMIN_TOKEN", "admin-tok")
    probed_urls: list[str] = []

    def _fake_probe(url: str, timeout: float = 5.0):
        probed_urls.append(url)
        if url.endswith("/health"):
            return True, 200, {"status": "ok"}, ""
        return True, 200, {"runtime_profiles": ["default"]}, ""

    monkeypatch.setattr("cyber_agent.cli_app.commands.serve._probe_url", _fake_probe)

    state = {"registry": _sample_registry_status(), "faults": _sample_binding_fault_list()}

    def _handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/health":
            return httpx.Response(200, json={"status": "ok"})
        if req.url.path == "/api/projects/runtime-profiles":
            return httpx.Response(200, json={"profiles": ["default"], "default": "default"})
        if req.url.path == "/api/admin/llm/status":
            return httpx.Response(200, json=state["registry"])
        if req.url.path == "/api/admin/llm/binding-faults":
            return httpx.Response(200, json=state["faults"])
        if req.url.path == "/api/llm/models":
            return httpx.Response(200, json={"models": [{"llm_model_id": "m1"}]})
        return httpx.Response(404)

    # 1. Healthy registry + embedded userinfo in dispatcher_url is stripped before probe & output
    rec = _Recorder(_handler)
    code, out, err = _run(
        [
            "--dispatcher-url",
            "http://alice:supersecret@disp.local:9000/",
            "--json",
            "doctor",
            "--deep",
        ],
        recorder=rec,
    )
    assert code == 0, err
    assert probed_urls == [
        "http://disp.local:9000/health",
        "http://disp.local:9000/v1/capabilities",
    ]
    assert "alice" not in out and "supersecret" not in out
    assert "alice" not in err and "supersecret" not in err
    payload = json.loads(out)
    assert payload["ok"] is True
    by_name = {c["check"]: c for c in payload["checks"]}
    assert by_name["admin.model_status"]["ok"] is True
    assert "ready=True" in by_name["admin.model_status"]["detail"]
    assert "version=3" in by_name["admin.model_status"]["detail"]
    assert by_name["admin.binding_faults"]["status"] == "warn"
    assert "active_faults=1" in by_name["admin.binding_faults"]["detail"]
    assert "quota_exhausted" in by_name["admin.binding_faults"]["detail"]

    # 2. ready=False fails admin.model_status and makes overall doctor exit 1
    state["registry"] = _sample_registry_status(
        ready=False, loaded_version=2, reason="reloading"
    )
    code2, out2, _ = _run(["--json", "doctor"], recorder=rec)
    assert code2 == 1
    p2 = json.loads(out2)
    assert p2["ok"] is False
    c2 = {c["check"]: c for c in p2["checks"]}["admin.model_status"]
    assert c2["status"] == "fail" and c2["ok"] is False
    assert "ready=False" in c2["detail"] and "reloading" in c2["detail"]

    # 3. admission_paused=True fails admin.model_status and makes overall doctor exit 1
    state["registry"] = _sample_registry_status(
        ready=True, admission_paused=True, reason="drain"
    )
    code3, out3, _ = _run(["--json", "doctor"], recorder=rec)
    assert code3 == 1
    p3 = json.loads(out3)
    assert p3["ok"] is False
    c3 = {c["check"]: c for c in p3["checks"]}["admin.model_status"]
    assert c3["status"] == "fail" and c3["ok"] is False
    assert "admission_paused=True" in c3["detail"]


def test_model_status_leases_faults_hitl_and_oob_table_contracts(monkeypatch):
    monkeypatch.setenv("CYBER_AGENT_ADMIN_TOKEN", "admin-tok")

    def _handler(req: httpx.Request) -> httpx.Response:
        p = req.url.path
        if p == "/api/admin/llm/status":
            return httpx.Response(
                200,
                json=_sample_registry_status(
                    version=5, loaded_version=5, ready=True, admission_paused=False, reason="healthy"
                ),
            )
        if p == "/api/admin/llm/leases":
            return httpx.Response(200, json=_sample_lease_list())
        if p == "/api/admin/llm/binding-faults":
            return httpx.Response(200, json=_sample_binding_fault_list())
        if p == "/api/projects/p1/approvals":
            return httpx.Response(200, json=[_sample_approval()])
        if p == "/api/projects/p1/login":
            return httpx.Response(
                200,
                json={
                    "available": True,
                    "can_prepare": True,
                    "accounts": ["A"],
                    "skipped_sites": [],
                    "sessions": [
                        {
                            "session_id": "sess-7",
                            "account": "A",
                            "human": True,
                            "prepare_pending": False,
                            "takeover_status": "pending",
                            "takeover_reason": "need_otp",
                        }
                    ],
                },
            )
        if p == "/api/projects/p1/oob-probes":
            return httpx.Response(
                200,
                json={
                    "project_id": "p1",
                    "probes": [
                        {
                            "probe_id": "oob_abc123",
                            "protocol": "http",
                            "token": "deadbeef12345678",
                            "callback_count": 2,
                            "last_callback_at": "2026-04-01T12:05:00+00:00",
                        }
                    ],
                    "total_probes": 1,
                    "total_callbacks": 2,
                },
            )
        return httpx.Response(404)

    rec = _Recorder(_handler)

    # model status renders LlmRegistryStatus fields cleanly
    code, out, err = _run(["model", "status"], recorder=rec)
    assert code == 0, err
    assert "Ready" in out and "True" in out
    assert "Admission Paused" in out and "False" in out
    assert "Version" in out and "5" in out
    assert "healthy" in out

    # model leases renders real LlmLeaseView run_id + attempt
    code, out, err = _run(["model", "leases"], recorder=rec)
    assert code == 0, err
    assert "RUN_ID" in out and "ATTEMPT" in out
    assert "p1/exec/9" in out and "2" in out and "claude-sonnet" in out

    # model faults list renders real BindingFaultList fields
    code, out, err = _run(["model", "faults", "list"], recorder=rec)
    assert code == 0, err
    assert "key-primary" in out
    assert "claude-sonnet" in out
    assert "quota_exhausted" in out
    assert "7" in out
    assert "rate_limit_exceeded: TPM limit exceeded" in out

    # hitl approvals renders tool, command, rationale
    code, out, err = _run(["hitl", "approvals", "p1"], recorder=rec)
    assert code == 0, err
    assert "app-42" in out
    assert "bash" in out
    assert "curl -X POST" in out
    assert "Verify CSRF protection" in out

    # hitl login status renders takeover_status + human
    code, out, err = _run(["hitl", "login", "status", "p1"], recorder=rec)
    assert code == 0, err
    assert "sess-7" in out
    assert "pending,human" in out

    # graph oob list renders probe_id
    code, out, err = _run(["graph", "oob", "list", "p1"], recorder=rec)
    assert code == 0, err
    assert "oob_abc123" in out and "deadbeef12345678" in out


def test_graph_asset_finding_traffic_hitl_report_model_routes(monkeypatch, tmp_path):
    monkeypatch.setenv("CYBER_AGENT_ADMIN_TOKEN", "admin-tok")

    def _handler(req: httpx.Request) -> httpx.Response:
        p = req.url.path
        if p == "/health":
            return httpx.Response(200, json={"status": "ok"})
        if p == "/api/projects/runtime-profiles":
            return httpx.Response(200, json={"profiles": ["default"], "default": "default"})
        if p == "/api/admin/llm/status":
            return httpx.Response(200, json=_sample_registry_status())
        if p == "/api/admin/llm/binding-faults":
            return httpx.Response(200, json={"bindings": []})
        if p == "/api/dast/intercept-rules":
            return httpx.Response(
                200,
                json={"rules": {"block": {"domain_suffix": [], "cidr": []}, "allow": {"domain_suffix": [], "cidr": []}}},
            )
        if p == "/api/projects/p1/export":
            return httpx.Response(200, text="graph: yaml\n")
        if p == "/api/projects/p1/findings/7/report":
            return httpx.Response(200, text="# Finding 7\n")
        if p == "/api/projects/p1/login/prepare":
            return httpx.Response(200, json={"session_id": "sess-99", "account": "A"})
        if p == "/api/projects/p1/report/runs/latest":
            return httpx.Response(204)
        if p == "/api/projects/p1/report/final/saved":
            return httpx.Response(200, json={"markdown": "# Final Report\n", "revision": "a" * 32})
        if p == "/api/projects/p1/report/revisions/" + ("a" * 32) + "/bundle":
            return httpx.Response(200, content=b"PK\x03\x04zipbytes")
        if p == "/api/projects/p1/traffic":
            return httpx.Response(
                200,
                json={
                    "available": True,
                    "total": 1,
                    "items": [
                        {
                            "id": "100-aaaaaaaa",
                            "status": 200,
                            "method": "GET",
                            "host": "app.test",
                            "resp_len": 10,
                            "url": "https://app.test/api",
                        }
                    ],
                },
            )
        if p == "/api/projects/p1/traffic/100-aaaaaaaa":
            return httpx.Response(
                200,
                json={
                    "id": "100-aaaaaaaa",
                    "method": "GET",
                    "status": 200,
                    "url": "https://app.test/api",
                    "request": "GET /api HTTP/1.1",
                    "response": "HTTP/1.1 200 OK",
                },
            )
        if p in {
            "/api/projects/p1/intents",
            "/api/projects/p1/goals",
            "/api/projects/p1/hints",
            "/api/projects/p1/findings",
            "/api/projects/p1/approvals",
        }:
            return httpx.Response(200, json=[])
        return httpx.Response(200, json={"items": [], "models": [], "profiles": [], "bindings": [], "leases": []})

    rec = _Recorder(_handler)
    # Doctor
    assert _run(["doctor", "--deep"], recorder=rec)[0] == 0

    # Graph commands
    assert _run(["graph", "show", "p1", "--heat"], recorder=rec)[0] == 0
    assert _run(["graph", "export", "p1", "--format", "yaml"], recorder=rec)[0] == 0
    assert _run(["graph", "hint", "add", "p1", "focus on auth"], recorder=rec)[0] == 0
    assert _run(["graph", "goal", "create", "p1", "--description", "test idor", "--seed-fact", "f001"], recorder=rec)[0] == 0
    assert _run(["graph", "step", "list", "p1"], recorder=rec)[0] == 0
    assert _run(["graph", "step", "input", "p1", "p1/exec/1"], recorder=rec)[0] == 0
    assert _run(["graph", "primitive", "list", "p1", "--kind", "auth"], recorder=rec)[0] == 0
    assert _run(["graph", "hypothesis", "list", "p1", "--goal", "g001"], recorder=rec)[0] == 0
    assert _run(["graph", "signal", "list", "p1", "--asset", "a1"], recorder=rec)[0] == 0
    assert _run(["graph", "harness", "list", "p1"], recorder=rec)[0] == 0
    assert _run(["graph", "oob", "list", "p1"], recorder=rec)[0] == 0
    assert _run(["graph", "review-queue", "list", "p1", "--status", "pending"], recorder=rec)[0] == 0
    assert _run(["graph", "review-queue", "resolve", "p1", "rq1", "--status", "resolved"], recorder=rec)[0] == 0
    assert _run(["graph", "telemetry", "p1"], recorder=rec)[0] == 0

    # Asset commands
    assert _run(["asset", "list", "p1", "--scope", "in_scope", "--limit", "10"], recorder=rec)[0] == 0
    assert _run(["asset", "coverage", "p1", "--gaps"], recorder=rec)[0] == 0
    assert _run(["asset", "scope", "set", "p1", "a1", "out_of_scope", "--reason", "cdn"], recorder=rec)[0] == 0
    assert _run(["asset", "ledger"], recorder=rec)[0] == 0
    assert _run(["asset", "ledger", "--realm", "shared"], recorder=rec)[0] == 0
    assert _run(["asset", "intercept", "list"], recorder=rec)[0] == 0
    assert _run(["asset", "intercept", "set", "--kind", "domain_suffix", "--value", "cdn.test", "--action", "block"], recorder=rec)[0] == 0

    # Finding commands
    assert _run(["finding", "list", "p1", "--severity", "high"], recorder=rec)[0] == 0
    assert _run(["finding", "show", "p1", "7"], recorder=rec)[0] == 0
    assert _run(["finding", "review", "p1", "7", "--status", "confirmed", "--mark-viewed"], recorder=rec)[0] == 0
    assert _run(["finding", "retest", "p1", "7", "--status", "resolved", "--run-id", "r2"], recorder=rec)[0] == 0
    f_out = tmp_path / "f7.md"
    assert _run(["finding", "export", "p1", "7", "-o", str(f_out)], recorder=rec)[0] == 0
    assert f_out.read_text() == "# Finding 7\n"

    # Traffic commands
    code, t_out, _ = _run(["traffic", "search", "p1", "--host", "app.test"], recorder=rec)
    assert code == 0 and "100-aaaaaaaa" in t_out
    code, t_get, _ = _run(["traffic", "get", "p1", "100-aaaaaaaa"], recorder=rec)
    assert code == 0 and "--- REQUEST ---" in t_get

    # HITL commands + login prepare takeover URL
    assert _run(["hitl", "approvals", "p1"], recorder=rec)[0] == 0
    assert _run(["hitl", "approvals", "p1", "--history", "--status", "approved"], recorder=rec)[0] == 0
    assert _run(["hitl", "approve", "p1", "app-1", "--note", "ok"], recorder=rec)[0] == 0
    assert _run(["hitl", "deny", "p1", "app-2", "--note", "no"], recorder=rec)[0] == 0
    assert _run(["hitl", "questions", "p1"], recorder=rec)[0] == 0
    assert _run(["hitl", "answer", "p1", "q1", "use account A"], recorder=rec)[0] == 0
    assert _run(["hitl", "cancel-question", "p1", "q1"], recorder=rec)[0] == 0
    assert _run(["hitl", "login", "status", "p1"], recorder=rec)[0] == 0
    code, login_out, _ = _run(["hitl", "login", "prepare", "p1", "--account", "A", "--json"], recorder=rec)
    assert code == 0
    assert json.loads(login_out)["takeover_url"] == "http://127.0.0.1:8000/login-browser/sess-99"
    assert _run(["hitl", "login", "skip", "p1", "--session-id", "sess-99"], recorder=rec)[0] == 0

    # Report commands
    assert _run(["report", "profiles", "p1"], recorder=rec)[0] == 0
    assert _run(["report", "generate", "p1", "--model", "gpt-5", "--no-repro"], recorder=rec)[0] == 0
    code, rstat_out, _ = _run(["report", "status", "p1", "--json"], recorder=rec)
    assert code == 0 and json.loads(rstat_out)["status"] == "none"
    assert _run(["report", "cancel", "p1", "a" * 32], recorder=rec)[0] == 0
    md_out = tmp_path / "report.md"
    assert _run(["report", "export", "p1", "--format", "md", "-o", str(md_out)], recorder=rec)[0] == 0
    assert md_out.read_text() == "# Final Report\n"
    zip_out = tmp_path / "bundle.zip"
    assert (
        _run(
            [
                "report",
                "export",
                "p1",
                "--format",
                "zip",
                "--revision",
                "a" * 32,
                "--mode",
                "external_delivery",
                "-o",
                str(zip_out),
            ],
            recorder=rec,
        )[0]
        == 0
    )
    assert zip_out.read_bytes() == b"PK\x03\x04zipbytes"

    # Model commands
    cfg_file = tmp_path / "cfg.json"
    cfg_file.write_text(json.dumps({"expected_revision": 1}), encoding="utf-8")
    assert _run(["model", "list"], recorder=rec)[0] == 0
    assert _run(["model", "list", "--admin"], recorder=rec)[0] == 0
    assert _run(["model", "status"], recorder=rec)[0] == 0
    assert _run(["model", "leases", "--key-id", "k1"], recorder=rec)[0] == 0
    assert _run(["model", "config", "get"], recorder=rec)[0] == 0
    assert _run(["model", "config", "preview", "-f", str(cfg_file)], recorder=rec)[0] == 0
    assert _run(["model", "config", "apply", "-f", str(cfg_file)], recorder=rec)[0] == 0
    assert _run(["model", "faults", "list"], recorder=rec)[0] == 0
    assert (
        _run(
            [
                "model",
                "faults",
                "clear",
                "--key-id",
                "k1",
                "--model-id",
                "m1",
                "--expected-revision",
                "3",
            ],
            recorder=rec,
        )[0]
        == 0
    )
    assert _run(["model", "stages", "get"], recorder=rec)[0] == 0
    assert _run(["model", "stages", "apply", "-f", str(cfg_file)], recorder=rec)[0] == 0


# --- 6. Skill governance (list, lint, eval) ---


def _write_skill(
    root: Path,
    dirname: str,
    *,
    fm_name: str | None = None,
    desc: str = "Test skill description.",
    body: str = "# Skill\nSee [guide](references/guide.md).\n",
    create_ref: bool = True,
    cases: dict[str, Any] | None = None,
) -> Path:
    sdir = root / dirname
    sdir.mkdir(parents=True, exist_ok=True)
    name = fm_name if fm_name is not None else dirname
    (sdir / "SKILL.md").write_text(
        f"---\nname: {name}\ndescription: {json.dumps(desc)}\n---\n\n{body}",
        encoding="utf-8",
    )
    if create_ref:
        (sdir / "references").mkdir(exist_ok=True)
        (sdir / "references" / "guide.md").write_text("# Guide\n", encoding="utf-8")
    if cases is not None:
        (sdir / "evals").mkdir(exist_ok=True)
        (sdir / "evals" / "cases.json").write_text(
            json.dumps(cases, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    return sdir


def _valid_eval_cases(skill: str) -> dict[str, Any]:
    return {
        "skill": skill,
        "cases": [
            {
                "id": "r1",
                "type": "routing",
                "input": "test route 1",
                "expect": {"skill": skill, "forbidden": []},
                "judge": "check route 1",
            },
            {
                "id": "r2",
                "type": "routing",
                "input": "test route 2",
                "expect": {"skill": skill, "forbidden": []},
                "judge": "check route 2",
            },
            {
                "id": "e1",
                "type": "execution",
                "input": "test exec 1",
                "expect": {"skill": skill, "behavior": "runs ok"},
                "judge": "check exec 1",
            },
            {
                "id": "n1",
                "type": "negative",
                "input": "test neg 1",
                "expect": {"skill": None, "forbidden": [skill]},
                "judge": "check neg 1",
            },
        ],
    }


def test_skill_list_lint_and_eval_pass_on_valid_skill(tmp_path):
    _write_skill(
        tmp_path,
        "dast-demo-good",
        cases=_valid_eval_cases("dast-demo-good"),
    )
    code, out, err = _run(["skill", "list", "--dir", str(tmp_path), "--json"])
    assert code == 0, err
    listed = json.loads(out)
    assert listed["count"] == 1
    assert listed["skills"][0]["evals"] == 4

    code, out, err = _run(["skill", "lint", "--dir", str(tmp_path), "--strict", "--json"])
    assert code == 0, err
    linted = json.loads(out)
    assert linted["passed"] is True
    assert linted["error_count"] == 0
    assert linted["warning_count"] == 0

    code, out, err = _run(["skill", "eval", "--dir", str(tmp_path), "dast-demo-good", "--json"])
    assert code == 0, err
    ev_doc = json.loads(out)
    assert ev_doc["passed"] is True
    ev = ev_doc["skills"][0]
    assert ev["status"] == "pass"
    assert ev["meets_policy"] is True


def test_skill_eval_fails_missing_incomplete_and_rejects_path_traversal(tmp_path):
    # Skill missing evals/cases.json -> exit code 1
    _write_skill(tmp_path, "dast-missing-evals", cases=None)
    code, out, _ = _run(
        ["skill", "eval", "--dir", str(tmp_path), "dast-missing-evals", "--json"]
    )
    assert code == 1
    doc = json.loads(out)
    assert doc["passed"] is False
    assert doc["skills"][0]["status"] == "missing"

    # Skill with incomplete eval coverage (only 1 routing case) -> exit code 1
    _write_skill(
        tmp_path,
        "dast-incomplete",
        cases={
            "skill": "dast-incomplete",
            "cases": [
                {
                    "id": "r1",
                    "type": "routing",
                    "input": "one route",
                    "expect": {"skill": "dast-incomplete"},
                    "judge": "ok",
                }
            ],
        },
    )
    code, out, _ = _run(
        ["skill", "eval", "--dir", str(tmp_path), "dast-incomplete", "--json"]
    )
    assert code == 1
    doc = json.loads(out)
    assert doc["passed"] is False
    assert doc["skills"][0]["status"] == "incomplete"

    # Path traversal in skill_name -> exit code 2
    for bad_name in ("..", "../outside", "dast-incomplete/evals"):
        code, _, err = _run(["skill", "eval", "--dir", str(tmp_path), bad_name])
        assert code == 2
        assert "Invalid skill name" in err


def test_skill_lint_catches_errors_and_strict_warnings(tmp_path):
    # Skill with broken frontmatter name, broken link, and invalid evals
    _write_skill(
        tmp_path,
        "dast-bad",
        fm_name="wrong-name",
        desc="",
        body="See [missing](references/nope.md) and {baseDir}/scripts/missing.py.\n",
        create_ref=False,
        cases={"skill": "dast-bad", "cases": [{"id": "c1", "type": "negative", "input": "x", "expect": {"skill": ""}, "judge": "j"}]},
    )
    code, out, _ = _run(["skill", "lint", "--dir", str(tmp_path), "--json"])
    assert code == 1
    result = json.loads(out)["results"][0]
    joined = "\n".join(result["errors"])
    assert "wrong-name" in joined
    assert "description" in joined
    assert "broken relative link" in joined
    assert "{baseDir}/scripts/missing.py" in joined
    assert "null or a non-empty string" in joined

    # Skill with only warnings ({baseDir} existing script + insert_assets) passes normal lint, fails --strict
    warn_dir = tmp_path / "warn_only"
    sdir = _write_skill(
        warn_dir,
        "dast-warn",
        body="Run {baseDir}/scripts/run.py and call insert_assets.\n",
        create_ref=False,
        cases=_valid_eval_cases("dast-warn"),
    )
    (sdir / "scripts").mkdir(exist_ok=True)
    (sdir / "scripts" / "run.py").write_text("print('ok')\n", encoding="utf-8")

    code_normal, out_normal, _ = _run(["skill", "lint", "--dir", str(warn_dir), "--json"])
    assert code_normal == 0
    assert json.loads(out_normal)["warning_count"] == 2

    code_strict, _, _ = _run(["skill", "lint", "--dir", str(warn_dir), "--strict", "--json"])
    assert code_strict == 1
