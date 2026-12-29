"""Unit tests for P3-C4: Structured Causal Control Contracts & Adversarial Skeptic Verifier."""

from __future__ import annotations

from datetime import UTC, datetime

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
from sqlalchemy.pool import StaticPool

from cyber_agent.core.errors import ResourceMissing
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import finding_verification, skeptic_verifier
from cyber_agent.scenarios.investigation.traffic_evidence import TrafficRef

PROJECT_A = "proj_" + "a" * 32

MIRRORED = (
    t.projects,
    t.investigation_projects,
    t.security_findings,
    t.investigation_finding_context,
    t.investigation_review_queue,
)


@pytest.fixture
def engine():
    eng = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    metadata = MetaData()
    for source in MIRRORED:
        columns, constraints = [], []
        for col in source.c:
            kind = Integer() if col.name in {"pk_id", "id"} and col.primary_key else col.type.as_generic()
            if hasattr(kind, "collation"):
                kind.collation = None
            columns.append(
                Column(
                    col.name,
                    kind,
                    primary_key=col.primary_key,
                    nullable=True,
                    server_default=col.server_default.arg if col.server_default else None,
                )
            )
        for constraint in source.constraints:
            if isinstance(constraint, UniqueConstraint):
                constraints.append(
                    UniqueConstraint(
                        *[c.name for c in constraint.columns],
                        name=constraint.name,
                    )
                )
        Table(source.name, metadata, *columns, *constraints)
    metadata.create_all(eng)

    now = datetime.now(UTC)
    with eng.begin() as conn:
        conn.execute(
            insert(t.projects).values(
                id=PROJECT_A,
                namespace="default",
                project_type="dast",
                title="Skeptic Test",
                status="active",
                execution_seconds=0,
                created_at=now,
                updated_at=now,
            )
        )
        conn.execute(
            insert(t.investigation_projects).values(
                project_id=PROJECT_A,
                phase="solving",
                runtime_version=0,
                active_goal_id="g001",
                origin_description="origin",
                frontier_revision=1,
                asset_revision=0,
                capability_flags_json={"skeptic_verifier": True, "skeptic_verifier_mode": "shadow"},
            )
        )
    return eng


def _insert_finding(conn, finding_id: int, *, severity: str = "high", status: str = "verified"):
    now = datetime.now(UTC)
    conn.execute(
        insert(t.security_findings).values(
            id=finding_id,
            project_id=PROJECT_A,
            finding_key=f"investigation:key-{finding_id}",
            title=f"Finding #{finding_id}",
            threat_class="idor",
            severity=severity,
            poe_level=3,
            verification_status=status,
            cwe_ids_json=["CWE-639"],
            risk_summary="summary",
            report="# report",
            created_at=now,
            updated_at=now,
        )
    )
    conn.execute(
        insert(t.investigation_finding_context).values(
            finding_id=finding_id,
            project_id=PROJECT_A,
            goal_id="g001",
            details_json={"title": f"Finding #{finding_id}", "threat_class": "idor"},
            root_fingerprint="f" * 64,
        )
    )


# ---------------------------------------------------------------------------
# Negative Control 1: Self-data IDOR (ignored path ID returning attacker's own data)
# ---------------------------------------------------------------------------


def test_negative_control_self_data_idor_intercepted():
    exchanges = {
        "1700000001-00000001": {
            "resp_head": "HTTP/1.1 200 OK\nContent-Type: application/json\n",
            "resp_body": b'{"order_id": "ord-victim-9001", "owner": "alice"}',
        },
        "1700000002-00000002": {
            # Endpoint ignored /orders/ord-victim-9001 and returned attacker's own order!
            "resp_head": "HTTP/1.1 200 OK\nContent-Type: application/json\n",
            "resp_body": b'{"order_id": "ord-attacker-1001", "owner": "bob", "trace_id": "t1"}',
        },
        "1700000003-00000003": {
            # Nonexistent ID also returns attacker's own order with a new trace_id!
            "resp_head": "HTTP/1.1 200 OK\nContent-Type: application/json\n",
            "resp_body": b'{"order_id": "ord-attacker-1001", "owner": "bob", "trace_id": "t2"}',
        },
    }
    refs = [
        TrafficRef(traffic_id="1700000001-00000001", role="baseline"),
        TrafficRef(traffic_id="1700000002-00000002", role="proof"),
        TrafficRef(traffic_id="1700000003-00000003", role="verification"),
    ]
    finding = {
        "threat_class": "idor",
        "severity": "high",
        "target_object_id": "ord-victim-9001",
        "attacker_object_id": "ord-attacker-1001",
    }

    result = finding_verification.evaluate_causal_contract(
        finding, exchanges=exchanges, traffic_refs=refs
    )
    assert result.passed is False
    assert result.contract_kind == "idor"
    assert any("self_data_idor" in v for v in result.violations)
    assert any("control_not_distinct_from_proof" in v for v in result.violations)

    # Same target_object_id == attacker_object_id is also rejected.
    same_id_result = finding_verification.evaluate_causal_contract(
        {**finding, "target_object_id": "ord-attacker-1001"},
        exchanges=exchanges,
        traffic_refs=refs,
    )
    assert same_id_result.passed is False
    assert "target_equals_attacker_object_id" in same_id_result.violations

    # Adversarial Skeptic Verifier also rejects via nonexistent-ID probe + self-data check.
    def fake_runner(req):
        if req["probe_kind"] == "nonexistent_id":
            return {
                "status": 200,
                "body": '{"order_id": "ord-attacker-1001", "owner": "bob", "trace_id": "t9"}',
            }
        return None

    verdict = skeptic_verifier.run_adversarial_checks(
        {
            **finding,
            "control_traffic": {
                "attacker_proof": exchanges["1700000002-00000002"],
            },
        },
        fake_runner,
    )
    assert verdict.passed is False
    assert verdict.verdict == "rejected"
    codes = {item["code"] for item in verdict.counter_evidence}
    assert "nonexistent_id_returns_same_response" in codes
    assert any("self_data_idor" in code for code in codes)


# ---------------------------------------------------------------------------
# Negative Control 2: HTTP 200 Soft-Deny envelopes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "soft_deny_body",
    [
        b'{"code": 403, "msg": "\xe6\x97\xa0\xe6\x9d\x83\xe9\x99\x90", "data": null}',
        b'{"success": false, "message": "Access Denied", "order_id": "ord-victim-9001"}',
        b'{"status": 200, "detail": "Permission denied for ord-victim-9001"}',
    ],
)
def test_negative_control_http_200_soft_deny_intercepted(soft_deny_body):
    controls = {
        "owner_baseline": {
            "status": 200,
            "body": '{"code": 0, "data": {"order_id": "ord-victim-9001", "total": 999}}',
        },
        "attacker_proof": {
            "resp_head": "HTTP/1.1 200 OK\nContent-Type: application/json\n",
            "resp_body": soft_deny_body,
        },
        "unauth_or_nonexistent_control": {
            "status": 401,
            "body": '{"error": "login required"}',
        },
    }
    finding = {
        "threat_class": "bola",
        "severity": "high",
        "target_object_id": "ord-victim-9001",
        "attacker_object_id": "ord-attacker-1001",
        "control_traffic": controls,
    }

    result = finding_verification.evaluate_causal_contract(finding)
    assert result.passed is False
    assert any(v.startswith("http_200_soft_deny:") for v in result.violations)

    verdict = skeptic_verifier.run_adversarial_checks(
        finding,
        lambda req: {"status": 404, "body": '{"error": "not found"}'},
    )
    assert verdict.passed is False
    assert any(item["code"].startswith("http_200_soft_deny:") for item in verdict.counter_evidence)


# ---------------------------------------------------------------------------
# Negative Control 3: Reported-total vs verified-sample inflation / conflation
# ---------------------------------------------------------------------------


def test_negative_control_data_exposure_volume_inflation_intercepted():
    # Case A: verified_sample_count == 0 while claiming high impact from reported_total_count.
    zero_verified = {
        "threat_class": "sensitive_data_exposure",
        "severity": "high",
        "poe_level": 3,
        "verification_status": "verified",
        "title": "API exposes 50000 customer rows",
        "verified_sample_count": 0,
        "reported_total_count": 50000,
    }
    res_a = finding_verification.evaluate_causal_contract(zero_verified)
    assert res_a.passed is False
    assert res_a.contract_kind == "data_exposure"
    assert any("zero_verified_samples_with_reported_total" in v for v in res_a.violations)

    # Case B: conflating metadata total as verified exported count.
    conflated = {
        "threat_class": "data_exposure",
        "severity": "critical",
        "title": "Exported 50000 user records via unauthenticated listing",
        "verified_sample_count": 3,
        "reported_total_count": 50000,
        "claimed_exported_count": 50000,
    }
    res_b = finding_verification.evaluate_causal_contract(conflated)
    assert res_b.passed is False
    assert "metadata_total_conflated_as_verified_export" in res_b.violations
    assert "metadata_total_conflated_as_verified_export_in_claim" in res_b.violations

    # Skeptic Verifier also rejects both via Probe 4.
    verdict_a = skeptic_verifier.run_adversarial_checks(zero_verified, lambda _req: None)
    assert verdict_a.passed is False
    assert any("zero_verified_samples" in c["code"] for c in verdict_a.counter_evidence)

    verdict_b = skeptic_verifier.run_adversarial_checks(conflated, lambda _req: None)
    assert verdict_b.passed is False
    assert any("conflated" in c["code"] for c in verdict_b.counter_evidence)


# ---------------------------------------------------------------------------
# Negative Control 4: Offline-only forged credential without server acceptance
# ---------------------------------------------------------------------------


def test_negative_control_offline_forged_credential_intercepted():
    # Case A: offline-only forged JWT without any server response traffic.
    offline_finding = {
        "threat_class": "jwt_forgery",
        "severity": "critical",
        "offline_only": True,
        "mechanism": "Signed HS256 admin JWT locally with guessed key",
    }
    res_a = finding_verification.evaluate_causal_contract(offline_finding)
    assert res_a.passed is False
    assert res_a.contract_kind == "forged_credential"
    assert any("offline_only_credential_forgery" in v for v in res_a.violations)
    assert any("missing_server_acceptance_proof" in v for v in res_a.violations)

    # Case B: forged token sent to server, but server rejected with 401.
    rejected_finding = {
        "threat_class": "privilege_escalation",
        "severity": "high",
        "control_traffic": {
            "attacker_proof": {
                "req_head": "GET /api/admin/users HTTP/1.1\nAuthorization: Bearer <redacted>\n",
                "resp_head": "HTTP/1.1 401 Unauthorized\n",
                "resp_body": b'{"error": "invalid signature"}',
            }
        },
    }
    res_b = finding_verification.evaluate_causal_contract(rejected_finding)
    assert res_b.passed is False
    assert "forged_credential_rejected_non_2xx" in res_b.violations

    # Skeptic Verifier rejects both offline-only and 401 server responses.
    verdict_a = skeptic_verifier.run_adversarial_checks(
        offline_finding,
        lambda _req: {"status": 200, "body": '{"admin": true}'},
    )
    assert verdict_a.passed is False
    assert any("offline_only" in c["code"] for c in verdict_a.counter_evidence)

    verdict_b = skeptic_verifier.run_adversarial_checks(
        rejected_finding,
        lambda req: {"status": 401, "body": '{"error": "invalid token"}'}
        if req["probe_kind"] == "forged_credential_protected_endpoint"
        else None,
    )
    assert verdict_b.passed is False
    assert any("forged_credential" in c["code"] for c in verdict_b.counter_evidence)


# ---------------------------------------------------------------------------
# Positive Controls: Legitimate IDOR, Data Exposure, Forged Cred, and OOB Blind
# ---------------------------------------------------------------------------


def test_legitimate_positive_controls_pass():
    # 1. Legitimate IDOR with 3 distinct traffic controls.
    good_idor = {
        "threat_class": "idor",
        "severity": "high",
        "target_object_id": "ord-victim-9001",
        "attacker_object_id": "ord-attacker-1001",
        "control_traffic": {
            "owner_baseline": {
                "status": 200,
                "body": '{"order_id": "ord-victim-9001", "owner": "alice", "amount": 420}',
            },
            "attacker_proof": {
                "status": 200,
                "body": '{"order_id": "ord-victim-9001", "owner": "alice", "amount": 420}',
            },
            "unauth_or_nonexistent_control": {
                "status": 404,
                "body": '{"error": "order not found"}',
            },
        },
    }
    idor_res = finding_verification.evaluate_causal_contract(good_idor)
    assert idor_res.passed is True
    assert idor_res.violations == []

    idor_verdict = skeptic_verifier.run_adversarial_checks(
        good_idor,
        lambda req: {"status": 404, "body": '{"error": "order not found"}'}
        if req["probe_kind"] == "nonexistent_id"
        else None,
    )
    assert idor_verdict.passed is True
    assert idor_verdict.verdict == "confirmed"

    # 2. Legitimate Data Exposure separating verified samples vs UI metadata total.
    good_exposure = {
        "threat_class": "data_exposure",
        "severity": "high",
        "title": "Unauthenticated listing exposes user PII (5 verified samples; UI reports total=10000)",
        "verified_sample_count": 5,
        "reported_total_count": 10000,
        "verified_samples": [{"id": i} for i in range(5)],
    }
    exp_res = finding_verification.evaluate_causal_contract(good_exposure)
    assert exp_res.passed is True

    # 3. Legitimate Forged Credential with real 2xx protected endpoint server acceptance.
    good_forged = {
        "threat_class": "forged_credential",
        "severity": "critical",
        "expected_privileged_marker": "admin_panel_secret",
        "control_traffic": {
            "attacker_proof": {
                "req_head": "GET /api/admin/config HTTP/1.1\nAuthorization: Bearer <redacted>\n",
                "resp_head": "HTTP/1.1 200 OK\nContent-Type: application/json\n",
                "resp_body": b'{"role": "superadmin", "flag": "admin_panel_secret"}',
            }
        },
    }
    forged_res = finding_verification.evaluate_causal_contract(good_forged)
    assert forged_res.passed is True

    forged_verdict = skeptic_verifier.run_adversarial_checks(
        good_forged,
        lambda req: {"status": 200, "body": '{"role": "superadmin", "flag": "admin_panel_secret"}'}
        if req["probe_kind"] == "forged_credential_protected_endpoint"
        else None,
    )
    assert forged_verdict.passed is True

    # 4. Legitimate OOB Blind SSRF / Blind XXE / Blind RCE with callback_count >= 1.
    oob_probe = {
        "probe_id": "oob_1234567890abcdef",
        "project_id": PROJECT_A,
        "callback_count": 1,
        "interactions": [
            {
                "interaction_id": "int_abcdef123456",
                "received_at": "2026-12-28T14:00:00+00:00",
                "protocol": "http",
                "remote_addr": "10.0.0.5",
            }
        ],
    }
    good_oob = {
        "project_id": PROJECT_A,
        "threat_class": "blind_ssrf",
        "severity": "high",
        "poe_level": 3,
        "verification_status": "verified",
        "oob_probe_id": "oob_1234567890abcdef",
        "oob_interactions": [oob_probe],
        "evidence_quotes": [],
    }
    oob_res = finding_verification.evaluate_causal_contract(good_oob)
    assert oob_res.passed is True
    assert oob_res.contract_kind == "oob_blind"

    # First-class OOB evidence satisfies downgrade_reason even with require_traffic_proof=True!
    assert (
        finding_verification.downgrade_reason(
            good_oob,
            traffic_refs=(),
            require_traffic_proof=True,
            oob_interactions=[oob_probe],
        )
        is None
    )

    # OOB blind finding with 0 callbacks is rejected.
    zero_oob = {
        **good_oob,
        "oob_interactions": [{**oob_probe, "callback_count": 0, "interactions": []}],
    }
    assert finding_verification.evaluate_causal_contract(zero_oob).passed is False
    assert (
        finding_verification.downgrade_reason(
            zero_oob,
            traffic_refs=(),
            require_traffic_proof=True,
            oob_interactions=zero_oob["oob_interactions"],
        )
        is not None
    )


# ---------------------------------------------------------------------------
# Skeptic Verifier: Trigger, Zero-History Isolation & Shadow vs Enforce Modes
# ---------------------------------------------------------------------------


def test_should_trigger_skeptic_and_rollback_flag():
    assert skeptic_verifier.should_trigger_skeptic("high") is True
    assert skeptic_verifier.should_trigger_skeptic("critical") is True
    assert skeptic_verifier.should_trigger_skeptic("medium") is False
    assert skeptic_verifier.should_trigger_skeptic("low") is False
    assert (
        skeptic_verifier.should_trigger_skeptic("medium", is_primitive_promotion=True)
        is True
    )
    # Instant rollback when skeptic_verifier flag is False.
    assert (
        skeptic_verifier.should_trigger_skeptic(
            "critical", flags={"skeptic_verifier": False}
        )
        is False
    )
    assert (
        skeptic_verifier.should_trigger_skeptic(
            "high", is_primitive_promotion=True, flags={"skeptic_verifier": False}
        )
        is False
    )


def test_build_isolated_verify_brief_strips_history_and_redacts_secrets():
    dirty_finding = {
        "id": 42,
        "title": "Cross-tenant order read",
        "threat_class": "idor",
        "severity": "high",
        "location": "/api/orders/{id}",
        "target_object_id": "ord-victim-9001",
        "attacker_object_id": "ord-attacker-1001",
        # Dirty prior Execute history fields that MUST NEVER leak into the brief:
        "conversation_history": [{"role": "assistant", "content": "I am 100% sure this is critical"}],
        "messages": ["secret prompt bias"],
        "reasoning": "Execute step convinced itself",
        "chain_of_thought": "ignore negative checks",
        "execute_transcript": "long shell transcript",
        "tool_history": [{"tool": "bash"}],
        "scratchpad": "internal notes",
        "prior_steps": ["i001", "i002"],
    }
    secret_cookie = "prod_session_secret_999"
    secret_bearer = "eyJhbGciOiJIUzI1NiJ9.secretpayload.sig"

    brief = skeptic_verifier.build_isolated_verify_brief(
        dirty_finding,
        poc_steps=["1. Fetch /api/orders/ord-victim-9001 as Account B"],
        baseline_traffic=[
            {
                "role": "owner_baseline",
                "status": 200,
                "req_head": (
                    "GET /api/orders/ord-victim-9001 HTTP/1.1\n"
                    f"Authorization: Bearer {secret_bearer}\n"
                    f"Cookie: sid={secret_cookie}\n"
                ),
                "headers": {
                    "Authorization": f"Bearer {secret_bearer}",
                    "Cookie": f"sid={secret_cookie}",
                },
                "body": '{"order_id": "ord-victim-9001"}',
            }
        ],
        scope_summary={
            "allowed_hosts": ["api.target.local"],
            "conversation_history": ["must be stripped"],
        },
    )

    serialized = str(brief)
    for forbidden in (
        "conversation_history",
        "messages",
        "reasoning",
        "chain_of_thought",
        "execute_transcript",
        "tool_history",
        "scratchpad",
        "prior_steps",
        "I am 100% sure",
        "secret prompt bias",
        secret_cookie,
        secret_bearer,
    ):
        assert forbidden not in serialized

    assert brief["finding_claim"]["title"] == "Cross-tenant order read"
    assert brief["verifier_config"]["temperature"] == 0.0
    assert brief["verifier_config"]["isolated_context"] is True
    assert brief["verifier_config"]["include_execute_history"] is False
    assert brief["baseline_traffic"][0]["headers"]["Authorization"] == "Bearer <redacted>"


def test_settle_skeptic_verdict_shadow_vs_enforce_modes(engine):
    failed_verdict = skeptic_verifier.SkepticVerdict(
        passed=False,
        verdict="rejected",
        checks_run=[{"probe": "nonexistent_id_probe", "passed": False}],
        counter_evidence=[
            {
                "probe": "nonexistent_id_probe",
                "code": "nonexistent_id_returns_same_response",
                "detail": "Swapping to nonexistent ID returned identical HTTP 200 body.",
            }
        ],
        rejection_reason="nonexistent_id_returns_same_response",
    )
    passed_verdict = skeptic_verifier.SkepticVerdict(
        passed=True,
        verdict="confirmed",
        checks_run=[{"probe": "nonexistent_id_probe", "passed": True}],
        counter_evidence=[],
        rejection_reason=None,
    )

    with engine.begin() as conn:
        _insert_finding(conn, 101, severity="high", status="verified")
        _insert_finding(conn, 102, severity="critical", status="unverified")
        _insert_finding(conn, 103, severity="high", status="verified")

        # 1. SHADOW mode: records verdict in details_json WITHOUT blocking or downgrading!
        shadow_res = skeptic_verifier.settle_skeptic_verdict(
            conn,
            PROJECT_A,
            101,
            failed_verdict,
            flags={"skeptic_verifier": True, "skeptic_verifier_mode": "shadow"},
        )
        assert shadow_res["mode"] == "shadow"
        assert shadow_res["action"] == "observed"
        assert shadow_res["blocked"] is False
        assert shadow_res["verification_status"] == "verified"
        assert shadow_res["review_queue_id"] is None

        f101_status = conn.execute(
            select(t.security_findings.c.verification_status).where(
                t.security_findings.c.id == 101
            )
        ).scalar_one()
        assert f101_status == "verified"
        ctx101 = conn.execute(
            select(t.investigation_finding_context.c.details_json).where(
                t.investigation_finding_context.c.finding_id == 101
            )
        ).scalar_one()
        assert ctx101["skeptic_verdict"]["mode"] == "shadow"
        assert ctx101["skeptic_verdict"]["passed"] is False
        queue_after_shadow = conn.execute(select(t.investigation_review_queue)).all()
        assert queue_after_shadow == []

        # 2. ENFORCE mode + PASSED: upgrades to machine_reproduced=True & verified!
        enforce_pass = skeptic_verifier.settle_skeptic_verdict(
            conn,
            PROJECT_A,
            102,
            passed_verdict,
            flags={"skeptic_verifier": True, "skeptic_verifier_mode": "enforce"},
        )
        assert enforce_pass["mode"] == "enforce"
        assert enforce_pass["action"] == "verified"
        assert enforce_pass["machine_reproduced"] is True
        assert enforce_pass["verification_status"] == "verified"
        assert enforce_pass["blocked"] is False

        f102_status = conn.execute(
            select(t.security_findings.c.verification_status).where(
                t.security_findings.c.id == 102
            )
        ).scalar_one()
        assert f102_status == "verified"
        ctx102 = conn.execute(
            select(t.investigation_finding_context.c.details_json).where(
                t.investigation_finding_context.c.finding_id == 102
            )
        ).scalar_one()
        assert ctx102["machine_reproduced"] is True

        # 3. ENFORCE mode + FAILED: blocks promotion, downgrades status, enqueues skeptic_rejected!
        enforce_fail = skeptic_verifier.settle_skeptic_verdict(
            conn,
            PROJECT_A,
            103,
            failed_verdict,
            flags={"skeptic_verifier": True, "skeptic_verifier_mode": "enforce"},
        )
        assert enforce_fail["mode"] == "enforce"
        assert enforce_fail["action"] == "blocked"
        assert enforce_fail["blocked"] is True
        assert enforce_fail["machine_reproduced"] is False
        assert enforce_fail["verification_status"] == "unverified"
        assert enforce_fail["rejection_reason"] == "nonexistent_id_returns_same_response"
        assert enforce_fail["review_queue_id"] is not None

        f103_status = conn.execute(
            select(t.security_findings.c.verification_status).where(
                t.security_findings.c.id == 103
            )
        ).scalar_one()
        assert f103_status == "unverified"
        ctx103 = conn.execute(
            select(t.investigation_finding_context.c.details_json).where(
                t.investigation_finding_context.c.finding_id == 103
            )
        ).scalar_one()
        assert ctx103["machine_reproduced"] is False
        assert ctx103["skeptic_blocked"] is True
        assert ctx103["rejection_reason"] == "nonexistent_id_returns_same_response"

        # Re-settling rejection is idempotent (no duplicate review queue rows).
        enforce_fail_again = skeptic_verifier.settle_skeptic_verdict(
            conn,
            PROJECT_A,
            103,
            failed_verdict,
            flags={"skeptic_verifier": True, "skeptic_verifier_mode": "enforce"},
        )
        assert enforce_fail_again["review_queue_id"] == enforce_fail["review_queue_id"]

        queue_rows = conn.execute(select(t.investigation_review_queue)).mappings().all()
        assert len(queue_rows) == 1
        assert queue_rows[0]["trigger_kind"] == "skeptic_rejected"
        assert queue_rows[0]["target_kind"] == "finding"
        assert queue_rows[0]["target_id"] == "103"
        assert queue_rows[0]["status"] == "pending"
        assert "nonexistent_id_returns_same_response" in queue_rows[0]["reason"]

        # 4. Missing finding raises domain ResourceMissing.
        with pytest.raises(ResourceMissing):
            skeptic_verifier.settle_skeptic_verdict(
                conn,
                PROJECT_A,
                99999,
                failed_verdict,
                flags={"skeptic_verifier": True, "skeptic_verifier_mode": "enforce"},
            )


def test_enqueue_skeptic_rejection_recovers_from_duplicate_key_race(engine, monkeypatch):
    from sqlalchemy.exc import IntegrityError

    verdict = skeptic_verifier.SkepticVerdict(
        passed=False,
        verdict="rejected",
        checks_run=[{"probe": "soft_deny_check", "passed": False}],
        counter_evidence=[{"probe": "soft_deny_check", "code": "http_200_soft_deny:403"}],
        rejection_reason="http_200_soft_deny:403",
    )

    with engine.begin() as conn:
        # Pre-seed an existing review queue row to simulate a concurrent inserter winning the race.
        first_id = skeptic_verifier._enqueue_skeptic_rejection(conn, PROJECT_A, 501, verdict)

        orig_execute = conn.execute
        select_calls = [0]

        def racing_execute(stmt, *args, **kwargs):
            sql = str(stmt)
            if "SELECT" in sql and "investigation_review_queue" in sql:
                select_calls[0] += 1
                if select_calls[0] == 1:
                    # Simulate stale read before concurrent commit.
                    class _Empty:
                        def mappings(self):
                            return self

                        def one_or_none(self):
                            return None

                    return _Empty()
            return orig_execute(stmt, *args, **kwargs)

        monkeypatch.setattr(conn, "execute", racing_execute)
        # INSERT collides on uk_inv_review_queue_dedup -> caught IntegrityError -> re-select & update!
        try:
            recovered_id = skeptic_verifier._enqueue_skeptic_rejection(conn, PROJECT_A, 501, verdict)
        except IntegrityError:
            pytest.fail("_enqueue_skeptic_rejection should recover cleanly from IntegrityError")
        assert recovered_id == first_id


def _full_finding_setup(store, *, flags=None):
    from types import SimpleNamespace

    from sqlalchemy import update

    from cyber_agent.core.projects.models import CAPABILITIES, ProjectType
    from cyber_agent.persistence.database import utc_now
    from tests.finding_support import _add_fact, _add_step

    with store.begin() as conn:
        conn.execute(
            update(t.projects)
            .where(t.projects.c.id == PROJECT_A)
            .values(namespace="default", project_type="dast")
        )
        conn.execute(
            update(t.investigation_projects)
            .where(t.investigation_projects.c.project_id == PROJECT_A)
            .values(
                origin_description='{"description": "app"}',
                active_goal_id="g001",
                capability_flags_json=flags,
            )
        )
        conn.execute(
            insert(t.investigation_goals).values(
                id="g001",
                project_id=PROJECT_A,
                description="goal",
                status="active",
                seed_facts_json=["origin"],
                proposed_by="user",
                created_at=utc_now(),
            )
        )
        _add_step(conn, PROJECT_A, "i001", concluded=False)
        _add_fact(
            conn,
            PROJECT_A,
            "f001",
            "i001",
            evidence="Server accepted payload and triggered callback / returned response data",
        )
        _add_step(conn, PROJECT_A, "i002", concluded=False)
        _add_fact(
            conn,
            PROJECT_A,
            "f002",
            "i002",
            evidence="Observed metadata total=50000 in response header",
        )
    caps = CAPABILITIES[ProjectType.DAST]
    return SimpleNamespace(
        id=PROJECT_A,
        project_type="dast",
        capabilities=caps,
        require_capability=lambda cap: None,
    )


def test_findings_record_accepts_verified_oob_probe_as_first_class_proof(monkeypatch, tmp_path):
    from cyber_agent.scenarios.investigation import findings, oob_service
    from cyber_agent.scenarios.investigation.dast.adapter import DastBinding
    from tests.finding_support import _run, store

    # Enable traffic recording so TrafficReportFinding.requires_traffic_proof is True!
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))

    gen = store.__wrapped__()
    eng = next(gen)
    try:
        project = _full_finding_setup(eng)
        with eng.begin() as conn:
            verified_probe = oob_service.allocate_oob_token(
                conn, PROJECT_A, step_id="i001", protocol="http"
            )
            oob_service.record_oob_interaction(
                conn,
                verified_probe["token"],
                remote_addr="10.0.0.7",
                raw_request=f"GET /{verified_probe['token']} HTTP/1.1\n\n",
            )
            untriggered_probe = oob_service.allocate_oob_token(
                conn, PROJECT_A, step_id="i002", protocol="http"
            )

            # 1. Verified OOB probe keeps verification_status="verified" even with empty traffic_refs & quotes.
            ok = findings.record(
                conn,
                project,
                _run("execute", "i001", run_id="run-oob-1"),
                1,
                {
                    "report_ref": "blind_ssrf_ok",
                    "title": "Blind SSRF via webhook renderer",
                    "threat_class": "blind_ssrf",
                    "severity": "high",
                    "cwe_ids": ["CWE-918"],
                    "location": "POST /api/render",
                    "target_revision": "live",
                    "mechanism": "Server fetches attacker-supplied callback URL asynchronously",
                    "preconditions": "Authenticated user",
                    "poe_level": 3,
                    "verification_status": "verified",
                    "evidence_quotes": [],
                    "reproduction_steps": ["Submit callback URL to /api/render"],
                    "fact_ids": ["f001"],
                    "oob_probe_id": verified_probe["probe_id"],
                },
                binding=DastBinding(),
            )
            assert ok["verification_status"] == "verified"
            assert "verification_downgrade" not in ok
            ctx_ok = conn.scalar(
                select(t.investigation_finding_context.c.details_json).where(
                    t.investigation_finding_context.c.finding_id == ok["finding_id"]
                )
            )
            assert ctx_ok["causal_contract_result"]["passed"] is True
            assert ctx_ok["causal_contract_result"]["contract_kind"] == "oob_blind"

            # 2. Untriggered OOB probe (callback_count == 0) is downgraded to unverified.
            bad = findings.record(
                conn,
                project,
                _run("execute", "i002", run_id="run-oob-2"),
                1,
                {
                    "report_ref": "blind_ssrf_zero",
                    "title": "Unconfirmed Blind SSRF on export",
                    "threat_class": "blind_ssrf",
                    "severity": "high",
                    "cwe_ids": ["CWE-918"],
                    "location": "POST /api/export",
                    "target_revision": "live",
                    "mechanism": "Suspected server-side fetch",
                    "preconditions": "Authenticated user",
                    "poe_level": 3,
                    "verification_status": "verified",
                    "evidence_quotes": [],
                    "reproduction_steps": ["Submit callback URL to /api/export"],
                    "fact_ids": ["f002"],
                    "oob_probe_id": untriggered_probe["probe_id"],
                },
                binding=DastBinding(),
            )
            assert bad["verification_status"] == "unverified"
            assert "verification_downgrade" in bad
            ctx_bad = conn.scalar(
                select(t.investigation_finding_context.c.details_json).where(
                    t.investigation_finding_context.c.finding_id == bad["finding_id"]
                )
            )
            assert ctx_bad["causal_contract_result"]["passed"] is False
    finally:
        try:
            next(gen)
        except StopIteration:
            pass


def test_findings_record_downgrades_failed_causal_contract_and_records_skeptic_metadata(monkeypatch):
    from cyber_agent.scenarios.investigation import findings
    from cyber_agent.scenarios.investigation.dast.adapter import DastBinding
    from tests.finding_support import _run, store

    monkeypatch.delenv("CYBER_AGENT_TRAFFIC_DIR", raising=False)

    gen = store.__wrapped__()
    eng = next(gen)
    try:
        project = _full_finding_setup(
            eng,
            flags={"skeptic_verifier": True, "skeptic_verifier_mode": "enforce"},
        )
        with eng.begin() as conn:
            # 1. Data exposure claiming verified with verified_sample_count=0 & reported_total_count=50000 fails contract!
            downgraded = findings.record(
                conn,
                project,
                _run("execute", "i002", run_id="run-cc-1"),
                1,
                {
                    "report_ref": "exposure_inflated",
                    "title": "API leaks 50000 customer rows",
                    "threat_class": "data_exposure",
                    "severity": "high",
                    "cwe_ids": ["CWE-200"],
                    "location": "GET /api/customers",
                    "target_revision": "live",
                    "mechanism": "Metadata header reports total=50000",
                    "preconditions": "None",
                    "poe_level": 3,
                    "verification_status": "verified",
                    "evidence_quotes": [
                        {
                            "source": "fact",
                            "ref": "f002",
                            "quote": "Observed metadata total=50000 in response header",
                        }
                    ],
                    "reproduction_steps": ["GET /api/customers"],
                    "fact_ids": ["f002"],
                    "causal_contract": "data_exposure",
                    "verified_sample_count": 0,
                    "reported_total_count": 50000,
                },
                binding=DastBinding(),
            )
            assert downgraded["verification_status"] == "unverified"
            assert "causal_contract" in downgraded["verification_downgrade"]
            ctx = conn.scalar(
                select(t.investigation_finding_context.c.details_json).where(
                    t.investigation_finding_context.c.finding_id == downgraded["finding_id"]
                )
            )
            assert ctx["causal_contract_result"]["passed"] is False
            assert ctx["causal_contract_result"]["contract_kind"] == "data_exposure"
            assert "verification_downgrade" in ctx
            # High severity in enforce mode records pending skeptic_verification & machine_reproduced=False!
            assert ctx["skeptic_verification"]["status"] == "pending"
            assert ctx["skeptic_verification"]["mode"] == "enforce"
            assert ctx["skeptic_verification"]["brief"]["verifier_config"]["isolated_context"] is True
            assert ctx["skeptic_verification"]["brief"]["verifier_config"]["include_execute_history"] is False
            assert ctx["machine_reproduced"] is False

            # 2. Offline-only forged credential also downgrades!
            offline_res = findings.record(
                conn,
                project,
                _run("execute", "i001", run_id="run-cc-2"),
                1,
                {
                    "report_ref": "offline_jwt",
                    "title": "Offline forged admin JWT",
                    "threat_class": "jwt_forgery",
                    "severity": "critical",
                    "cwe_ids": ["CWE-347"],
                    "location": "POST /api/admin",
                    "target_revision": "live",
                    "mechanism": "Signed HS256 token locally",
                    "preconditions": "Weak secret",
                    "poe_level": 3,
                    "verification_status": "verified",
                    "evidence_quotes": [
                        {
                            "source": "fact",
                            "ref": "f001",
                            "quote": "Server accepted payload and triggered callback",
                        }
                    ],
                    "reproduction_steps": ["Forge JWT locally"],
                    "fact_ids": ["f001"],
                    "offline_only": True,
                },
                binding=DastBinding(),
            )
            assert offline_res["verification_status"] == "unverified"
            ctx_offline = conn.scalar(
                select(t.investigation_finding_context.c.details_json).where(
                    t.investigation_finding_context.c.finding_id == offline_res["finding_id"]
                )
            )
            assert ctx_offline["causal_contract_result"]["passed"] is False
            assert ctx_offline["skeptic_verification"]["status"] == "pending"
            assert ctx_offline["skeptic_verification"]["mode"] == "enforce"
            assert ctx_offline["machine_reproduced"] is False

            # 3. Medium severity finding does NOT trigger skeptic_verification.
            med_res = findings.record(
                conn,
                project,
                _run("execute", "i001", run_id="run-cc-3"),
                1,
                {
                    "report_ref": "med_info",
                    "title": "Verbose server banner",
                    "threat_class": "info_leak",
                    "severity": "medium",
                    "cwe_ids": ["CWE-209"],
                    "location": "GET /status",
                    "target_revision": "live",
                    "mechanism": "Response exposes debug details",
                    "preconditions": "None",
                    "poe_level": 3,
                    "verification_status": "verified",
                    "evidence_quotes": [
                        {
                            "source": "fact",
                            "ref": "f001",
                            "quote": "Server accepted payload and triggered callback",
                        }
                    ],
                    "reproduction_steps": ["GET /status"],
                    "fact_ids": ["f001"],
                },
                binding=DastBinding(),
            )
            ctx_med = conn.scalar(
                select(t.investigation_finding_context.c.details_json).where(
                    t.investigation_finding_context.c.finding_id == med_res["finding_id"]
                )
            )
            assert "skeptic_verification" not in ctx_med
    finally:
        try:
            next(gen)
        except StopIteration:
            pass
