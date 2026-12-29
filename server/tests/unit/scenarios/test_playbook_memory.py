"""Unit tests for Verified Playbook Memory, Shadow Regression Gate, and Cross-Project Retest Knowledge."""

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
)
from sqlalchemy.pool import StaticPool

from cyber_agent.core.errors import (
    InvalidInput,
    PermissionDenied,
    ResourceMissing,
    StateConflict,
)
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import eval_benchmark
from cyber_agent.scenarios.investigation import playbook_memory as pm

NS_ALPHA = "tenant_alpha"
NS_BETA = "tenant_beta"
REALM_MAIN = "realm_corp_main"
REALM_OTHER = "realm_corp_other"

PROJ_A1 = "proj_alpha_v1"
PROJ_A2 = "proj_alpha_v2"
PROJ_A_OTHER_REALM = "proj_alpha_other_realm"
PROJ_BETA = "proj_beta_v1"

MIRRORED_TABLES = (
    t.projects,
    t.investigation_projects,
    t.investigation_assets,
    t.investigation_project_assets,
    t.investigation_asset_observations,
    t.investigation_playbooks,
)


@pytest.fixture
def engine():
    eng = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    metadata = MetaData()
    for source in MIRRORED_TABLES:
        columns, constraints = [], []
        for col in source.c:
            kind = Integer() if col.name == "pk_id" else col.type.as_generic()
            if hasattr(kind, "collation"):
                kind.collation = None
            columns.append(
                Column(
                    col.name,
                    kind,
                    primary_key=col.primary_key,
                    nullable=True,
                )
            )
        for constraint in source.constraints:
            if isinstance(constraint, UniqueConstraint) and len(constraint.columns) > 1:
                constraints.append(
                    UniqueConstraint(
                        *[c.name for c in constraint.columns],
                        name=constraint.name,
                    )
                )
        Table(source.name, metadata, *columns, *constraints)
    metadata.create_all(eng)
    return eng


def _valid_provenance(**overrides):
    base = {
        "skeptic_verified": True,
        "human_confirmed": True,
        "origin": "sanitized_tactic_distillation",
        "cwe_ids": ["CWE-639"],
    }
    base.update(overrides)
    return base


def _valid_content(**overrides):
    base = {
        "summary": "Check object-level authorization with cross-account token swap.",
        "steps": [
            "Send GET /api/v1/orders/{id} using Authorization: Bearer <ACCOUNT_B_TOKEN>",
            "Compare response against unauthenticated/nonexistent control",
        ],
        "headers": {
            "authorization": "<ACCOUNT_B_TOKEN>",
            "cookie": "{{SESSION_COOKIE}}",
        },
    }
    base.update(overrides)
    return base


def _baseline_metrics(**overrides):
    base = {
        "model_version": "model-v1",
        "policy_version": "policy-v1",
        "budget_limit": 100_000,
        "detected_positives": 4,
        "total_positives": 8,
        "false_positives": 1,
        "total_negative_controls": 8,
        "net_tokens": 40_000,
        "wall_clock_minutes": 16.0,
    }
    base.update(overrides)
    return base


def _seed_project(conn, *, project_id: str, namespace: str, realm_id: str) -> None:
    now = datetime.now(UTC)
    conn.execute(
        insert(t.projects).values(
            id=project_id,
            namespace=namespace,
            project_type="dast",
            title=f"Project {project_id}",
            status="active",
            execution_seconds=0,
            created_at=now,
            updated_at=now,
        )
    )
    conn.execute(
        insert(t.investigation_projects).values(
            project_id=project_id,
            phase="solving",
            runtime_version=1,
            active_goal_id="g001",
            origin_description="scope",
            asset_realm=realm_id,
            frontier_revision=1,
            asset_revision=1,
        )
    )


def _seed_asset(
    conn,
    *,
    asset_id: str,
    namespace: str,
    realm_id: str,
    kind: str = "endpoint",
    label: str,
    digest: str,
) -> None:
    now = datetime.now(UTC)
    conn.execute(
        insert(t.investigation_assets).values(
            id=asset_id,
            namespace=namespace,
            realm_id=realm_id,
            kind=kind,
            identity_version=1,
            identity_digest=digest,
            identity_json={"label": label},
            label=label,
            created_at=now,
        )
    )


def _attach_asset(
    conn,
    *,
    project_id: str,
    asset_id: str,
    role: str = "target",
    scope_status: str = "in_scope",
    observations: list[dict] | None = None,
) -> None:
    now = datetime.now(UTC)
    conn.execute(
        insert(t.investigation_project_assets).values(
            project_id=project_id,
            asset_id=asset_id,
            role=role,
            scope_status=scope_status,
            first_seen_at=now,
            last_seen_at=now,
        )
    )
    for idx, attrs in enumerate(observations or (), start=1):
        conn.execute(
            insert(t.investigation_asset_observations).values(
                id=f"obs_{project_id}_{asset_id}_{idx}",
                project_id=project_id,
                asset_id=asset_id,
                run_id="run_1",
                attempt=1,
                intent_id="intent_1",
                source_kind="passive_traffic",
                summary="observed",
                attributes_json=attrs,
                created_at=now,
            )
        )


# ---------------------------------------------------------------------------
# 1. Admission Provenance Gate
# ---------------------------------------------------------------------------


def test_propose_playbook_requires_dual_verified_provenance(engine):
    with engine.begin() as conn:
        created = pm.propose_playbook(
            conn,
            NS_ALPHA,
            playbook_kind="tactic",
            tech_stack=["Spring-Boot", "Nginx", "spring-boot"],
            waf_type="Cloudflare",
            auth_arch="JWT-SSO",
            title="Spring Gateway Path Normalization AuthZ Check",
            content=_valid_content(),
            provenance=_valid_provenance(),
        )
        assert created["id"].startswith("pb_")
        assert created["namespace"] == NS_ALPHA
        assert created["status"] == "candidate"
        assert created["tech_stack"] == "spring-boot,nginx"
        assert created["waf_type"] == "cloudflare"
        assert created["auth_arch"] == "jwt-sso"
        assert created["shadow_eval"] is None

        # Reject missing or False skeptic_verified
        with pytest.raises(InvalidInput, match="skeptic_verified"):
            pm.propose_playbook(
                conn,
                NS_ALPHA,
                playbook_kind="tactic",
                tech_stack="nginx",
                title="Unverified tactic",
                content=_valid_content(),
                provenance=_valid_provenance(skeptic_verified=False),
            )

        # Reject missing or False human_confirmed
        with pytest.raises(InvalidInput, match="human_confirmed"):
            pm.propose_playbook(
                conn,
                NS_ALPHA,
                playbook_kind="tactic",
                tech_stack="nginx",
                title="Unconfirmed tactic",
                content=_valid_content(),
                provenance=_valid_provenance(human_confirmed=False),
            )

        # Reject invalid playbook_kind
        with pytest.raises(InvalidInput, match="playbook_kind"):
            pm.propose_playbook(
                conn,
                NS_ALPHA,
                playbook_kind="raw_exploit",
                tech_stack="nginx",
                title="Invalid kind",
                content=_valid_content(),
                provenance=_valid_provenance(),
            )


# ---------------------------------------------------------------------------
# 2. Zero-PII / Zero-Secret Redaction Gate
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "mutator", "secret_fragment"),
    [
        (
            "raw_cookie_header",
            lambda: _valid_content(steps=["Replay with Cookie: sid=live_session_99887766"]),
            "live_session_99887766",
        ),
        (
            "session_cookie_value",
            lambda: _valid_content(steps=["Send JSESSIONID=9F8E7D6C5B4A3210"]),
            "9F8E7D6C5B4A3210",
        ),
        (
            "authorization_bearer",
            lambda: _valid_content(steps=["Authorization: Bearer tok_super_secret_987654321"]),
            "tok_super_secret_987654321",
        ),
        (
            "jwt_literal",
            lambda: _valid_content(
                summary="Use eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.signaturevalue123"
            ),
            "eyJhbGciOiJIUzI1NiJ9",
        ),
        (
            "cloud_aksk",
            lambda: _valid_content(summary="Found key AKIAIOSFODNN7EXAMPLE in bundle"),
            "AKIAIOSFODNN7EXAMPLE",
        ),
        (
            "private_key_pem",
            lambda: _valid_content(summary="-----BEGIN RSA PRIVATE KEY-----\nMIIE..."),
            "BEGIN RSA PRIVATE KEY",
        ),
        (
            "password_literal",
            lambda: _valid_content(summary="Login using password=Hunter2Secret!"),
            "Hunter2Secret!",
        ),
        (
            "email_pii",
            lambda: _valid_content(summary="Account owner is alice.smith@acme-corp.com"),
            "alice.smith@acme-corp.com",
        ),
        (
            "private_ip",
            lambda: _valid_content(summary="Pivot to internal host 10.24.18.9:8080"),
            "10.24.18.9",
        ),
        (
            "internal_project_id",
            lambda: _valid_content(summary="Observed in proj_internal_98765"),
            "proj_internal_98765",
        ),
        (
            "sensitive_dict_key_concrete",
            lambda: _valid_content(headers={"authorization": "raw-token-value"}),
            "raw-token-value",
        ),
        (
            "sensitive_dict_key_nested_obj",
            lambda: _valid_content(headers={"cookies": {"session": "abc123"}}),
            "abc123",
        ),
    ],
)
def test_propose_playbook_rejects_secrets_tokens_cookies_and_pii(
    engine, label, mutator, secret_fragment
):
    with engine.begin() as conn:
        with pytest.raises(InvalidInput, match="zero-PII/redaction gate") as exc_info:
            pm.propose_playbook(
                conn,
                NS_ALPHA,
                playbook_kind="tactic",
                tech_stack="spring-boot",
                title=f"Leaking playbook ({label})",
                content=mutator(),
                provenance=_valid_provenance(),
            )
        # Error message must never echo raw secret values.
        assert secret_fragment not in str(exc_info.value)


def test_propose_playbook_rejects_sensitive_data_in_title_and_provenance(engine):
    with engine.begin() as conn:
        with pytest.raises(InvalidInput, match="title"):
            pm.propose_playbook(
                conn,
                NS_ALPHA,
                playbook_kind="tactic",
                tech_stack="nginx",
                title="Exploit for 192.168.10.42 admin panel",
                content=_valid_content(),
                provenance=_valid_provenance(),
            )

        with pytest.raises(InvalidInput, match="provenance"):
            pm.propose_playbook(
                conn,
                NS_ALPHA,
                playbook_kind="tactic",
                tech_stack="nginx",
                title="Clean title",
                content=_valid_content(),
                provenance=_valid_provenance(source_project_id="proj_abc123456"),
            )


def test_propose_playbook_accepts_explicit_redaction_placeholders(engine):
    with engine.begin() as conn:
        pb = pm.propose_playbook(
            conn,
            NS_ALPHA,
            playbook_kind="tactic",
            tech_stack="express",
            title="Placeholder-only AuthZ Playbook",
            content={
                "authorization": "<ACCOUNT_B_TOKEN>",
                "cookie": "{{SESSION_COOKIE}}",
                "api_key": "REDACTED",
                "password": "[REDACTED]",
                "secret": "*****",
                "steps": [
                    "Send Authorization: Bearer <ACCOUNT_B_TOKEN>",
                    "Send Cookie: <SESSION_COOKIE>",
                ],
            },
            provenance=_valid_provenance(),
        )
        assert pb["status"] == "candidate"


# ---------------------------------------------------------------------------
# 3. Shadow Regression Gate & Activation Guard
# ---------------------------------------------------------------------------


def test_shadow_gate_passes_on_detection_gain_and_allows_activation(engine):
    with engine.begin() as conn:
        pb = pm.propose_playbook(
            conn,
            NS_ALPHA,
            playbook_kind="tactic",
            tech_stack="spring-boot",
            title="IDOR Pre-screen Tactic",
            content=_valid_content(),
            provenance=_valid_provenance(),
        )
        # Cannot activate before shadow pass
        with pytest.raises(StateConflict, match="evaluate_playbook_shadow"):
            pm.activate_playbook(conn, NS_ALPHA, pb["id"])

        evaluated = pm.evaluate_playbook_shadow(
            conn,
            NS_ALPHA,
            pb["id"],
            baseline_metrics=_baseline_metrics(),
            candidate_metrics=_baseline_metrics(
                detected_positives=6,
                false_positives=1,
            ),
        )
        assert evaluated["status"] == "shadow_passed"
        assert evaluated["shadow_eval"]["passed"] is True
        assert evaluated["shadow_eval"]["deltas"]["detection_gain"] == pytest.approx(0.25)
        assert evaluated["shadow_eval"]["deltas"]["fp_delta"] == pytest.approx(0.0)

        activated = pm.activate_playbook(conn, NS_ALPHA, pb["id"])
        assert activated["status"] == "active"
        # Idempotent re-activation
        assert pm.activate_playbook(conn, NS_ALPHA, pb["id"])["status"] == "active"


def test_shadow_gate_passes_on_token_cost_reduction_and_auto_activate(engine):
    with engine.begin() as conn:
        pb = pm.propose_playbook(
            conn,
            NS_ALPHA,
            playbook_kind="tactic",
            tech_stack="django",
            title="Token-efficient Replay Tactic",
            content=_valid_content(),
            provenance=_valid_provenance(),
        )
        evaluated = pm.evaluate_playbook_shadow(
            conn,
            NS_ALPHA,
            pb["id"],
            baseline_metrics=_baseline_metrics(net_tokens=40_000, wall_clock_minutes=16.0),
            candidate_metrics=_baseline_metrics(net_tokens=24_000, wall_clock_minutes=12.0),
            min_cost_reduction=0.25,
            auto_activate=True,
        )
        assert evaluated["status"] == "active"
        assert evaluated["shadow_eval"]["passed"] is True
        assert evaluated["shadow_eval"]["deltas"]["token_cost_reduction"] == pytest.approx(0.4)
        assert evaluated["shadow_eval"]["deltas"]["time_cost_reduction"] == pytest.approx(0.25)


def test_shadow_gate_rejects_fp_regression_detection_regression_and_no_gain(engine):
    with engine.begin() as conn:
        pb = pm.propose_playbook(
            conn,
            NS_ALPHA,
            playbook_kind="tactic",
            tech_stack="spring-boot",
            title="Noisy Tactic",
            content=_valid_content(),
            provenance=_valid_provenance(),
        )

        # Case 1: False-positive regression blocks promotion even with recall gain
        fp_fail = pm.evaluate_playbook_shadow(
            conn,
            NS_ALPHA,
            pb["id"],
            baseline_metrics=_baseline_metrics(false_positives=1),
            candidate_metrics=_baseline_metrics(detected_positives=7, false_positives=2),
        )
        assert fp_fail["status"] == "candidate"
        assert fp_fail["shadow_eval"]["passed"] is False
        assert any(
            reason.startswith("false_positive_regression:")
            for reason in fp_fail["shadow_eval"]["failure_reasons"]
        )
        with pytest.raises(StateConflict):
            pm.activate_playbook(conn, NS_ALPHA, pb["id"])

        # Case 2: Detection regression blocks promotion even with lower tokens
        det_fail = pm.evaluate_playbook_shadow(
            conn,
            NS_ALPHA,
            pb["id"],
            baseline_metrics=_baseline_metrics(detected_positives=5, net_tokens=40_000),
            candidate_metrics=_baseline_metrics(detected_positives=4, net_tokens=20_000),
        )
        assert det_fail["status"] == "candidate"
        assert det_fail["shadow_eval"]["passed"] is False
        assert any(
            reason.startswith("detection_regression:")
            for reason in det_fail["shadow_eval"]["failure_reasons"]
        )

        # Case 3: No measurable improvement blocks promotion
        flat_fail = pm.evaluate_playbook_shadow(
            conn,
            NS_ALPHA,
            pb["id"],
            baseline_metrics=_baseline_metrics(),
            candidate_metrics=_baseline_metrics(),
        )
        assert flat_fail["status"] == "candidate"
        assert flat_fail["shadow_eval"]["passed"] is False
        assert any(
            reason.startswith("no_measurable_improvement:")
            for reason in flat_fail["shadow_eval"]["failure_reasons"]
        )


def test_shadow_gate_enforces_controlled_variables_and_accepts_eval_benchmark_report(engine):
    with engine.begin() as conn:
        pb = pm.propose_playbook(
            conn,
            NS_ALPHA,
            playbook_kind="tactic",
            tech_stack="spring-boot",
            title="Controlled Shadow Tactic",
            content=_valid_content(),
            provenance=_valid_provenance(),
        )
        with pytest.raises(InvalidInput, match="model_version"):
            pm.evaluate_playbook_shadow(
                conn,
                NS_ALPHA,
                pb["id"],
                baseline_metrics=_baseline_metrics(model_version="model-a"),
                candidate_metrics=_baseline_metrics(model_version="model-b", detected_positives=6),
            )

        with pytest.raises(InvalidInput, match="budget_limit"):
            pm.evaluate_playbook_shadow(
                conn,
                NS_ALPHA,
                pb["id"],
                baseline_metrics=_baseline_metrics(budget_limit=50_000),
                candidate_metrics=_baseline_metrics(budget_limit=100_000, detected_positives=6),
            )

        # Seamless integration with eval_benchmark.EvaluationReport.to_shadow_metrics()
        base_report = eval_benchmark.run_offline_benchmark_suite(
            run_id="shadow_base",
            label="baseline",
            net_tokens_used=40_000,
            wall_clock_minutes=12.0,
        )
        cand_report = eval_benchmark.run_offline_benchmark_suite(
            run_id="shadow_cand",
            label="candidate",
            net_tokens_used=24_000,
            wall_clock_minutes=8.0,
        )
        res = pm.evaluate_playbook_shadow(
            conn,
            NS_ALPHA,
            pb["id"],
            baseline_metrics=base_report.to_shadow_metrics(),
            candidate_metrics=cand_report.to_shadow_metrics(),
        )
        assert res["status"] == "shadow_passed"
        assert res["shadow_eval"]["passed"] is True


# ---------------------------------------------------------------------------
# 4. Namespace Isolation, Tech/WAF/Auth Matching & Feature-Flag Rollback
# ---------------------------------------------------------------------------


def test_match_playbooks_namespace_isolation_specificity_and_rollback(engine):
    with engine.begin() as conn:
        # Generic spring-boot playbook in NS_ALPHA
        pb_generic = pm.propose_playbook(
            conn,
            NS_ALPHA,
            playbook_kind="tactic",
            tech_stack=["spring-boot"],
            title="Generic Spring Boot Tactic",
            content=_valid_content(),
            provenance=_valid_provenance(),
        )
        pm.evaluate_playbook_shadow(
            conn,
            NS_ALPHA,
            pb_generic["id"],
            baseline_metrics=_baseline_metrics(),
            candidate_metrics=_baseline_metrics(detected_positives=6),
            auto_activate=True,
        )

        # Specific spring-boot + nginx + cloudflare + jwt playbook in NS_ALPHA
        pb_specific = pm.propose_playbook(
            conn,
            NS_ALPHA,
            playbook_kind="tactic",
            tech_stack=["spring-boot", "nginx"],
            waf_type="cloudflare",
            auth_arch="jwt",
            title="Specific Spring+Nginx Cloudflare JWT Tactic",
            content=_valid_content(),
            provenance=_valid_provenance(),
        )
        pm.evaluate_playbook_shadow(
            conn,
            NS_ALPHA,
            pb_specific["id"],
            baseline_metrics=_baseline_metrics(),
            candidate_metrics=_baseline_metrics(detected_positives=6),
            auto_activate=True,
        )

        # Unactivated candidate in NS_ALPHA (must never be returned)
        pm.propose_playbook(
            conn,
            NS_ALPHA,
            playbook_kind="tactic",
            tech_stack=["spring-boot"],
            title="Candidate Only Playbook",
            content=_valid_content(),
            provenance=_valid_provenance(),
        )

        # Active playbook in NS_BETA (must never leak to NS_ALPHA)
        pb_beta = pm.propose_playbook(
            conn,
            NS_BETA,
            playbook_kind="tactic",
            tech_stack=["spring-boot", "nginx"],
            waf_type="cloudflare",
            auth_arch="jwt",
            title="Tenant Beta Private Playbook",
            content=_valid_content(),
            provenance=_valid_provenance(),
        )
        pm.evaluate_playbook_shadow(
            conn,
            NS_BETA,
            pb_beta["id"],
            baseline_metrics=_baseline_metrics(),
            candidate_metrics=_baseline_metrics(detected_positives=6),
            auto_activate=True,
        )

        # Matching with versioned tech tokens ranks specific above generic and stays tenant-isolated
        matches = pm.match_playbooks(
            conn,
            NS_ALPHA,
            technologies=["Spring-Boot/3.2.1", "nginx 1.25"],
            waf_type="cloudflare",
            auth_arch="jwt",
        )
        assert [m["playbook_id"] for m in matches] == [pb_specific["id"], pb_generic["id"]]
        assert matches[0]["specificity_score"] > matches[1]["specificity_score"]
        assert matches[0]["matched_on"] == {
            "technologies": ["nginx", "spring-boot"],
            "waf_type": True,
            "auth_arch": True,
        }
        assert matches[0]["skill_mount"]["skill_name"] == f"playbook:{pb_specific['id']}"

        # Different WAF filters out cloudflare-specific playbook but keeps generic one
        aws_matches = pm.match_playbooks(
            conn,
            NS_ALPHA,
            technologies=["spring-boot"],
            waf_type="aws-waf",
            auth_arch="jwt",
        )
        assert [m["playbook_id"] for m in aws_matches] == [pb_generic["id"]]

        # Feature-flag rollback returns [] immediately without losing persisted records
        rolled_back = pm.match_playbooks(
            conn,
            NS_ALPHA,
            technologies=["spring-boot", "nginx"],
            waf_type="cloudflare",
            auth_arch="jwt",
            flags={"playbook_memory": False},
        )
        assert rolled_back == []

        # Re-enabling restores matches immediately
        restored = pm.match_playbooks(
            conn,
            NS_ALPHA,
            technologies=["spring-boot", "nginx"],
            waf_type="cloudflare",
            auth_arch="jwt",
            flags={"playbook_memory": True},
        )
        assert len(restored) == 2

        # Retiring removes from active matching and blocks re-activation
        retired = pm.retire_playbook(conn, NS_ALPHA, pb_specific["id"])
        assert retired["status"] == "retired"
        after_retire = pm.match_playbooks(
            conn,
            NS_ALPHA,
            technologies=["spring-boot", "nginx"],
            waf_type="cloudflare",
            auth_arch="jwt",
        )
        assert [m["playbook_id"] for m in after_retire] == [pb_generic["id"]]
        with pytest.raises(StateConflict):
            pm.activate_playbook(conn, NS_ALPHA, pb_specific["id"])

        # Cross-namespace activation/fetch fails with ResourceMissing
        with pytest.raises(ResourceMissing):
            pm.activate_playbook(conn, NS_ALPHA, pb_beta["id"])


# ---------------------------------------------------------------------------
# 5. Cross-Project Asset Diff (Tenant & Realm Isolation)
# ---------------------------------------------------------------------------


def test_cross_project_asset_diff_and_tenant_realm_isolation(engine):
    with engine.begin() as conn:
        _seed_project(conn, project_id=PROJ_A1, namespace=NS_ALPHA, realm_id=REALM_MAIN)
        _seed_project(conn, project_id=PROJ_A2, namespace=NS_ALPHA, realm_id=REALM_MAIN)
        _seed_project(conn, project_id=PROJ_A_OTHER_REALM, namespace=NS_ALPHA, realm_id=REALM_OTHER)
        _seed_project(conn, project_id=PROJ_BETA, namespace=NS_BETA, realm_id=REALM_MAIN)

        _seed_asset(
            conn,
            asset_id="asset_unchanged",
            namespace=NS_ALPHA,
            realm_id=REALM_MAIN,
            label="GET /api/health",
            digest="d1" * 32,
        )
        _seed_asset(
            conn,
            asset_id="asset_changed",
            namespace=NS_ALPHA,
            realm_id=REALM_MAIN,
            label="GET /api/orders/{id}",
            digest="d2" * 32,
        )
        _seed_asset(
            conn,
            asset_id="asset_removed",
            namespace=NS_ALPHA,
            realm_id=REALM_MAIN,
            label="GET /api/legacy/export",
            digest="d3" * 32,
        )
        _seed_asset(
            conn,
            asset_id="asset_added",
            namespace=NS_ALPHA,
            realm_id=REALM_MAIN,
            label="POST /api/v2/invoices",
            digest="d4" * 32,
        )

        # Previous project (PROJ_A1)
        _attach_asset(
            conn,
            project_id=PROJ_A1,
            asset_id="asset_unchanged",
            observations=[{"status_code": 200, "technologies": ["nginx"]}],
        )
        _attach_asset(
            conn,
            project_id=PROJ_A1,
            asset_id="asset_changed",
            observations=[
                {
                    "status_code": 200,
                    "technologies": ["spring-boot"],
                    "raw_secret_ignored": "should-not-appear",
                }
            ],
        )
        _attach_asset(
            conn,
            project_id=PROJ_A1,
            asset_id="asset_removed",
            observations=[{"status_code": 200}],
        )

        # Current project (PROJ_A2)
        _attach_asset(
            conn,
            project_id=PROJ_A2,
            asset_id="asset_unchanged",
            observations=[{"status_code": 200, "technologies": ["nginx"]}],
        )
        _attach_asset(
            conn,
            project_id=PROJ_A2,
            asset_id="asset_changed",
            observations=[
                {
                    "status_code": 403,
                    "technologies": ["spring-boot", "cloudflare"],
                    "parameters": [{"name": "order_id", "location": "path"}],
                }
            ],
        )
        _attach_asset(
            conn,
            project_id=PROJ_A2,
            asset_id="asset_added",
            observations=[{"status_code": 201, "page_title": "Invoice API"}],
        )

        diff = pm.cross_project_asset_diff(
            conn,
            NS_ALPHA,
            REALM_MAIN,
            current_project_id=PROJ_A2,
            previous_project_id=PROJ_A1,
        )
        assert diff["summary"] == {
            "current_total": 3,
            "previous_total": 3,
            "added_count": 1,
            "removed_count": 1,
            "changed_count": 1,
            "unchanged_count": 1,
        }
        assert [a["asset_id"] for a in diff["added"]] == ["asset_added"]
        assert [a["asset_id"] for a in diff["removed"]] == ["asset_removed"]
        assert [a["asset_id"] for a in diff["changed"]] == ["asset_changed"]
        # Unsafe arbitrary fields are stripped from measurements
        prev_meas = diff["changed"][0]["changes"]["measurements"]["previous"]
        assert "raw_secret_ignored" not in prev_meas
        assert prev_meas["status_code"] == 200
        assert diff["changed"][0]["changes"]["measurements"]["current"]["status_code"] == 403

        # Cross-tenant diff blocked
        with pytest.raises(PermissionDenied, match="tenant namespace"):
            pm.cross_project_asset_diff(
                conn,
                NS_ALPHA,
                REALM_MAIN,
                current_project_id=PROJ_A2,
                previous_project_id=PROJ_BETA,
            )

        # Cross-realm diff blocked
        with pytest.raises(PermissionDenied, match="asset realm"):
            pm.cross_project_asset_diff(
                conn,
                NS_ALPHA,
                REALM_MAIN,
                current_project_id=PROJ_A2,
                previous_project_id=PROJ_A_OTHER_REALM,
            )

        # Same project rejected
        with pytest.raises(InvalidInput, match="distinct"):
            pm.cross_project_asset_diff(
                conn,
                NS_ALPHA,
                REALM_MAIN,
                current_project_id=PROJ_A2,
                previous_project_id=PROJ_A2,
            )

        # Missing project rejected
        with pytest.raises(ResourceMissing):
            pm.cross_project_asset_diff(
                conn,
                NS_ALPHA,
                REALM_MAIN,
                current_project_id=PROJ_A2,
                previous_project_id="proj_does_not_exist",
            )


# ---------------------------------------------------------------------------
# 6. Sanitized Regression Retest Template Generation
# ---------------------------------------------------------------------------


def test_generate_retest_template_sanitizes_and_enforces_gates(engine):
    remediated_finding = {
        "title": "IDOR on 10.0.5.99 order endpoint reported by bob@corp.example.com",
        "threat_class": "idor",
        "method": "get",
        "url": "https://prod.internal.example.com/api/v1/orgs/550e8400-e29b-41d4-a716-446655440000/orders/987654?token=secret123",
        "parameters": [{"name": "order_id", "location": "path"}, "expand"],
        "reproduction_steps": [
            "Replay request with Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sigval12345",
            "Also test Cookie: JSESSIONID=ABCDE1234567890 against proj_leak99999",
        ],
        "expected_safe_behavior": "Reject cross-account access for alice@corp.example.com with HTTP 403.",
        "cwe_ids": ["CWE-639"],
        "skeptic_verified": True,
        "human_confirmed": True,
    }

    with engine.begin() as conn:
        template = pm.generate_retest_template(
            conn,
            NS_ALPHA,
            finding=remediated_finding,
            outcome_retest_status="fixed",
            tech_stack=["spring-boot", "nginx"],
            waf_type="cloudflare",
            auth_arch="jwt",
            persist=True,
        )
        assert template["playbook_kind"] == "retest_template"
        assert template["status"] == "candidate"
        assert template["content"]["endpoint_template"] == "/api/v1/orgs/{uuid}/orders/{id}"
        assert template["content"]["http_method"] == "GET"
        assert template["content"]["parameters"] == ["order_id", "expand"]
        # Zero leaks in serialized template
        assert pm.find_sensitive_leaks(template["title"]) == []
        assert pm.find_sensitive_leaks(template["content"]) == []
        assert pm.find_sensitive_leaks(template["provenance"]) == []
        assert "prod.internal.example.com" not in template["content"]["endpoint_template"]
        assert "987654" not in template["content"]["endpoint_template"]
        assert "550e8400-e29b-41d4-a716-446655440000" not in template["content"]["endpoint_template"]
        assert "ABCDE1234567890" not in " ".join(template["content"]["check_steps"])

        # Non-remediated status rejected
        with pytest.raises(InvalidInput, match="remediated status"):
            pm.generate_retest_template(
                conn,
                NS_ALPHA,
                finding=remediated_finding,
                outcome_retest_status="still_vulnerable",
                tech_stack="spring-boot",
            )

        # Dry-run mode still enforces provenance gate
        dry_run = pm.generate_retest_template(
            None,
            NS_ALPHA,
            finding=remediated_finding,
            outcome_retest_status="verified_fixed",
            tech_stack="spring-boot",
            persist=False,
        )
        assert dry_run["status"] == "candidate"
        assert dry_run["playbook_kind"] == "retest_template"

        with pytest.raises(InvalidInput, match="skeptic_verified"):
            pm.generate_retest_template(
                None,
                NS_ALPHA,
                finding={**remediated_finding, "human_confirmed": False},
                outcome_retest_status="remediated",
                tech_stack="spring-boot",
                persist=False,
            )


def test_match_playbooks_applies_bounded_sql_limit(engine):
    from sqlalchemy import event

    with engine.begin() as conn:
        pb = pm.propose_playbook(
            conn,
            NS_ALPHA,
            playbook_kind="tactic",
            tech_stack="nginx",
            title="Nginx Path Traversal Tactic",
            content=_valid_content(),
            provenance=_valid_provenance(),
        )
        pm.evaluate_playbook_shadow(
            conn,
            NS_ALPHA,
            pb["id"],
            baseline_metrics=_baseline_metrics(),
            candidate_metrics=_baseline_metrics(detected_positives=6),
            auto_activate=True,
        )

    statements: list[str] = []

    def _record(_conn, _cursor, statement, _params, _ctx, _many):
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", _record)
    try:
        with engine.connect() as conn:
            matched = pm.match_playbooks(conn, NS_ALPHA, technologies=["nginx"], limit=5)
    finally:
        event.remove(engine, "before_cursor_execute", _record)

    assert len(matched) == 1
    assert any("LIMIT" in stmt.upper() for stmt in statements)


def test_cross_project_asset_diff_chunks_large_in_clauses(engine):
    from sqlalchemy import event

    with engine.begin() as conn:
        _seed_project(conn, project_id=PROJ_A1, namespace=NS_ALPHA, realm_id=REALM_MAIN)
        _seed_project(conn, project_id=PROJ_A2, namespace=NS_ALPHA, realm_id=REALM_MAIN)
        # Seed 550 assets (> _IN_CHUNK_SIZE=500) to exercise chunked IN queries
        for idx in range(550):
            aid = f"asset_{idx:04d}"
            _seed_asset(
                conn,
                asset_id=aid,
                namespace=NS_ALPHA,
                realm_id=REALM_MAIN,
                label=f"https://app.test/ep/{idx}",
                digest=f"{idx:064x}",
            )
            _attach_asset(
                conn,
                project_id=PROJ_A1,
                asset_id=aid,
                observations=[{"status_code": 200}],
            )
            _attach_asset(
                conn,
                project_id=PROJ_A2,
                asset_id=aid,
                observations=[{"status_code": 403 if idx == 549 else 200}],
            )

    obs_queries: list[str] = []

    def _record(_conn, _cursor, statement, _params, _ctx, _many):
        if "investigation_asset_observations" in statement:
            obs_queries.append(statement)

    event.listen(engine, "before_cursor_execute", _record)
    try:
        with engine.connect() as conn:
            diff = pm.cross_project_asset_diff(
                conn,
                NS_ALPHA,
                REALM_MAIN,
                current_project_id=PROJ_A2,
                previous_project_id=PROJ_A1,
            )
    finally:
        event.remove(engine, "before_cursor_execute", _record)

    # 2 projects × 2 chunks (500 + 50) = 4 chunked observation queries
    assert len(obs_queries) == 4
    assert diff["summary"]["current_total"] == 550
    assert diff["summary"]["changed_count"] == 1
    assert diff["changed"][0]["asset_id"] == "asset_0549"
