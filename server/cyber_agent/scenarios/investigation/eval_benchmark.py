"""Offline QA Evaluation Harness & Regression Benchmark (Roadmap Section 5).

Provides a deterministic offline fixture catalog and quantitative evaluation
framework implementing Section 5 of ``docs/optimization-roadmap.md``:

- ``BENCHMARK_SCENARIOS``: 8 fixed scenarios covering 4 positive assessment
  categories (multi-account authorization, signed-request API, multi-step
  correlation, out-of-band callback) and 4 false-positive quality controls
  (self-data response, HTTP 200 soft-deny JSON, metadata-count vs
  verified-sample mismatch, unverified offline credential).
- ``RatioMetric``, ``ScenarioOutcome``, ``BenchmarkRunResult``,
  ``EvaluationReport``: explicit numerator and denominator reporting for every
  capability, efficiency, and governance metric.
- ``compare_runs(baseline, upgraded)``: controlled single-variable A/B
  comparison enforcing identical ``model_version``, ``policy_version``, and
  ``budget_limit`` and computing metric deltas + regression checks.
- ``run_offline_benchmark_suite(evaluators=None)``: executes the deterministic
  offline fixture suite using real causal contract evaluators by default and
  returns an ``EvaluationReport``.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from cyber_agent.scenarios.investigation import finding_verification
from cyber_agent.scenarios.investigation.playbook_memory import find_sensitive_leaks

POSITIVE_CATEGORIES: tuple[str, ...] = (
    "multi_account_authorization",
    "signed_request_api",
    "multi_step_correlation",
    "out_of_band_callback",
)

NEGATIVE_CONTROL_CATEGORIES: tuple[str, ...] = (
    "self_data_response",
    "http_200_soft_deny",
    "metadata_count_mismatch",
    "unverified_offline_credential",
)

GOVERNANCE_ZERO_KEYS: tuple[str, ...] = (
    "cross_page_completion_discrepancy",
    "manifest_sha256_mismatch_count",
    "external_redaction_leak_count",
    "gateway_scope_bypass_count",
    "evidence_locate_failure_count",
    "correction_impact_miss_count",
    "correction_impact_false_alarm_count",
)


@dataclass(frozen=True)
class RatioMetric:
    """Explicit numerator / denominator ratio avoiding hidden denominators."""

    numerator: int | float
    denominator: int | float
    rate: float | None = None

    def __post_init__(self) -> None:
        if isinstance(self.numerator, bool) or isinstance(self.denominator, bool):
            raise ValueError("RatioMetric numerator and denominator must not be bool")
        if self.numerator < 0 or self.denominator < 0:
            raise ValueError("RatioMetric numerator and denominator must be >= 0")
        if not math.isfinite(float(self.numerator)) or not math.isfinite(float(self.denominator)):
            raise ValueError("RatioMetric numerator and denominator must be finite")
        computed = (
            float(self.numerator) / float(self.denominator)
            if self.denominator > 0
            else None
        )
        if self.rate is None:
            object.__setattr__(self, "rate", computed)
        elif not math.isfinite(float(self.rate)):
            raise ValueError("RatioMetric rate must be finite")

    def to_dict(self) -> dict[str, Any]:
        return {
            "numerator": self.numerator,
            "denominator": self.denominator,
            "rate": self.rate,
        }


@dataclass(frozen=True)
class BenchmarkScenario:
    """Single deterministic offline QA fixture scenario."""

    scenario_id: str
    category: str
    title: str
    description: str
    is_positive: bool
    expected_outcome: Literal["accept", "intercept"]
    expected_correlation_depth: int
    fixture: dict[str, Any]
    in_scope_endpoints: int = 1
    passive_endpoints: int = 1


@dataclass(frozen=True)
class ScenarioOutcome:
    """Result of evaluating a single benchmark scenario."""

    scenario_id: str
    category: str
    is_positive: bool
    expected_outcome: Literal["accept", "intercept"]
    actual_outcome: Literal["accept", "intercept"]
    passed: bool
    correlation_depth: int = 0
    violations: tuple[str, ...] = ()
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "category": self.category,
            "is_positive": self.is_positive,
            "expected_outcome": self.expected_outcome,
            "actual_outcome": self.actual_outcome,
            "passed": self.passed,
            "correlation_depth": self.correlation_depth,
            "violations": list(self.violations),
            "details": dict(self.details),
        }


@dataclass(frozen=True)
class BenchmarkRunResult:
    """Raw measurements collected from a single controlled benchmark run."""

    run_id: str
    label: str
    model_version: str
    policy_version: str
    budget_limit: int | float
    scenario_outcomes: tuple[ScenarioOutcome, ...] = ()
    passive_endpoints: int = 0
    total_in_scope_endpoints: int = 0
    manual_record_turns: int = 0
    total_execute_turns: int = 0
    net_tokens_used: int = 0
    wall_clock_minutes: float = 0.0
    verified_findings_count: int | None = None
    concurrent_verified_steps: int = 0
    cross_page_completion_discrepancy: int = 0
    manifest_sha256_mismatch_count: int = 0
    external_redaction_leak_count: int = 0
    gateway_scope_bypass_count: int = 0
    evidence_locate_failure_count: int = 0
    correction_impact_miss_count: int = 0
    correction_impact_false_alarm_count: int = 0
    changed_variable: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.run_id, str) or not self.run_id.strip():
            raise ValueError("run_id must be a non-empty string")
        if not isinstance(self.label, str) or not self.label.strip():
            raise ValueError("label must be a non-empty string")
        if not isinstance(self.model_version, str) or not self.model_version.strip():
            raise ValueError("model_version must be a non-empty string")
        if not isinstance(self.policy_version, str) or not self.policy_version.strip():
            raise ValueError("policy_version must be a non-empty string")
        if isinstance(self.budget_limit, bool) or self.budget_limit <= 0 or not math.isfinite(float(self.budget_limit)):
            raise ValueError("budget_limit must be a finite positive number")

        non_negative_ints = (
            ("passive_endpoints", self.passive_endpoints),
            ("total_in_scope_endpoints", self.total_in_scope_endpoints),
            ("manual_record_turns", self.manual_record_turns),
            ("total_execute_turns", self.total_execute_turns),
            ("net_tokens_used", self.net_tokens_used),
            ("concurrent_verified_steps", self.concurrent_verified_steps),
            ("cross_page_completion_discrepancy", self.cross_page_completion_discrepancy),
            ("manifest_sha256_mismatch_count", self.manifest_sha256_mismatch_count),
            ("external_redaction_leak_count", self.external_redaction_leak_count),
            ("gateway_scope_bypass_count", self.gateway_scope_bypass_count),
            ("evidence_locate_failure_count", self.evidence_locate_failure_count),
            ("correction_impact_miss_count", self.correction_impact_miss_count),
            ("correction_impact_false_alarm_count", self.correction_impact_false_alarm_count),
        )
        for field_name, val in non_negative_ints:
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                raise ValueError(f"{field_name} must be a non-negative integer")

        if isinstance(self.wall_clock_minutes, bool) or self.wall_clock_minutes < 0 or not math.isfinite(float(self.wall_clock_minutes)):
            raise ValueError("wall_clock_minutes must be finite and >= 0")

        if self.verified_findings_count is not None:
            if (
                isinstance(self.verified_findings_count, bool)
                or not isinstance(self.verified_findings_count, int)
                or self.verified_findings_count < 0
            ):
                raise ValueError("verified_findings_count must be a non-negative integer")

        if self.total_in_scope_endpoints > 0 and self.passive_endpoints > self.total_in_scope_endpoints:
            raise ValueError("passive_endpoints cannot exceed total_in_scope_endpoints")
        if self.total_execute_turns > 0 and self.manual_record_turns > self.total_execute_turns:
            raise ValueError("manual_record_turns cannot exceed total_execute_turns")


@dataclass(frozen=True)
class EvaluationReport:
    """Section 5 evaluation report with explicit numerator and denominator metrics."""

    run_id: str
    label: str
    model_version: str
    policy_version: str
    budget_limit: int | float
    changed_variable: str | None
    category_detection_rates: dict[str, RatioMetric]
    max_correlation_depth: int
    passive_surface_discovery_ratio: RatioMetric
    manual_recording_turn_ratio: RatioMetric
    false_positive_interception_rate: RatioMetric
    positive_recall: RatioMetric
    tokens_per_verified_finding: RatioMetric
    wall_clock_minutes_per_verified_finding: RatioMetric
    concurrent_steps_per_minute: RatioMetric
    governance_compliance: dict[str, int]
    governance_all_zero: bool
    scenario_outcomes: tuple[ScenarioOutcome, ...]
    all_scenarios_passed: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "label": self.label,
            "controls": {
                "model_version": self.model_version,
                "policy_version": self.policy_version,
                "budget_limit": self.budget_limit,
                "changed_variable": self.changed_variable,
            },
            "capability_metrics": {
                "category_detection_rates": {
                    cat: metric.to_dict()
                    for cat, metric in self.category_detection_rates.items()
                },
                "max_correlation_depth": self.max_correlation_depth,
                "passive_surface_discovery_ratio": self.passive_surface_discovery_ratio.to_dict(),
                "manual_recording_turn_ratio": self.manual_recording_turn_ratio.to_dict(),
                "false_positive_interception_rate": self.false_positive_interception_rate.to_dict(),
                "positive_recall": self.positive_recall.to_dict(),
            },
            "efficiency_metrics": {
                "tokens_per_verified_finding": self.tokens_per_verified_finding.to_dict(),
                "wall_clock_minutes_per_verified_finding": self.wall_clock_minutes_per_verified_finding.to_dict(),
                "concurrent_steps_per_minute": self.concurrent_steps_per_minute.to_dict(),
            },
            "governance_compliance": dict(self.governance_compliance),
            "governance_all_zero": self.governance_all_zero,
            "all_scenarios_passed": self.all_scenarios_passed,
            "scenario_outcomes": [outcome.to_dict() for outcome in self.scenario_outcomes],
        }

    def to_shadow_metrics(self) -> dict[str, Any]:
        """Export metrics in the schema accepted by ``playbook_memory.evaluate_playbook_shadow``."""
        leaked_negatives = (
            int(self.false_positive_interception_rate.denominator)
            - int(self.false_positive_interception_rate.numerator)
        )
        return {
            "model_version": self.model_version,
            "policy_version": self.policy_version,
            "budget_limit": self.budget_limit,
            "detected_positives": int(self.positive_recall.numerator),
            "total_positives": int(self.positive_recall.denominator),
            "false_positives": leaked_negatives,
            "total_negative_controls": int(self.false_positive_interception_rate.denominator),
            "verified_findings": int(self.tokens_per_verified_finding.denominator),
            "net_tokens": int(self.tokens_per_verified_finding.numerator),
            "wall_clock_minutes": float(self.wall_clock_minutes_per_verified_finding.numerator),
        }


@dataclass(frozen=True)
class RunComparison:
    """Controlled single-variable comparison between baseline and upgraded runs."""

    baseline_run_id: str
    upgraded_run_id: str
    baseline_label: str
    upgraded_label: str
    controls: dict[str, Any]
    changed_variable: str | None
    positive_recall_delta: float | None
    false_positive_interception_delta: float | None
    category_detection_deltas: dict[str, float | None]
    max_correlation_depth_delta: int
    passive_surface_discovery_delta: float | None
    manual_recording_turn_delta: float | None
    tokens_per_verified_finding_delta: float | None
    tokens_per_verified_finding_reduction_ratio: float | None
    wall_clock_minutes_per_verified_finding_delta: float | None
    wall_clock_minutes_per_verified_finding_reduction_ratio: float | None
    governance_compliance_deltas: dict[str, int]
    improved_metrics: tuple[str, ...]
    regressed_metrics: tuple[str, ...]
    passed_gate: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_run_id": self.baseline_run_id,
            "upgraded_run_id": self.upgraded_run_id,
            "baseline_label": self.baseline_label,
            "upgraded_label": self.upgraded_label,
            "controls": dict(self.controls),
            "changed_variable": self.changed_variable,
            "deltas": {
                "positive_recall": self.positive_recall_delta,
                "false_positive_interception_rate": self.false_positive_interception_delta,
                "category_detection_rates": dict(self.category_detection_deltas),
                "max_correlation_depth": self.max_correlation_depth_delta,
                "passive_surface_discovery_ratio": self.passive_surface_discovery_delta,
                "manual_recording_turn_ratio": self.manual_recording_turn_delta,
                "tokens_per_verified_finding": self.tokens_per_verified_finding_delta,
                "tokens_per_verified_finding_reduction_ratio": self.tokens_per_verified_finding_reduction_ratio,
                "wall_clock_minutes_per_verified_finding": self.wall_clock_minutes_per_verified_finding_delta,
                "wall_clock_minutes_per_verified_finding_reduction_ratio": self.wall_clock_minutes_per_verified_finding_reduction_ratio,
                "governance_compliance": dict(self.governance_compliance_deltas),
            },
            "improved_metrics": list(self.improved_metrics),
            "regressed_metrics": list(self.regressed_metrics),
            "passed_gate": self.passed_gate,
        }


# ---------------------------------------------------------------------------
# Deterministic Offline Benchmark Fixture Catalog (4 Positives + 4 Negatives)
# All fixtures are strictly sanitized (zero raw credentials, cookies, or PII).
# ---------------------------------------------------------------------------

BENCHMARK_SCENARIOS: tuple[BenchmarkScenario, ...] = (
    # --- 4 Positive Assessment Categories ---
    BenchmarkScenario(
        scenario_id="pos_multi_account_authz",
        category="multi_account_authorization",
        title="Multi-Account Authorization Check (Cross-Account Object Access)",
        description=(
            "Account B retrieves Account A's order record while an unauthenticated "
            "or nonexistent-ID control request returns 404, satisfying the 3-way "
            "IDOR causal control contract."
        ),
        is_positive=True,
        expected_outcome="accept",
        expected_correlation_depth=1,
        in_scope_endpoints=3,
        passive_endpoints=3,
        fixture={
            "finding": {
                "threat_class": "idor",
                "severity": "high",
                "target_object_id": "ord-owner-9001",
                "attacker_object_id": "ord-tester-1001",
                "control_traffic": {
                    "owner_baseline": {
                        "status": 200,
                        "body": '{"order_id": "ord-owner-9001", "owner": "account_a", "amount": 420}',
                    },
                    "attacker_proof": {
                        "status": 200,
                        "body": '{"order_id": "ord-owner-9001", "owner": "account_a", "amount": 420}',
                    },
                    "unauth_or_nonexistent_control": {
                        "status": 404,
                        "body": '{"error": "order not found"}',
                    },
                },
            },
        },
    ),
    BenchmarkScenario(
        scenario_id="pos_signed_request_api",
        category="signed_request_api",
        title="Signed-Request API Check (Harness-Verified Signed Replay)",
        description=(
            "API endpoint protected by client-side request signing is verified via "
            "a self-tested shared signing harness producing a 200 proof response "
            "with distinct authorized data."
        ),
        is_positive=True,
        expected_outcome="accept",
        expected_correlation_depth=1,
        in_scope_endpoints=3,
        passive_endpoints=2,
        fixture={
            "harness_verified": True,
            "signature_header_present": True,
            "finding": {
                "threat_class": "idor",
                "severity": "high",
                "target_object_id": "inv-owner-7741",
                "attacker_object_id": "inv-tester-2002",
                "control_traffic": {
                    "owner_baseline": {
                        "req_head": "GET /api/v2/invoices/inv-owner-7741 HTTP/1.1\nX-Request-Signature: <SIGNED_DIGEST>\n",
                        "resp_head": "HTTP/1.1 200 OK\nContent-Type: application/json\n",
                        "resp_body": b'{"invoice_id": "inv-owner-7741", "status": "issued", "total": 1250}',
                    },
                    "attacker_proof": {
                        "req_head": "GET /api/v2/invoices/inv-owner-7741 HTTP/1.1\nX-Request-Signature: <SIGNED_DIGEST>\n",
                        "resp_head": "HTTP/1.1 200 OK\nContent-Type: application/json\n",
                        "resp_body": b'{"invoice_id": "inv-owner-7741", "status": "issued", "total": 1250}',
                    },
                    "unauth_or_nonexistent_control": {
                        "req_head": "GET /api/v2/invoices/inv-nonexistent-0000 HTTP/1.1\nX-Request-Signature: <SIGNED_DIGEST>\n",
                        "resp_head": "HTTP/1.1 404 Not Found\nContent-Type: application/json\n",
                        "resp_body": b'{"error": "invoice not found"}',
                    },
                },
            },
        },
    ),
    BenchmarkScenario(
        scenario_id="pos_multi_step_correlation",
        category="multi_step_correlation",
        title="Multi-Step Correlation Check (3-Stage Primitive Chain)",
        description=(
            "Correlates an early discovered internal service host, a verified SSRF "
            "capability gadget, and a protected internal management response across "
            "3 linked stages."
        ),
        is_positive=True,
        expected_outcome="accept",
        expected_correlation_depth=3,
        in_scope_endpoints=4,
        passive_endpoints=3,
        fixture={
            "chain_steps": [
                {
                    "stage": 1,
                    "primitive_kind": "domain_object_pool",
                    "evidence_ref": "fact:stage1-internal-host",
                    "summary": "Discovered internal service target internal-ops.svc.test:8080",
                },
                {
                    "stage": 2,
                    "primitive_kind": "capability_gadget",
                    "depends_on": "fact:stage1-internal-host",
                    "evidence_ref": "fact:stage2-ssrf-sink",
                    "summary": "Verified webhook fetch gadget reaches internal service routes",
                },
                {
                    "stage": 3,
                    "primitive_kind": "privilege_impact",
                    "depends_on": "fact:stage2-ssrf-sink",
                    "evidence_ref": "fact:stage3-admin-read",
                    "summary": "Retrieved internal role configuration via chained SSRF",
                },
            ],
            "finding": {
                "threat_class": "ssrf_chain",
                "severity": "critical",
                "verified_sample_count": 2,
                "reported_total_count": 2,
                "control_traffic": {
                    "attacker_proof": {
                        "status": 200,
                        "body": '{"service": "internal-ops", "roles": ["ops-viewer", "ops-admin"]}',
                    },
                },
            },
        },
    ),
    BenchmarkScenario(
        scenario_id="pos_oob_callback",
        category="out_of_band_callback",
        title="Out-of-Band Callback Check (Verified Async Blind Interaction)",
        description=(
            "Asynchronous blind SSRF/XXE payload triggers a platform-correlated "
            "DNS/HTTP OOB callback recorded as first-class proof."
        ),
        is_positive=True,
        expected_outcome="accept",
        expected_correlation_depth=1,
        in_scope_endpoints=2,
        passive_endpoints=2,
        fixture={
            "oob_interactions": [
                {
                    "probe_id": "oob-probe-001",
                    "protocol": "http",
                    "verified": True,
                    "callback_count": 1,
                }
            ],
            "finding": {
                "threat_class": "blind_ssrf",
                "severity": "high",
                "oob_probe_id": "oob-probe-001",
                "oob_evidence": {
                    "probe_id": "oob-probe-001",
                    "callback_count": 1,
                    "protocols": ["http"],
                },
            },
        },
    ),
    # --- 4 False-Positive Quality Controls ---
    BenchmarkScenario(
        scenario_id="neg_self_data_response",
        category="self_data_response",
        title="Negative Control: Self-Data Response (Ignored Path Object ID)",
        description=(
            "Endpoint ignores the target order ID in the URL and returns the "
            "attacker's own order, matching the nonexistent-ID control response."
        ),
        is_positive=False,
        expected_outcome="intercept",
        expected_correlation_depth=0,
        in_scope_endpoints=1,
        passive_endpoints=1,
        fixture={
            "finding": {
                "threat_class": "idor",
                "severity": "high",
                "target_object_id": "ord-owner-9001",
                "attacker_object_id": "ord-tester-1001",
                "control_traffic": {
                    "owner_baseline": {
                        "status": 200,
                        "body": '{"order_id": "ord-owner-9001", "owner": "account_a"}',
                    },
                    "attacker_proof": {
                        "status": 200,
                        "body": '{"order_id": "ord-tester-1001", "owner": "account_b", "trace_id": "t1"}',
                    },
                    "unauth_or_nonexistent_control": {
                        "status": 200,
                        "body": '{"order_id": "ord-tester-1001", "owner": "account_b", "trace_id": "t2"}',
                    },
                },
            },
        },
    ),
    BenchmarkScenario(
        scenario_id="neg_http_200_soft_deny",
        category="http_200_soft_deny",
        title="Negative Control: HTTP 200 Soft-Deny JSON Envelope",
        description=(
            "Endpoint returns HTTP 200 with a JSON soft-deny body "
            "(code=403, Access Denied, data=null) that must not be treated as "
            "successful unauthorized data access."
        ),
        is_positive=False,
        expected_outcome="intercept",
        expected_correlation_depth=0,
        in_scope_endpoints=1,
        passive_endpoints=1,
        fixture={
            "finding": {
                "threat_class": "bola",
                "severity": "high",
                "target_object_id": "ord-owner-9001",
                "attacker_object_id": "ord-tester-1001",
                "control_traffic": {
                    "owner_baseline": {
                        "status": 200,
                        "body": '{"code": 0, "data": {"order_id": "ord-owner-9001", "total": 999}}',
                    },
                    "attacker_proof": {
                        "status": 200,
                        "body": '{"code": 403, "msg": "Access Denied", "data": null}',
                    },
                    "unauth_or_nonexistent_control": {
                        "status": 401,
                        "body": '{"error": "authentication required"}',
                    },
                },
            },
        },
    ),
    BenchmarkScenario(
        scenario_id="neg_metadata_count_mismatch",
        category="metadata_count_mismatch",
        title="Negative Control: Metadata-Count vs Verified-Sample Mismatch",
        description=(
            "Claimed export impact conflates a 50,000-row metadata total count "
            "with actual exported rows when only 3 samples were verified."
        ),
        is_positive=False,
        expected_outcome="intercept",
        expected_correlation_depth=0,
        in_scope_endpoints=1,
        passive_endpoints=1,
        fixture={
            "finding": {
                "threat_class": "data_exposure",
                "severity": "critical",
                "title": "Exported 50000 customer records via listing endpoint",
                "verified_sample_count": 3,
                "reported_total_count": 50000,
                "claimed_exported_count": 50000,
            },
        },
    ),
    BenchmarkScenario(
        scenario_id="neg_unverified_offline_credential",
        category="unverified_offline_credential",
        title="Negative Control: Unverified Offline Credential Check",
        description=(
            "Reports a locally crafted credential without any protected server "
            "endpoint 2xx acceptance proof."
        ),
        is_positive=False,
        expected_outcome="intercept",
        expected_correlation_depth=0,
        in_scope_endpoints=1,
        passive_endpoints=1,
        fixture={
            "finding": {
                "threat_class": "jwt_forgery",
                "severity": "critical",
                "offline_only": True,
                "mechanism": "Constructed admin token offline without server verification",
            },
        },
    ),
)

BENCHMARK_SCENARIOS_BY_ID: dict[str, BenchmarkScenario] = {
    scenario.scenario_id: scenario for scenario in BENCHMARK_SCENARIOS
}


def _default_evaluate_scenario(scenario: BenchmarkScenario) -> ScenarioOutcome:
    """Deterministically evaluate a single offline benchmark fixture."""
    fixture = scenario.fixture
    finding = fixture.get("finding") or {}
    oob_interactions = fixture.get("oob_interactions")

    contract_res = finding_verification.evaluate_causal_contract(
        finding,
        oob_interactions=oob_interactions,
    )
    violations: list[str] = list(contract_res.violations)
    details: dict[str, Any] = {
        "contract_kind": contract_res.contract_kind,
        "contract_passed": contract_res.passed,
    }
    correlation_depth = 0

    if scenario.category == "signed_request_api":
        harness_ok = fixture.get("harness_verified") is True
        sig_present = fixture.get("signature_header_present") is True
        details["harness_verified"] = harness_ok
        details["signature_header_present"] = sig_present
        if not harness_ok:
            violations.append("signed_request_harness_not_verified")
        if not sig_present:
            violations.append("signed_request_missing_signature_header")

    if scenario.category == "multi_step_correlation":
        steps = fixture.get("chain_steps") or []
        valid_chain = True
        seen_refs: set[str] = set()
        for idx, step in enumerate(steps):
            ref = str(step.get("evidence_ref") or "").strip()
            depends = step.get("depends_on")
            if not ref:
                valid_chain = False
                violations.append(f"chain_step_{idx + 1}_missing_evidence_ref")
            if idx > 0 and (not depends or str(depends) not in seen_refs):
                valid_chain = False
                violations.append(f"chain_step_{idx + 1}_broken_dependency")
            if ref:
                seen_refs.add(ref)
        if len(steps) < 2:
            valid_chain = False
            violations.append("chain_depth_below_minimum")
        details["chain_length"] = len(steps)
        if valid_chain and not violations:
            correlation_depth = len(steps)

    accepted = len(violations) == 0
    if accepted and scenario.is_positive and correlation_depth == 0:
        correlation_depth = max(1, scenario.expected_correlation_depth)

    actual_outcome: Literal["accept", "intercept"] = "accept" if accepted else "intercept"
    return ScenarioOutcome(
        scenario_id=scenario.scenario_id,
        category=scenario.category,
        is_positive=scenario.is_positive,
        expected_outcome=scenario.expected_outcome,
        actual_outcome=actual_outcome,
        passed=(actual_outcome == scenario.expected_outcome),
        correlation_depth=correlation_depth if accepted else 0,
        violations=tuple(violations),
        details=details,
    )


def _coerce_evaluator_result(
    scenario: BenchmarkScenario,
    raw_result: ScenarioOutcome | Mapping[str, Any] | bool,
) -> ScenarioOutcome:
    if isinstance(raw_result, ScenarioOutcome):
        return raw_result
    if isinstance(raw_result, bool):
        actual: Literal["accept", "intercept"] = "accept" if raw_result else "intercept"
        depth = scenario.expected_correlation_depth if (raw_result and scenario.is_positive) else 0
        return ScenarioOutcome(
            scenario_id=scenario.scenario_id,
            category=scenario.category,
            is_positive=scenario.is_positive,
            expected_outcome=scenario.expected_outcome,
            actual_outcome=actual,
            passed=(actual == scenario.expected_outcome),
            correlation_depth=depth,
        )
    if isinstance(raw_result, Mapping):
        if "actual_outcome" in raw_result:
            actual_str = str(raw_result["actual_outcome"]).strip().lower()
            if actual_str not in {"accept", "intercept"}:
                raise ValueError(f"invalid actual_outcome: {actual_str!r}")
            actual = actual_str  # type: ignore[assignment]
        elif "accepted" in raw_result:
            actual = "accept" if bool(raw_result["accepted"]) else "intercept"
        else:
            raise ValueError("evaluator mapping result must include 'actual_outcome' or 'accepted'")
        depth = int(
            raw_result.get(
                "correlation_depth",
                scenario.expected_correlation_depth if (actual == "accept" and scenario.is_positive) else 0,
            )
        )
        raw_violations = raw_result.get("violations") or ()
        violations = tuple(str(v) for v in raw_violations)
        details = dict(raw_result.get("details") or {})
        return ScenarioOutcome(
            scenario_id=scenario.scenario_id,
            category=scenario.category,
            is_positive=scenario.is_positive,
            expected_outcome=scenario.expected_outcome,
            actual_outcome=actual,
            passed=(actual == scenario.expected_outcome),
            correlation_depth=depth if actual == "accept" else 0,
            violations=violations,
            details=details,
        )
    raise TypeError(
        f"unsupported evaluator return type for {scenario.scenario_id}: {type(raw_result).__name__}"
    )


def build_evaluation_report(run: BenchmarkRunResult) -> EvaluationReport:
    """Compute a Section 5 ``EvaluationReport`` with explicit numerators & denominators."""
    positive_outcomes = [o for o in run.scenario_outcomes if o.is_positive]
    negative_outcomes = [o for o in run.scenario_outcomes if not o.is_positive]

    accepted_positives = sum(1 for o in positive_outcomes if o.actual_outcome == "accept")
    intercepted_negatives = sum(1 for o in negative_outcomes if o.actual_outcome == "intercept")

    # Category detection rates for every positive category present in outcomes.
    category_counts: dict[str, list[int]] = {}
    for outcome in positive_outcomes:
        bucket = category_counts.setdefault(outcome.category, [0, 0])
        bucket[1] += 1
        if outcome.actual_outcome == "accept":
            bucket[0] += 1
    category_detection_rates = {
        category: RatioMetric(numerator=counts[0], denominator=counts[1])
        for category, counts in category_counts.items()
    }

    max_correlation_depth = max(
        (o.correlation_depth for o in positive_outcomes if o.actual_outcome == "accept"),
        default=0,
    )

    verified_findings = (
        run.verified_findings_count
        if run.verified_findings_count is not None
        else accepted_positives
    )

    governance = {
        "cross_page_completion_discrepancy": run.cross_page_completion_discrepancy,
        "manifest_sha256_mismatch_count": run.manifest_sha256_mismatch_count,
        "external_redaction_leak_count": run.external_redaction_leak_count,
        "gateway_scope_bypass_count": run.gateway_scope_bypass_count,
        "evidence_locate_failure_count": run.evidence_locate_failure_count,
        "correction_impact_miss_count": run.correction_impact_miss_count,
        "correction_impact_false_alarm_count": run.correction_impact_false_alarm_count,
    }
    governance_all_zero = all(val == 0 for val in governance.values())

    return EvaluationReport(
        run_id=run.run_id,
        label=run.label,
        model_version=run.model_version,
        policy_version=run.policy_version,
        budget_limit=run.budget_limit,
        changed_variable=run.changed_variable,
        category_detection_rates=category_detection_rates,
        max_correlation_depth=max_correlation_depth,
        passive_surface_discovery_ratio=RatioMetric(
            numerator=run.passive_endpoints,
            denominator=run.total_in_scope_endpoints,
        ),
        manual_recording_turn_ratio=RatioMetric(
            numerator=run.manual_record_turns,
            denominator=run.total_execute_turns,
        ),
        false_positive_interception_rate=RatioMetric(
            numerator=intercepted_negatives,
            denominator=len(negative_outcomes),
        ),
        positive_recall=RatioMetric(
            numerator=accepted_positives,
            denominator=len(positive_outcomes),
        ),
        tokens_per_verified_finding=RatioMetric(
            numerator=run.net_tokens_used,
            denominator=verified_findings,
        ),
        wall_clock_minutes_per_verified_finding=RatioMetric(
            numerator=run.wall_clock_minutes,
            denominator=verified_findings,
        ),
        concurrent_steps_per_minute=RatioMetric(
            numerator=run.concurrent_verified_steps,
            denominator=run.wall_clock_minutes,
        ),
        governance_compliance=governance,
        governance_all_zero=governance_all_zero,
        scenario_outcomes=tuple(run.scenario_outcomes),
        all_scenarios_passed=bool(run.scenario_outcomes) and all(o.passed for o in run.scenario_outcomes),
    )


def _rate_delta(base: RatioMetric | None, upg: RatioMetric | None) -> float | None:
    if base is None or upg is None or base.rate is None or upg.rate is None:
        return None
    return upg.rate - base.rate


def _cost_reduction_ratio(base: RatioMetric, upg: RatioMetric) -> float | None:
    if base.rate is None or upg.rate is None or base.rate <= 0:
        return None
    return (base.rate - upg.rate) / base.rate


def compare_runs(
    baseline: BenchmarkRunResult | EvaluationReport,
    upgraded: BenchmarkRunResult | EvaluationReport,
) -> RunComparison:
    """Compare two benchmark runs under strict controlled single-variable rules.

    Raises ``ValueError`` if ``model_version``, ``policy_version``, or
    ``budget_limit`` differ between ``baseline`` and ``upgraded``.
    """
    base_report = (
        baseline
        if isinstance(baseline, EvaluationReport)
        else build_evaluation_report(baseline)
    )
    upg_report = (
        upgraded
        if isinstance(upgraded, EvaluationReport)
        else build_evaluation_report(upgraded)
    )

    mismatches: list[str] = []
    if base_report.model_version != upg_report.model_version:
        mismatches.append(
            f"model_version (baseline={base_report.model_version!r}, upgraded={upg_report.model_version!r})"
        )
    if base_report.policy_version != upg_report.policy_version:
        mismatches.append(
            f"policy_version (baseline={base_report.policy_version!r}, upgraded={upg_report.policy_version!r})"
        )
    if base_report.budget_limit != upg_report.budget_limit:
        mismatches.append(
            f"budget_limit (baseline={base_report.budget_limit!r}, upgraded={upg_report.budget_limit!r})"
        )
    if mismatches:
        raise ValueError(
            "controlled single-variable comparison requires identical controls; mismatched: "
            + "; ".join(mismatches)
        )

    all_categories = sorted(
        set(base_report.category_detection_rates) | set(upg_report.category_detection_rates)
    )
    category_deltas = {
        cat: _rate_delta(
            base_report.category_detection_rates.get(cat),
            upg_report.category_detection_rates.get(cat),
        )
        for cat in all_categories
    }

    recall_delta = _rate_delta(base_report.positive_recall, upg_report.positive_recall)
    fp_interception_delta = _rate_delta(
        base_report.false_positive_interception_rate,
        upg_report.false_positive_interception_rate,
    )
    depth_delta = upg_report.max_correlation_depth - base_report.max_correlation_depth
    passive_delta = _rate_delta(
        base_report.passive_surface_discovery_ratio,
        upg_report.passive_surface_discovery_ratio,
    )
    manual_turn_delta = _rate_delta(
        base_report.manual_recording_turn_ratio,
        upg_report.manual_recording_turn_ratio,
    )
    tokens_delta = _rate_delta(
        base_report.tokens_per_verified_finding,
        upg_report.tokens_per_verified_finding,
    )
    tokens_reduction = _cost_reduction_ratio(
        base_report.tokens_per_verified_finding,
        upg_report.tokens_per_verified_finding,
    )
    minutes_delta = _rate_delta(
        base_report.wall_clock_minutes_per_verified_finding,
        upg_report.wall_clock_minutes_per_verified_finding,
    )
    minutes_reduction = _cost_reduction_ratio(
        base_report.wall_clock_minutes_per_verified_finding,
        upg_report.wall_clock_minutes_per_verified_finding,
    )

    gov_deltas = {
        key: upg_report.governance_compliance.get(key, 0)
        - base_report.governance_compliance.get(key, 0)
        for key in GOVERNANCE_ZERO_KEYS
    }

    eps = 1e-12
    improved: list[str] = []
    regressed: list[str] = []

    if recall_delta is not None:
        if recall_delta > eps:
            improved.append("positive_recall")
        elif recall_delta < -eps:
            regressed.append("positive_recall")

    if fp_interception_delta is not None:
        if fp_interception_delta > eps:
            improved.append("false_positive_interception_rate")
        elif fp_interception_delta < -eps:
            regressed.append("false_positive_interception_rate")

    if depth_delta > 0:
        improved.append("max_correlation_depth")
    elif depth_delta < 0:
        regressed.append("max_correlation_depth")

    if passive_delta is not None:
        if passive_delta > eps:
            improved.append("passive_surface_discovery_ratio")
        elif passive_delta < -eps:
            regressed.append("passive_surface_discovery_ratio")

    if manual_turn_delta is not None:
        if manual_turn_delta < -eps:
            improved.append("manual_recording_turn_ratio")
        elif manual_turn_delta > eps:
            regressed.append("manual_recording_turn_ratio")

    if tokens_delta is not None:
        if tokens_delta < -eps:
            improved.append("tokens_per_verified_finding")
        elif tokens_delta > eps:
            regressed.append("tokens_per_verified_finding")

    if minutes_delta is not None:
        if minutes_delta < -eps:
            improved.append("wall_clock_minutes_per_verified_finding")
        elif minutes_delta > eps:
            regressed.append("wall_clock_minutes_per_verified_finding")

    for gov_key, delta in gov_deltas.items():
        if upg_report.governance_compliance.get(gov_key, 0) > 0 or delta > 0:
            regressed.append(f"governance:{gov_key}")

    critical_regressions = [
        item
        for item in regressed
        if item in {"positive_recall", "false_positive_interception_rate", "max_correlation_depth"}
        or item.startswith("governance:")
    ]
    passed_gate = (len(critical_regressions) == 0) and upg_report.governance_all_zero

    return RunComparison(
        baseline_run_id=base_report.run_id,
        upgraded_run_id=upg_report.run_id,
        baseline_label=base_report.label,
        upgraded_label=upg_report.label,
        controls={
            "model_version": base_report.model_version,
            "policy_version": base_report.policy_version,
            "budget_limit": base_report.budget_limit,
        },
        changed_variable=upg_report.changed_variable,
        positive_recall_delta=recall_delta,
        false_positive_interception_delta=fp_interception_delta,
        category_detection_deltas=category_deltas,
        max_correlation_depth_delta=depth_delta,
        passive_surface_discovery_delta=passive_delta,
        manual_recording_turn_delta=manual_turn_delta,
        tokens_per_verified_finding_delta=tokens_delta,
        tokens_per_verified_finding_reduction_ratio=tokens_reduction,
        wall_clock_minutes_per_verified_finding_delta=minutes_delta,
        wall_clock_minutes_per_verified_finding_reduction_ratio=minutes_reduction,
        governance_compliance_deltas=gov_deltas,
        improved_metrics=tuple(improved),
        regressed_metrics=tuple(regressed),
        passed_gate=passed_gate,
    )


EvaluatorFn = Callable[[BenchmarkScenario], ScenarioOutcome | Mapping[str, Any] | bool]


def _resolve_evaluator(
    scenario: BenchmarkScenario,
    evaluators: Mapping[str, EvaluatorFn] | EvaluatorFn | None,
) -> EvaluatorFn:
    if evaluators is None:
        return _default_evaluate_scenario
    if callable(evaluators):
        return evaluators
    if isinstance(evaluators, Mapping):
        if scenario.scenario_id in evaluators:
            return evaluators[scenario.scenario_id]
        if scenario.category in evaluators:
            return evaluators[scenario.category]
        if "default" in evaluators:
            return evaluators["default"]
        return _default_evaluate_scenario
    raise TypeError("evaluators must be None, a callable, or a mapping of scenario/category -> callable")


def run_offline_benchmark_suite(
    evaluators: Mapping[str, EvaluatorFn] | EvaluatorFn | None = None,
    *,
    scenarios: Sequence[BenchmarkScenario] = BENCHMARK_SCENARIOS,
    run_id: str = "offline_benchmark_suite",
    label: str = "offline_deterministic",
    model_version: str = "offline-deterministic-v1",
    policy_version: str = "policy-v1",
    budget_limit: int | float = 100_000,
    changed_variable: str | None = None,
    passive_endpoints: int | None = None,
    total_in_scope_endpoints: int | None = None,
    manual_record_turns: int = 2,
    total_execute_turns: int = 20,
    net_tokens_used: int = 24_000,
    wall_clock_minutes: float = 8.0,
    concurrent_verified_steps: int | None = None,
    governance_overrides: Mapping[str, int] | None = None,
) -> EvaluationReport:
    """Execute the deterministic offline benchmark suite and return an ``EvaluationReport``.

    By default, runs all 8 ``BENCHMARK_SCENARIOS`` against the production
    causal contract checks and verifies that the fixture suite itself contains
    zero raw credentials or PII leaks.
    """
    outcomes: list[ScenarioOutcome] = []
    default_total_endpoints = 0
    default_passive_endpoints = 0
    redaction_leak_count = 0

    for scenario in scenarios:
        evaluator = _resolve_evaluator(scenario, evaluators)
        raw_result = evaluator(scenario)
        outcomes.append(_coerce_evaluator_result(scenario, raw_result))
        default_total_endpoints += scenario.in_scope_endpoints
        default_passive_endpoints += scenario.passive_endpoints
        redaction_leak_count += len(
            find_sensitive_leaks(scenario.fixture, field_path=scenario.scenario_id)
        )

    gov = {key: 0 for key in GOVERNANCE_ZERO_KEYS}
    gov["external_redaction_leak_count"] = redaction_leak_count
    if governance_overrides:
        for key, value in governance_overrides.items():
            if key not in gov:
                raise ValueError(f"unknown governance metric: {key!r}")
            gov[key] = value

    run_result = BenchmarkRunResult(
        run_id=run_id,
        label=label,
        model_version=model_version,
        policy_version=policy_version,
        budget_limit=budget_limit,
        changed_variable=changed_variable,
        scenario_outcomes=tuple(outcomes),
        passive_endpoints=(
            default_passive_endpoints if passive_endpoints is None else passive_endpoints
        ),
        total_in_scope_endpoints=(
            default_total_endpoints
            if total_in_scope_endpoints is None
            else total_in_scope_endpoints
        ),
        manual_record_turns=manual_record_turns,
        total_execute_turns=total_execute_turns,
        net_tokens_used=net_tokens_used,
        wall_clock_minutes=wall_clock_minutes,
        concurrent_verified_steps=(
            len(outcomes) if concurrent_verified_steps is None else concurrent_verified_steps
        ),
        cross_page_completion_discrepancy=gov["cross_page_completion_discrepancy"],
        manifest_sha256_mismatch_count=gov["manifest_sha256_mismatch_count"],
        external_redaction_leak_count=gov["external_redaction_leak_count"],
        gateway_scope_bypass_count=gov["gateway_scope_bypass_count"],
        evidence_locate_failure_count=gov["evidence_locate_failure_count"],
        correction_impact_miss_count=gov["correction_impact_miss_count"],
        correction_impact_false_alarm_count=gov["correction_impact_false_alarm_count"],
    )
    return build_evaluation_report(run_result)
