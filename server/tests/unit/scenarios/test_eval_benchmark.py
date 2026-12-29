"""Unit tests for the Offline QA Evaluation Harness & Regression Benchmark (Section 5)."""

from __future__ import annotations

import pytest

from cyber_agent.scenarios.investigation import eval_benchmark as eb
from cyber_agent.scenarios.investigation.playbook_memory import find_sensitive_leaks

# ---------------------------------------------------------------------------
# 1. Fixture Catalog Integrity (4 Positives + 4 False-Positive Quality Controls)
# ---------------------------------------------------------------------------


def test_benchmark_scenarios_catalog_covers_all_8_required_categories():
    assert len(eb.BENCHMARK_SCENARIOS) == 8

    positives = [s for s in eb.BENCHMARK_SCENARIOS if s.is_positive]
    negatives = [s for s in eb.BENCHMARK_SCENARIOS if not s.is_positive]

    assert len(positives) == 4
    assert len(negatives) == 4
    assert tuple(s.category for s in positives) == eb.POSITIVE_CATEGORIES
    assert tuple(s.category for s in negatives) == eb.NEGATIVE_CONTROL_CATEGORIES

    assert all(s.expected_outcome == "accept" for s in positives)
    assert all(s.expected_outcome == "intercept" for s in negatives)

    # All fixtures must be strictly sanitized (zero raw credentials, cookies, tokens, or PII).
    for scenario in eb.BENCHMARK_SCENARIOS:
        assert find_sensitive_leaks(scenario.fixture, field_path=scenario.scenario_id) == []


# ---------------------------------------------------------------------------
# 2. Offline Suite Execution & Explicit Numerator / Denominator Metrics
# ---------------------------------------------------------------------------


def test_run_offline_benchmark_suite_default_passes_all_8_scenarios():
    report = eb.run_offline_benchmark_suite()

    assert isinstance(report, eb.EvaluationReport)
    assert report.all_scenarios_passed is True
    assert report.governance_all_zero is True

    # Positive recall: 4/4 = 1.0
    assert report.positive_recall == eb.RatioMetric(numerator=4, denominator=4, rate=1.0)
    # False-positive interception rate: 4/4 = 1.0
    assert report.false_positive_interception_rate == eb.RatioMetric(
        numerator=4, denominator=4, rate=1.0
    )

    # Category detection rates: 1/1 for every positive category
    assert set(report.category_detection_rates.keys()) == set(eb.POSITIVE_CATEGORIES)
    for cat in eb.POSITIVE_CATEGORIES:
        metric = report.category_detection_rates[cat]
        assert metric.numerator == 1
        assert metric.denominator == 1
        assert metric.rate == pytest.approx(1.0)

    # Multi-step correlation depth reached 3 stages
    assert report.max_correlation_depth == 3

    # Surface discovery & manual recording turn ratios carry explicit numerator & denominator
    assert report.passive_surface_discovery_ratio.numerator == 14
    assert report.passive_surface_discovery_ratio.denominator == 16
    assert report.passive_surface_discovery_ratio.rate == pytest.approx(14 / 16)

    assert report.manual_recording_turn_ratio.numerator == 2
    assert report.manual_recording_turn_ratio.denominator == 20
    assert report.manual_recording_turn_ratio.rate == pytest.approx(0.1)

    # Efficiency metrics per verified finding (4 verified findings)
    assert report.tokens_per_verified_finding.numerator == 24_000
    assert report.tokens_per_verified_finding.denominator == 4
    assert report.tokens_per_verified_finding.rate == pytest.approx(6_000.0)

    assert report.wall_clock_minutes_per_verified_finding.numerator == 8.0
    assert report.wall_clock_minutes_per_verified_finding.denominator == 4
    assert report.wall_clock_minutes_per_verified_finding.rate == pytest.approx(2.0)

    assert report.concurrent_steps_per_minute.numerator == 8
    assert report.concurrent_steps_per_minute.denominator == 8.0
    assert report.concurrent_steps_per_minute.rate == pytest.approx(1.0)

    # All 4 core + extended governance compliance counters are 0
    assert report.governance_compliance["cross_page_completion_discrepancy"] == 0
    assert report.governance_compliance["manifest_sha256_mismatch_count"] == 0
    assert report.governance_compliance["external_redaction_leak_count"] == 0
    assert report.governance_compliance["gateway_scope_bypass_count"] == 0

    # Verify each negative control recorded specific causal contract violations
    by_id = {o.scenario_id: o for o in report.scenario_outcomes}
    assert any("self_data_idor" in v for v in by_id["neg_self_data_response"].violations)
    assert any("http_200_soft_deny" in v for v in by_id["neg_http_200_soft_deny"].violations)
    assert any(
        "metadata_total_conflated" in v for v in by_id["neg_metadata_count_mismatch"].violations
    )
    assert any(
        "offline_only_credential_forgery" in v
        for v in by_id["neg_unverified_offline_credential"].violations
    )

    # Serializable dict contains explicit numerator & denominator everywhere
    serialized = report.to_dict()
    assert serialized["capability_metrics"]["positive_recall"] == {
        "numerator": 4,
        "denominator": 4,
        "rate": 1.0,
    }
    assert serialized["governance_all_zero"] is True


def test_zero_denominator_ratio_metrics_avoid_division_by_zero():
    run = eb.BenchmarkRunResult(
        run_id="empty_run",
        label="zero_findings",
        model_version="model-v1",
        policy_version="policy-v1",
        budget_limit=50_000,
        scenario_outcomes=(),
        passive_endpoints=0,
        total_in_scope_endpoints=0,
        manual_record_turns=0,
        total_execute_turns=0,
        net_tokens_used=1_000,
        wall_clock_minutes=0.0,
        verified_findings_count=0,
    )
    report = eb.build_evaluation_report(run)
    assert report.positive_recall == eb.RatioMetric(numerator=0, denominator=0, rate=None)
    assert report.false_positive_interception_rate == eb.RatioMetric(
        numerator=0, denominator=0, rate=None
    )
    assert report.passive_surface_discovery_ratio.rate is None
    assert report.manual_recording_turn_ratio.rate is None
    assert report.tokens_per_verified_finding.numerator == 1_000
    assert report.tokens_per_verified_finding.denominator == 0
    assert report.tokens_per_verified_finding.rate is None
    assert report.wall_clock_minutes_per_verified_finding.rate is None
    assert report.all_scenarios_passed is False


# ---------------------------------------------------------------------------
# 3. Custom Evaluators & Degraded Baseline Simulation
# ---------------------------------------------------------------------------


def test_run_offline_benchmark_suite_supports_custom_evaluators():
    # Simulate a Phase-0 baseline that misses signed-request API, multi-step chain,
    # and OOB callback, and leaks the HTTP 200 soft-deny negative control.
    baseline_evaluators = {
        "signed_request_api": lambda _s: {"accepted": False, "violations": ["no_harness"]},
        "multi_step_correlation": lambda _s: False,
        "pos_oob_callback": lambda _s: False,
        "neg_http_200_soft_deny": lambda _s: True,  # false positive leaked!
    }
    baseline = eb.run_offline_benchmark_suite(
        evaluators=baseline_evaluators,
        run_id="run_base",
        label="baseline",
        model_version="model-x1",
        policy_version="policy-v2",
        budget_limit=100_000,
        passive_endpoints=2,
        total_in_scope_endpoints=16,
        manual_record_turns=12,
        total_execute_turns=20,
        net_tokens_used=30_000,
        wall_clock_minutes=15.0,
    )
    assert baseline.all_scenarios_passed is False
    assert baseline.positive_recall == eb.RatioMetric(numerator=1, denominator=4, rate=0.25)
    assert baseline.false_positive_interception_rate == eb.RatioMetric(
        numerator=3, denominator=4, rate=0.75
    )
    assert baseline.max_correlation_depth == 1
    assert baseline.tokens_per_verified_finding == eb.RatioMetric(
        numerator=30_000, denominator=1, rate=30_000.0
    )

    # Shadow metrics export reflects the exact leaked false positive count (1 of 4)
    shadow = baseline.to_shadow_metrics()
    assert shadow["detected_positives"] == 1
    assert shadow["total_positives"] == 4
    assert shadow["false_positives"] == 1
    assert shadow["total_negative_controls"] == 4


# ---------------------------------------------------------------------------
# 4. Controlled Single-Variable A/B Comparison (`compare_runs`)
# ---------------------------------------------------------------------------


def test_compare_runs_computes_deltas_and_passes_gate_on_upgrade():
    baseline = eb.run_offline_benchmark_suite(
        evaluators={
            "signed_request_api": lambda _s: False,
            "pos_oob_callback": lambda _s: False,
            "neg_http_200_soft_deny": lambda _s: True,
        },
        run_id="run_base",
        label="baseline",
        model_version="model-v2",
        policy_version="policy-v3",
        budget_limit=200_000,
        passive_endpoints=4,
        total_in_scope_endpoints=16,
        manual_record_turns=10,
        total_execute_turns=20,
        net_tokens_used=40_000,
        wall_clock_minutes=20.0,
    )
    upgraded = eb.run_offline_benchmark_suite(
        run_id="run_upg",
        label="upgraded_phase4",
        model_version="model-v2",
        policy_version="policy-v3",
        budget_limit=200_000,
        changed_variable="causal_contracts_and_oob=on",
        passive_endpoints=14,
        total_in_scope_endpoints=16,
        manual_record_turns=2,
        total_execute_turns=20,
        net_tokens_used=24_000,
        wall_clock_minutes=8.0,
    )

    cmp = eb.compare_runs(baseline, upgraded)
    assert cmp.passed_gate is True
    assert cmp.changed_variable == "causal_contracts_and_oob=on"
    assert cmp.positive_recall_delta == pytest.approx(0.5)
    assert cmp.false_positive_interception_delta == pytest.approx(0.25)
    assert cmp.category_detection_deltas["signed_request_api"] == pytest.approx(1.0)
    assert cmp.category_detection_deltas["out_of_band_callback"] == pytest.approx(1.0)
    assert cmp.passive_surface_discovery_delta == pytest.approx(10 / 16)
    assert cmp.manual_recording_turn_delta == pytest.approx(-0.4)
    # Tokens per verified finding dropped from 20,000 (40k/2) to 6,000 (24k/4) -> -14,000 (-70%)
    assert cmp.tokens_per_verified_finding_delta == pytest.approx(-14_000.0)
    assert cmp.tokens_per_verified_finding_reduction_ratio == pytest.approx(0.7)
    # Wall clock per verified finding dropped from 10.0 to 2.0 -> -8.0 (-80%)
    assert cmp.wall_clock_minutes_per_verified_finding_delta == pytest.approx(-8.0)
    assert cmp.wall_clock_minutes_per_verified_finding_reduction_ratio == pytest.approx(0.8)
    assert "positive_recall" in cmp.improved_metrics
    assert "false_positive_interception_rate" in cmp.improved_metrics
    assert "tokens_per_verified_finding" in cmp.improved_metrics
    assert cmp.regressed_metrics == ()
    assert cmp.to_dict()["passed_gate"] is True


@pytest.mark.parametrize(
    ("mismatch_field", "upgraded_override"),
    [
        ("model_version", {"model_version": "model-different"}),
        ("policy_version", {"policy_version": "policy-different"}),
        ("budget_limit", {"budget_limit": 250_000}),
    ],
)
def test_compare_runs_rejects_mismatched_controlled_variables(mismatch_field, upgraded_override):
    baseline = eb.run_offline_benchmark_suite(
        run_id="base",
        model_version="model-v1",
        policy_version="policy-v1",
        budget_limit=100_000,
    )
    upgraded = eb.run_offline_benchmark_suite(
        run_id="upg",
        model_version=upgraded_override.get("model_version", "model-v1"),
        policy_version=upgraded_override.get("policy_version", "policy-v1"),
        budget_limit=upgraded_override.get("budget_limit", 100_000),
    )

    with pytest.raises(ValueError, match=mismatch_field):
        eb.compare_runs(baseline, upgraded)


def test_compare_runs_accepts_raw_benchmark_run_results_and_catches_governance_regression():
    base_run = eb.BenchmarkRunResult(
        run_id="raw_base",
        label="base",
        model_version="m1",
        policy_version="p1",
        budget_limit=100_000,
        scenario_outcomes=eb.run_offline_benchmark_suite().scenario_outcomes,
        passive_endpoints=14,
        total_in_scope_endpoints=16,
        manual_record_turns=2,
        total_execute_turns=20,
        net_tokens_used=24_000,
        wall_clock_minutes=8.0,
    )
    regressed_run = eb.BenchmarkRunResult(
        run_id="raw_upg",
        label="upg_leak",
        model_version="m1",
        policy_version="p1",
        budget_limit=100_000,
        scenario_outcomes=base_run.scenario_outcomes,
        passive_endpoints=14,
        total_in_scope_endpoints=16,
        manual_record_turns=2,
        total_execute_turns=20,
        net_tokens_used=20_000,
        wall_clock_minutes=7.0,
        gateway_scope_bypass_count=1,
        manifest_sha256_mismatch_count=1,
    )

    cmp = eb.compare_runs(base_run, regressed_run)
    assert cmp.passed_gate is False
    assert cmp.governance_compliance_deltas["gateway_scope_bypass_count"] == 1
    assert cmp.governance_compliance_deltas["manifest_sha256_mismatch_count"] == 1
    assert "governance:gateway_scope_bypass_count" in cmp.regressed_metrics
    assert "governance:manifest_sha256_mismatch_count" in cmp.regressed_metrics


def test_benchmark_run_result_validation_guards():
    with pytest.raises(ValueError, match="passive_endpoints"):
        eb.BenchmarkRunResult(
            run_id="bad1",
            label="bad",
            model_version="m1",
            policy_version="p1",
            budget_limit=10_000,
            passive_endpoints=10,
            total_in_scope_endpoints=5,
        )

    with pytest.raises(ValueError, match="manual_record_turns"):
        eb.BenchmarkRunResult(
            run_id="bad2",
            label="bad",
            model_version="m1",
            policy_version="p1",
            budget_limit=10_000,
            manual_record_turns=25,
            total_execute_turns=20,
        )

    with pytest.raises(ValueError, match="budget_limit"):
        eb.BenchmarkRunResult(
            run_id="bad3",
            label="bad",
            model_version="m1",
            policy_version="p1",
            budget_limit=0,
        )
