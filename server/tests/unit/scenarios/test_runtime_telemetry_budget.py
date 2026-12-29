"""Runtime telemetry feedback, branch yield efficiency, and budget governance tests."""

import importlib.util
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

from cyber_agent.core.projects.models import Project, ProjectStatus, ProjectType
from cyber_agent.scenarios.investigation import policy_engine as pe
from cyber_agent.scenarios.investigation import runtime_telemetry as rt

PROJECT_ID = "proj_" + "a" * 32


def make_project(*, elapsed_seconds=100, status=ProjectStatus.ACTIVE, now=None, **extra):
    current = now or datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC)
    if extra:
        return SimpleNamespace(
            id=PROJECT_ID,
            status=status,
            created_at=current - timedelta(seconds=elapsed_seconds),
            started_at=current - timedelta(seconds=elapsed_seconds),
            execution_seconds=0,
            **extra,
        )
    return Project(
        id=PROJECT_ID,
        project_type=ProjectType.DAST,
        title="Budget Test",
        status=status,
        created_at=current - timedelta(seconds=elapsed_seconds),
        updated_at=current,
        started_at=current - timedelta(seconds=elapsed_seconds),
        execution_seconds=0,
    )


def make_run(
    run_id,
    *,
    work_ref=None,
    sub_goal_id=None,
    input_tokens=0,
    output_tokens=0,
    cache_read_tokens=0,
    cache_write_tokens=0,
    turns=None,
    event_count=0,
    usage_in_context=False,
):
    usage = {
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "cache_read_tokens": cache_read_tokens,
        "cache_write_tokens": cache_write_tokens,
    }
    context = {}
    if sub_goal_id is not None:
        context["sub_goal_id"] = sub_goal_id
    if turns is not None:
        context["budget"] = {"turns_completed": turns}
    if usage_in_context:
        context["usage"] = usage
    return SimpleNamespace(
        run_id=run_id,
        work_ref=work_ref,
        event_count=event_count,
        context=context,
        usage=None if usage_in_context else SimpleNamespace(**usage),
    )


def test_read_gateway_telemetry_detects_high_block_rate_and_backoff_count(tmp_path):
    payload = {
        PROJECT_ID: {
            "updated_at": 1735387200.0,
            "prefixes": {
                "app.example:443/api/login": {
                    "host": "app.example:443",
                    "path_prefix": "/api/login",
                    "requests": 10,
                    "status_429": 4,
                    "status_503": 0,
                    "waf_blocks": 1,
                    "backoff_count": 4,
                    "avg_latency_ms": 145.5,
                    "block_rate": 0.4,
                },
                "app.example:443/api/search": {
                    "host": "app.example:443",
                    "path_prefix": "/api/search",
                    "requests": 50,
                    "status_429": 5,
                    "status_503": 0,
                    "waf_blocks": 0,
                    "backoff_count": 5,
                    "avg_latency_ms": 92.0,
                    "block_rate": 0.1,  # below 0.35, but backoff_count >= 5!
                },
                "app.example:443/static": {
                    "host": "app.example:443",
                    "path_prefix": "/static",
                    "requests": 20,
                    "status_429": 1,
                    "status_503": 0,
                    "waf_blocks": 0,
                    "backoff_count": 1,
                    "avg_latency_ms": 20.0,
                    "block_rate": 0.05,
                },
            },
        }
    }
    (tmp_path / rt.TELEMETRY_FILE).write_text(json.dumps(payload))

    telemetry = rt.read_gateway_telemetry(PROJECT_ID, traffic_root=tmp_path)
    assert telemetry["available"] is True
    assert telemetry["updated_at"] == 1735387200.0
    assert len(telemetry["prefixes"]) == 3

    high = telemetry["high_block_prefixes"]
    assert [item["prefix"] for item in high] == [
        "app.example:443/api/login",
        "app.example:443/api/search",
    ]
    assert "WAF blocks" in high[0]["advice"]
    assert "429/503" in high[1]["advice"]


def test_read_gateway_telemetry_handles_missing_and_corrupt_files(tmp_path):
    empty = rt.read_gateway_telemetry(PROJECT_ID, traffic_root=tmp_path)
    assert empty["available"] is False
    assert empty["high_block_prefixes"] == []

    (tmp_path / rt.TELEMETRY_FILE).write_text("{corrupt")
    bad = rt.read_gateway_telemetry(PROJECT_ID, traffic_root=tmp_path)
    assert bad["available"] is False
    assert bad["high_block_prefixes"] == []


def test_read_gateway_telemetry_integrates_with_noise_governor_flush(tmp_path):
    gateway_dir = Path(__file__).resolve().parents[4] / "deploy/images/egress-gateway"
    sys.path.insert(0, str(gateway_dir))
    try:
        spec = importlib.util.spec_from_file_location(
            "noise_governor_rt_ut", gateway_dir / "noise_governor.py"
        )
        ng = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ng)
    finally:
        sys.path.remove(str(gateway_dir))

    controller = ng.NoiseController(wall_clock=lambda: 1_700_000_000.0)
    addon = ng.NoiseGovernorAddon(controller)
    for _ in range(3):
        controller.observe(PROJECT_ID, "target.test:443", 429, {"Retry-After": "1"}, path="/api/auth")
    controller.observe(PROJECT_ID, "target.test:443", 200, {}, path="/api/auth")
    assert addon.flush_telemetry(tmp_path) is True

    telemetry = rt.read_gateway_telemetry(PROJECT_ID, traffic_root=tmp_path)
    assert telemetry["available"] is True
    assert len(telemetry["high_block_prefixes"]) == 1
    assert telemetry["high_block_prefixes"][0]["prefix"] == "target.test:443/api/auth"
    assert telemetry["high_block_prefixes"][0]["block_rate"] == 0.75


def test_compute_branch_efficiency_flags_low_yield_and_high_burn_branches():
    runs = [
        # Branch sg-1: 7 turns across 2 runs, 0 useful outputs -> flagged by turns >= 6
        make_run("r1", work_ref="step-1", sub_goal_id="sg-1", input_tokens=8_000, output_tokens=2_000, turns=4),
        make_run("r2", work_ref="step-2", sub_goal_id="sg-1", input_tokens=7_000, output_tokens=3_000, turns=3),
        # Branch sg-2: 3 turns, 120k tokens (including cache), 0 outputs -> flagged by tokens >= 100k
        make_run(
            "r3",
            work_ref="step-3",
            sub_goal_id="sg-2",
            input_tokens=40_000,
            output_tokens=10_000,
            cache_read_tokens=60_000,
            cache_write_tokens=10_000,
            turns=3,
            usage_in_context=True,
        ),
        # Branch sg-3: productive branch (8 turns, 3 useful outputs) -> NOT flagged
        make_run("r4", work_ref="step-4", sub_goal_id="sg-3", input_tokens=90_000, output_tokens=30_000, turns=8),
        # Standalone work_ref without sub_goal_id with explicit turns >= 6
        make_run("r5", work_ref="step-orphan", input_tokens=5_000, output_tokens=1_000, turns=6),
        # Standalone work_ref with only event_count (no turns_completed) -> must NOT falsely flag
        make_run("r6", work_ref="step-events-only", input_tokens=5_000, output_tokens=1_000, event_count=12),
        # Decide run with no work_ref / sub_goal_id -> ignored in branch efficiency
        make_run("r-decide", input_tokens=15_000, output_tokens=2_000, turns=2),
    ]

    result = rt.compute_branch_efficiency(
        runs,
        observations_by_run={"r4": ["obs-1", "obs-2"]},
        primitives_by_run={"r4": 1},
        findings_by_run={},
    )

    assert result["deprioritized_subgoals"] == ["sg-1", "sg-2"]
    assert result["deprioritized_branches"] == ["sg-1", "sg-2", "step-orphan"]
    assert result["branches"]["step-events-only"]["turns"] == 0
    assert result["branches"]["step-events-only"]["low_yield"] is False

    sg1 = result["branches"]["sg-1"]
    assert sg1["turns"] == 7
    assert sg1["total_tokens"] == 20_000
    assert sg1["useful_outputs"] == 0
    assert sg1["yield_efficiency"] == 0.0
    assert sg1["tokens_per_output"] is None
    assert sg1["low_yield"] is True
    assert "static JS unpacking" in sg1["pivot_advice"]

    sg2 = result["branches"]["sg-2"]
    assert sg2["total_tokens"] == 120_000
    assert sg2["low_yield"] is True
    assert "120000 tokens" in sg2["pivot_advice"]

    sg3 = result["branches"]["sg-3"]
    assert sg3["useful_outputs"] == 3
    assert sg3["yield_efficiency"] == round(3 / 8, 4)
    assert sg3["tokens_per_output"] == 40_000.0
    assert sg3["low_yield"] is False
    assert sg3["pivot_advice"] is None


def test_evaluate_project_budget_transitions_ok_warning_exhausted():
    now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC)
    policy = pe.ProjectPolicySpec(
        token_budget_limit=100_000,
        token_warn_ratio=0.8,
        wall_clock_limit_seconds=1_000,
    )

    # OK state
    ok_status = rt.evaluate_project_budget(
        make_project(elapsed_seconds=200, now=now),
        [make_run("r1", input_tokens=30_000, output_tokens=10_000)],
        policy=policy,
        now=now,
    )
    assert ok_status.state == "ok"
    assert ok_status.should_stop_dispatch is False
    assert ok_status.total_tokens == 40_000
    assert ok_status.remaining_tokens == 60_000
    assert ok_status.elapsed_seconds == 200.0
    assert ok_status.warnings == []

    # Warning state (85% token budget)
    warn_status = rt.evaluate_project_budget(
        make_project(elapsed_seconds=500, now=now),
        [
            make_run("r1", input_tokens=50_000, output_tokens=10_000, cache_read_tokens=20_000, cache_write_tokens=5_000)
        ],
        policy=policy,
        now=now,
    )
    assert warn_status.state == "warning"
    assert warn_status.should_stop_dispatch is False
    assert warn_status.total_tokens == 85_000
    assert warn_status.remaining_tokens == 15_000
    assert len(warn_status.warnings) == 1
    assert "85.0%" in warn_status.warnings[0]

    # Exhausted by token budget -> graceful stop
    tok_exhausted = rt.evaluate_project_budget(
        make_project(elapsed_seconds=500, now=now),
        [make_run("r1", input_tokens=80_000, output_tokens=25_000)],
        policy=policy,
        now=now,
    )
    assert tok_exhausted.state == "exhausted"
    assert tok_exhausted.should_stop_dispatch is True
    assert tok_exhausted.remaining_tokens == 0
    assert any("Token budget exhausted" in w for w in tok_exhausted.warnings)

    # Exhausted by wall-clock limit -> graceful stop
    wall_exhausted = rt.evaluate_project_budget(
        make_project(elapsed_seconds=1_050, now=now),
        [make_run("r1", input_tokens=10_000, output_tokens=2_000)],
        policy=policy,
        now=now,
    )
    assert wall_exhausted.state == "exhausted"
    assert wall_exhausted.should_stop_dispatch is True
    assert wall_exhausted.remaining_wall_clock_seconds == 0.0
    assert any("Wall-clock budget exhausted" in w for w in wall_exhausted.warnings)

    # Rollback flag (enforce=False) reports exhaustion without forcing hard stop
    soft = rt.evaluate_project_budget(
        make_project(elapsed_seconds=1_200, now=now),
        [make_run("r1", input_tokens=120_000)],
        policy=policy,
        now=now,
        enforce=False,
    )
    assert soft.state == "exhausted"
    assert soft.should_stop_dispatch is False


def test_render_runtime_telemetry_combines_all_signals_for_decide(tmp_path):
    now = datetime(2026, 12, 28, 12, 0, 0, tzinfo=UTC)
    (tmp_path / rt.TELEMETRY_FILE).write_text(
        json.dumps(
            {
                PROJECT_ID: {
                    "updated_at": 1735387200.0,
                    "prefixes": {
                        "api.target.test:443/v1/login": {
                            "host": "api.target.test:443",
                            "path_prefix": "/v1/login",
                            "requests": 10,
                            "status_429": 6,
                            "status_503": 0,
                            "waf_blocks": 0,
                            "backoff_count": 6,
                            "avg_latency_ms": 210.0,
                            "block_rate": 0.6,
                        }
                    },
                }
            }
        )
    )
    project = make_project(elapsed_seconds=900, now=now)
    policy = pe.ProjectPolicySpec(token_budget_limit=200_000, wall_clock_limit_seconds=1_000)
    runs = [
        make_run("r1", work_ref="step-1", sub_goal_id="sg-brute", input_tokens=110_000, turns=7),
        make_run("r2", work_ref="step-2", sub_goal_id="sg-good", input_tokens=10_000, turns=2),
    ]

    view = rt.render_runtime_telemetry(
        project,
        runs,
        traffic_root=tmp_path,
        policy=policy,
        findings_by_run={"r2": ["f1"]},
        now=now,
    )

    # JSON-serializable for Decide <runtime> prompt injection
    encoded = json.dumps(view)
    assert encoded

    assert view["budget"]["state"] == "warning"  # wall clock at 90%
    assert view["budget"]["total_tokens"] == 120_000
    assert view["deprioritized_subgoals"] == ["sg-brute"]
    assert len(view["high_block_prefixes"]) == 1
    assert view["high_block_prefixes"][0]["prefix"] == "api.target.test:443/v1/login"
    assert len(view["advice"]) >= 3
