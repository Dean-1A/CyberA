"""Runtime telemetry feedback, branch yield efficiency, and budget governance.

Closes the runtime feedback loop between the recording egress gateway,
Dispatcher run usage/turns, and Decide's planning/scheduling loop:

- ``read_gateway_telemetry`` reads ``<traffic_root>/_noise_telemetry.json``
  safely and surfaces prefixes experiencing heavy 429/WAF throttling.
- ``compute_branch_efficiency`` aggregates token burn, turns, and useful
  outputs (observations, primitives, findings) per ``sub_goal_id`` / ``work_ref``
  to flag low-yield / high-burn branches for scheduler deprioritization and
  pivot advice.
- ``evaluate_project_budget`` aggregates project-level token consumption and
  wall-clock elapsed time against policy limits, emitting warning / hard-stop
  signals so the scheduler halts new dispatches gracefully without truncating
  final report generation.
- ``render_runtime_telemetry`` combines all three into a compact structured
  dict ready to inject into Decide's ``<runtime>`` view.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from cyber_agent.core.runs.models import PENDING_STATUSES
from cyber_agent.scenarios.investigation import traffic

LOG = logging.getLogger(__name__)
TELEMETRY_FILE = "_noise_telemetry.json"

HIGH_BLOCK_RATE_THRESHOLD = 0.35
HIGH_BACKOFF_COUNT_THRESHOLD = 5
LOW_YIELD_MIN_TURNS = 6
HIGH_BURN_TOKEN_THRESHOLD = 100_000
DEFAULT_WARN_RATIO = 0.8
USAGE_GRACE_SECONDS = 300


class BudgetStatus(BaseModel):
    """Project-level token and wall-clock budget evaluation result."""

    state: Literal["ok", "warning", "exhausted"]
    should_stop_dispatch: bool
    warnings: list[str] = Field(default_factory=list)
    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    cache_read_tokens: int = Field(default=0, ge=0)
    cache_write_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)
    pending_usage: int = Field(default=0, ge=0)
    overdue_usage: int = Field(default=0, ge=0)
    token_budget_limit: int | None = None
    remaining_tokens: int | None = None
    token_usage_ratio: float | None = None
    elapsed_seconds: float = Field(default=0.0, ge=0.0)
    wall_clock_limit_seconds: int | None = None
    remaining_wall_clock_seconds: float | None = None
    wall_clock_usage_ratio: float | None = None


def _get(obj: Any, *names: str, default: Any = None) -> Any:
    if obj is None:
        return default
    for name in names:
        if isinstance(obj, Mapping):
            if name in obj and obj[name] is not None:
                return obj[name]
        else:
            val = getattr(obj, name, None)
            if val is not None:
                return val
    return default


def _as_nonneg_int(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return 0
    return max(0, parsed)


def _as_nonneg_float(value: Any) -> float:
    if isinstance(value, bool):
        return 0.0
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return 0.0
    if parsed != parsed:  # NaN
        return 0.0
    return max(0.0, parsed)


def _count_output(mapping: Mapping[str, Any] | None, run_id: str | None) -> int:
    if not mapping or not run_id:
        return 0
    entry = mapping.get(run_id)
    if entry is None:
        return 0
    if isinstance(entry, int) and not isinstance(entry, bool):
        return max(0, entry)
    if isinstance(entry, (list, tuple, set, frozenset, dict)):
        return len(entry)
    return 0


def _extract_usage(run: Any) -> dict[str, int]:
    context = _get(run, "context", default={})
    if not isinstance(context, Mapping):
        context = {}
    result = _get(run, "result", default=None)
    usage = _get(run, "usage") or context.get("usage") or _get(result, "usage")
    if usage is None:
        return {
            "input_tokens": 0,
            "output_tokens": 0,
            "cache_read_tokens": 0,
            "cache_write_tokens": 0,
            "total_tokens": 0,
        }
    input_tokens = _as_nonneg_int(_get(usage, "input_tokens", default=0))
    output_tokens = _as_nonneg_int(_get(usage, "output_tokens", default=0))
    cache_read = _as_nonneg_int(_get(usage, "cache_read_tokens", default=0))
    cache_write = _as_nonneg_int(_get(usage, "cache_write_tokens", default=0))
    subtotal = input_tokens + output_tokens + cache_read + cache_write
    if subtotal == 0:
        subtotal = _as_nonneg_int(_get(usage, "total_tokens", default=0))
    return {
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "cache_read_tokens": cache_read,
        "cache_write_tokens": cache_write,
        "total_tokens": subtotal,
    }


def _extract_turns(run: Any) -> int:
    context = _get(run, "context", default={})
    if not isinstance(context, Mapping):
        context = {}
    budget = _get(run, "budget") or context.get("budget")
    if budget is not None:
        turns = _as_nonneg_int(_get(budget, "turns_completed", "turns", default=0))
        if turns > 0:
            return turns
    explicit = _as_nonneg_int(_get(run, "turns", default=0))
    if explicit > 0:
        return explicit
    return 0


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _compute_elapsed_seconds(project: Any, now: datetime) -> float:
    elapsed_fn = getattr(project, "elapsed_execution_seconds", None)
    if callable(elapsed_fn):
        try:
            return max(0.0, float(elapsed_fn(now)))
        except TypeError:
            pass
    base = _as_nonneg_float(_get(project, "execution_seconds", default=0.0))
    status_raw = _get(project, "status", default=None)
    status_str = str(getattr(status_raw, "value", status_raw or "")).lower()
    is_running = status_str in {"", "initializing", "active", "verifying", "running"}
    started_at = _get(project, "started_at", "created_at", default=None)
    if is_running and isinstance(started_at, datetime):
        delta = (_ensure_utc(now) - _ensure_utc(started_at)).total_seconds()
        base += max(0.0, delta)
    return round(base, 2)


def _unwrap_policy(policy: Any) -> Any:
    if policy is None:
        return None
    inner = getattr(policy, "policy", None)
    return inner if inner is not None else policy


def read_gateway_telemetry(
    project_id: str,
    *,
    traffic_root: Path | str | None = None,
) -> dict[str, Any]:
    """Read ``<traffic_root>/_noise_telemetry.json`` safely for one project.

    Identifies high-block prefixes where ``block_rate >= 0.35`` or
    ``backoff_count >= 5``. Never raises on missing or malformed files.
    """
    empty: dict[str, Any] = {
        "available": False,
        "updated_at": None,
        "prefixes": {},
        "high_block_prefixes": [],
    }
    directory = Path(traffic_root) if traffic_root is not None else traffic.root()
    if directory is None:
        return empty

    path = directory / TELEMETRY_FILE
    if not path.is_file():
        return empty

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        LOG.warning("could not read gateway telemetry %s: %s", path, exc)
        return empty

    if not isinstance(raw, dict):
        return empty

    project_entry = raw.get(project_id)
    if not isinstance(project_entry, dict):
        return empty

    raw_prefixes = project_entry.get("prefixes")
    if not isinstance(raw_prefixes, dict):
        return empty

    prefixes: dict[str, dict[str, Any]] = {}
    high_block: list[dict[str, Any]] = []
    for key, item in sorted(raw_prefixes.items()):
        if not isinstance(key, str) or not isinstance(item, dict):
            continue
        requests = _as_nonneg_int(item.get("requests", 0))
        status_429 = _as_nonneg_int(item.get("status_429", 0))
        status_503 = _as_nonneg_int(item.get("status_503", 0))
        waf_blocks = _as_nonneg_int(item.get("waf_blocks", 0))
        backoff_count = _as_nonneg_int(item.get("backoff_count", 0))
        avg_latency_ms = round(_as_nonneg_float(item.get("avg_latency_ms", 0.0)), 2)
        raw_rate = item.get("block_rate")
        if raw_rate is None:
            block_rate = round(backoff_count / requests, 4) if requests else 0.0
        else:
            block_rate = round(min(1.0, _as_nonneg_float(raw_rate)), 4)

        entry = {
            "host": str(item.get("host") or ""),
            "path_prefix": str(item.get("path_prefix") or ""),
            "requests": requests,
            "status_429": status_429,
            "status_503": status_503,
            "waf_blocks": waf_blocks,
            "backoff_count": backoff_count,
            "avg_latency_ms": avg_latency_ms,
            "block_rate": block_rate,
        }
        prefixes[key] = entry
        if (
            block_rate >= HIGH_BLOCK_RATE_THRESHOLD
            or backoff_count >= HIGH_BACKOFF_COUNT_THRESHOLD
        ):
            reason = (
                "WAF blocks detected"
                if waf_blocks > 0
                else "HTTP 429/503 throttling detected"
            )
            high_block.append(
                {
                    "prefix": key,
                    **entry,
                    "advice": (
                        f"{reason} on {key} (block_rate={block_rate:.0%}, "
                        f"backoffs={backoff_count}); reduce probe frequency or pivot to "
                        "static JS/passive analysis."
                    ),
                }
            )

    high_block.sort(
        key=lambda item: (-item["block_rate"], -item["backoff_count"], item["prefix"])
    )
    updated_at = project_entry.get("updated_at")
    return {
        "available": True,
        "updated_at": float(updated_at) if isinstance(updated_at, (int, float)) else None,
        "prefixes": prefixes,
        "high_block_prefixes": high_block,
    }


def compute_branch_efficiency(
    runs: Iterable[Any],
    *,
    observations_by_run: Mapping[str, Any] | None = None,
    primitives_by_run: Mapping[str, Any] | None = None,
    findings_by_run: Mapping[str, Any] | None = None,
    facts_by_run: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Aggregate run token usage, turns, and useful outputs per branch.

    Groups runs by ``sub_goal_id`` when present, else by ``work_ref``.
    Flags low-yield / high-burn branches where settled (non-in-flight) runs
    have ``turns >= 6`` or ``total_tokens >= 100_000`` with ``useful_outputs == 0``.
    """
    buckets: dict[str, dict[str, Any]] = {}
    # An omitted data source is not evidence of zero output. Explicit empty
    # counters, on the other hand, are a measurement.
    measured = any(
        source is not None
        for source in (
            observations_by_run,
            primitives_by_run,
            findings_by_run,
            facts_by_run,
        )
    )

    for run in runs:
        task_kind = str(_get(run, "task_kind", default="") or "").lower()
        if task_kind in {"decide", "reason", "report"}:
            continue
        run_id = _get(run, "run_id", "id")
        work_ref = _get(run, "work_ref")
        context = _get(run, "context", default={})
        if not isinstance(context, Mapping):
            context = {}
        sub_goal_id = _get(run, "sub_goal_id", "subgoal_id") or context.get(
            "sub_goal_id"
        ) or context.get("subgoal_id")

        if sub_goal_id:
            branch_key = str(sub_goal_id)
            branch_kind = "sub_goal"
        elif work_ref:
            branch_key = str(work_ref)
            branch_kind = "work_ref"
        else:
            continue

        bucket = buckets.get(branch_key)
        if bucket is None:
            bucket = buckets[branch_key] = {
                "branch_id": branch_key,
                "branch_kind": branch_kind,
                "sub_goal_id": str(sub_goal_id) if sub_goal_id else None,
                "work_refs": set(),
                "run_count": 0,
                "turns": 0,
                "settled_turns": 0,
                "input_tokens": 0,
                "output_tokens": 0,
                "cache_read_tokens": 0,
                "cache_write_tokens": 0,
                "total_tokens": 0,
                "settled_tokens": 0,
                "observations": 0,
                "primitives": 0,
                "findings": 0,
                "facts": 0,
            }

        status_raw = _get(run, "status", default="")
        status_str = str(getattr(status_raw, "value", status_raw or "")).lower()
        in_flight = status_str in PENDING_STATUSES

        usage = _extract_usage(run)
        turns = _extract_turns(run)
        obs = _count_output(observations_by_run, run_id)
        prims = _count_output(primitives_by_run, run_id)
        finds = _count_output(findings_by_run, run_id)
        facts = _count_output(facts_by_run, run_id)

        bucket["run_count"] += 1
        if work_ref:
            bucket["work_refs"].add(str(work_ref))
        bucket["turns"] += turns
        bucket["input_tokens"] += usage["input_tokens"]
        bucket["output_tokens"] += usage["output_tokens"]
        bucket["cache_read_tokens"] += usage["cache_read_tokens"]
        bucket["cache_write_tokens"] += usage["cache_write_tokens"]
        bucket["total_tokens"] += usage["total_tokens"]
        if not in_flight:
            bucket["settled_turns"] += turns
            bucket["settled_tokens"] += usage["total_tokens"]
        bucket["observations"] += obs
        bucket["primitives"] += prims
        bucket["findings"] += finds
        bucket["facts"] += facts

    branches: dict[str, dict[str, Any]] = {}
    deprioritized_subgoals: list[str] = []
    deprioritized_branches: list[str] = []

    for key in sorted(buckets):
        b = buckets[key]
        useful = b["observations"] + b["primitives"] + b["findings"] + b["facts"]
        turns = b["turns"]
        total_tokens = b["total_tokens"]
        settled_turns = b["settled_turns"]
        settled_tokens = b["settled_tokens"]
        yield_efficiency = round(useful / max(1, turns), 4)
        tokens_per_output = round(total_tokens / useful, 2) if useful > 0 else None

        high_turns = measured and settled_turns >= LOW_YIELD_MIN_TURNS and useful == 0
        high_burn = measured and settled_tokens >= HIGH_BURN_TOKEN_THRESHOLD and useful == 0
        low_yield = high_turns or high_burn

        pivot_advice: str | None = None
        if high_turns and high_burn:
            pivot_advice = (
                f"Branch {key} spent {settled_turns} turns and {settled_tokens} tokens with 0 useful "
                "outputs; deprioritize and switch to static JS unpacking or next hypothesis."
            )
        elif high_burn:
            pivot_advice = (
                f"Branch {key} burned {settled_tokens} tokens with 0 useful outputs; "
                "pause brute-force probing and switch to static JS unpacking or next hypothesis."
            )
        elif high_turns:
            pivot_advice = (
                f"Branch {key} ran {settled_turns} turns with 0 useful outputs; "
                "deprioritize and switch to static JS unpacking or next hypothesis."
            )

        branches[key] = {
            "branch_id": b["branch_id"],
            "branch_kind": b["branch_kind"],
            "sub_goal_id": b["sub_goal_id"],
            "work_refs": sorted(b["work_refs"]),
            "run_count": b["run_count"],
            "turns": turns,
            "input_tokens": b["input_tokens"],
            "output_tokens": b["output_tokens"],
            "cache_read_tokens": b["cache_read_tokens"],
            "cache_write_tokens": b["cache_write_tokens"],
            "total_tokens": total_tokens,
            "observations": b["observations"] if observations_by_run is not None else None,
            "primitives": b["primitives"] if primitives_by_run is not None else None,
            "findings": b["findings"] if findings_by_run is not None else None,
            "facts": b["facts"] if facts_by_run is not None else None,
            "useful_outputs": useful if measured else None,
            "yield_efficiency": yield_efficiency if measured else None,
            "tokens_per_output": tokens_per_output,
            "low_yield": low_yield,
            "deprioritize": low_yield,
            "pivot_advice": pivot_advice,
        }
        if low_yield:
            deprioritized_branches.append(key)
            if b["sub_goal_id"]:
                deprioritized_subgoals.append(b["sub_goal_id"])

    return {
        "branches": branches,
        "deprioritized_subgoals": sorted(set(deprioritized_subgoals)),
        "deprioritized_branches": sorted(set(deprioritized_branches)),
    }


def evaluate_project_budget(
    project: Any,
    runs: Iterable[Any],
    *,
    policy: Any = None,
    now: datetime | None = None,
    enforce: bool = True,
) -> BudgetStatus:
    """Evaluate cumulative project token usage and wall-clock budget status."""
    spec = _unwrap_policy(policy)
    current_now = now or datetime.now(UTC)

    input_tokens = 0
    output_tokens = 0
    cache_read_tokens = 0
    cache_write_tokens = 0
    total_tokens = 0
    pending_usage = overdue_usage = 0

    for run in runs:
        if (
            _get(run, "status") == "succeeded"
            and _get(_get(run, "context"), "usage_sync_pending") is True
        ):
            pending_usage += 1
            finished = _get(run, "finished_at")
            if not isinstance(finished, datetime) or (
                _ensure_utc(current_now) - _ensure_utc(finished)
            ).total_seconds() >= USAGE_GRACE_SECONDS:
                overdue_usage += 1
        usage = _extract_usage(run)
        input_tokens += usage["input_tokens"]
        output_tokens += usage["output_tokens"]
        cache_read_tokens += usage["cache_read_tokens"]
        cache_write_tokens += usage["cache_write_tokens"]
        total_tokens += usage["total_tokens"]

    elapsed_seconds = _compute_elapsed_seconds(project, current_now)

    token_limit = _get(spec, "token_budget_limit")
    if token_limit is None:
        token_limit = _get(project, "token_budget_limit")
    if token_limit is not None:
        token_limit = _as_nonneg_int(token_limit) or None

    warn_ratio = _get(spec, "token_warn_ratio")
    warn_ratio = (
        min(1.0, max(0.01, _as_nonneg_float(warn_ratio)))
        if warn_ratio is not None
        else DEFAULT_WARN_RATIO
    )

    wall_limit = _get(spec, "wall_clock_limit_seconds")
    if wall_limit is None:
        wall_limit = _get(project, "wall_clock_limit_seconds", "deadline_budget_seconds")
    if wall_limit is not None:
        wall_limit = _as_nonneg_int(wall_limit) or None

    remaining_tokens = (
        max(0, token_limit - total_tokens) if token_limit is not None else None
    )
    token_ratio = (
        round(total_tokens / token_limit, 4) if token_limit is not None else None
    )
    remaining_wall = (
        round(max(0.0, wall_limit - elapsed_seconds), 2)
        if wall_limit is not None
        else None
    )
    wall_ratio = (
        round(elapsed_seconds / wall_limit, 4) if wall_limit is not None else None
    )

    warnings: list[str] = []
    exhausted = False
    warning = False

    if token_limit is not None:
        if total_tokens >= token_limit:
            exhausted = True
            warnings.append(
                f"Token budget exhausted ({total_tokens}/{token_limit}); "
                "halt new step dispatches and finalize findings report."
            )
        elif total_tokens >= token_limit * warn_ratio:
            warning = True
            pct = (total_tokens / token_limit) * 100.0
            warnings.append(
                f"Token budget at {pct:.1f}% ({total_tokens}/{token_limit}, "
                f"remaining={remaining_tokens}); focus on high-yield hypotheses."
            )

    if wall_limit is not None:
        if elapsed_seconds >= wall_limit:
            exhausted = True
            warnings.append(
                f"Wall-clock budget exhausted ({elapsed_seconds:.0f}s/{wall_limit}s); "
                "halt new step dispatches and finalize findings report."
            )
        elif elapsed_seconds >= wall_limit * warn_ratio:
            warning = True
            pct = (elapsed_seconds / wall_limit) * 100.0
            warnings.append(
                f"Wall-clock budget at {pct:.1f}% ({elapsed_seconds:.0f}s/{wall_limit}s, "
                f"remaining={remaining_wall:.0f}s); prepare convergence."
            )

    state: Literal["ok", "warning", "exhausted"]
    if exhausted:
        state = "exhausted"
    elif warning:
        state = "warning"
    else:
        state = "ok"

    return BudgetStatus(
        state=state,
        should_stop_dispatch=bool(exhausted and enforce),
        warnings=warnings,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        cache_read_tokens=cache_read_tokens,
        cache_write_tokens=cache_write_tokens,
        total_tokens=total_tokens,
        pending_usage=pending_usage,
        overdue_usage=overdue_usage,
        token_budget_limit=token_limit,
        remaining_tokens=remaining_tokens,
        token_usage_ratio=token_ratio,
        elapsed_seconds=elapsed_seconds,
        wall_clock_limit_seconds=wall_limit,
        remaining_wall_clock_seconds=remaining_wall,
        wall_clock_usage_ratio=wall_ratio,
    )


def load_run_output_counts(
    conn: Any,
    project_id: str,
    runs: Iterable[Any],
) -> tuple[
    dict[str, int] | None,
    dict[str, int] | None,
    dict[str, int] | None,
    dict[str, int] | None,
]:
    """Query per-run observation, primitive, finding, and active product Fact counts.

    All queries on ``investigation_tool_receipts`` and
    ``investigation_finding_occurrences`` are scoped with ``run_id IN (...)`` so
    MySQL uses the leftmost ``(run_id, ...)`` index rather than scanning across
    projects. Returns ``(None, None, None, None)`` when ``conn`` is not a real
    DB connection, no eligible runs exist, or none of the backing tables exist.
    """
    from sqlalchemy import case, func, select
    from sqlalchemy.exc import OperationalError, ProgrammingError

    from cyber_agent.persistence import tables as t
    from cyber_agent.scenarios.investigation import repository as repo

    if not repo._is_db_conn(conn):
        return None, None, None, None

    run_list = list(runs)
    run_ids: list[str] = []
    seen_run_ids: set[str] = set()
    step_runs: dict[str, list[str]] = {}
    latest_run_by_step: dict[str, str] = {}
    for run in run_list:
        task_kind = str(_get(run, "task_kind", default="") or "").lower()
        if task_kind in {"decide", "reason", "report"}:
            continue
        rid = _get(run, "run_id", "id")
        if not rid:
            continue
        rid_str = str(rid)
        if rid_str not in seen_run_ids:
            seen_run_ids.add(rid_str)
            run_ids.append(rid_str)
        wref = _get(run, "work_ref")
        if wref:
            wref_str = str(wref)
            sruns = step_runs.setdefault(wref_str, [])
            if rid_str not in sruns:
                sruns.append(rid_str)
            latest_run_by_step[wref_str] = rid_str

    if not run_ids:
        return None, None, None, None

    obs_by_run: dict[str, int] | None = None
    prims_by_run: dict[str, int] | None = None
    finds_by_run: dict[str, int] | None = None
    facts_by_run: dict[str, int] | None = None

    try:
        obs_tbl = t.investigation_asset_observations
        obs_rows = conn.execute(
            select(obs_tbl.c.run_id, func.count())
            .where(
                obs_tbl.c.project_id == project_id,
                obs_tbl.c.run_id.in_(run_ids),
            )
            .group_by(obs_tbl.c.run_id)
        ).all()
        obs_by_run = {str(rid): int(cnt) for rid, cnt in obs_rows if rid}
    except (OperationalError, ProgrammingError) as exc:
        if not repo.is_missing_table_error(exc):
            raise

    try:
        occ_tbl = t.investigation_finding_occurrences
        find_rows = conn.execute(
            select(occ_tbl.c.run_id, func.count())
            .where(
                occ_tbl.c.run_id.in_(run_ids),
                occ_tbl.c.project_id == project_id,
            )
            .group_by(occ_tbl.c.run_id)
        ).all()
        finds_by_run = {str(rid): int(cnt) for rid, cnt in find_rows if rid}
    except (OperationalError, ProgrammingError) as exc:
        if not repo.is_missing_table_error(exc):
            raise

    prim_counts: dict[str, int] = {}
    fact_counts: dict[str, int] = {}
    prim_measured = False
    fact_measured = False
    try:
        rec_tbl = t.investigation_tool_receipts
        rec_rows = conn.execute(
            select(rec_tbl.c.run_id, rec_tbl.c.tool_name, func.count())
            .where(
                rec_tbl.c.run_id.in_(run_ids),
                rec_tbl.c.project_id == project_id,
                rec_tbl.c.tool_name.in_(("record_primitive", "record_fact")),
            )
            .group_by(rec_tbl.c.run_id, rec_tbl.c.tool_name)
        ).all()
        prim_measured = True
        fact_measured = True
        for rid, tool_name, cnt in rec_rows:
            if not rid:
                continue
            rid_str = str(rid)
            if tool_name == "record_primitive":
                prim_counts[rid_str] = prim_counts.get(rid_str, 0) + int(cnt)
            elif tool_name == "record_fact":
                fact_counts[rid_str] = fact_counts.get(rid_str, 0) + int(cnt)
    except (OperationalError, ProgrammingError) as exc:
        if not repo.is_missing_table_error(exc):
            raise

    step_ids = list(latest_run_by_step)
    if step_ids:
        # Attribute primitives linked via source_fact_id -> product edge only for
        # the unattributed delta across ALL runs of that step (preventing double-count
        # across EXECUTE + EXECUTE_CONCLUDE runs of the same step).
        try:
            prim_tbl = t.investigation_primitives
            edge_tbl = t.investigation_intent_edges
            prim_rows = conn.execute(
                select(edge_tbl.c.intent_id, func.count(prim_tbl.c.id))
                .select_from(
                    prim_tbl.join(
                        edge_tbl,
                        (edge_tbl.c.project_id == prim_tbl.c.project_id)
                        & (edge_tbl.c.fact_id == prim_tbl.c.source_fact_id)
                        & (edge_tbl.c.edge_role == "product"),
                    )
                )
                .where(
                    prim_tbl.c.project_id == project_id,
                    prim_tbl.c.source_fact_id.is_not(None),
                    edge_tbl.c.intent_id.in_(step_ids),
                )
                .group_by(edge_tbl.c.intent_id)
            ).all()
            prim_measured = True
            for intent_id, cnt in prim_rows:
                intent_key = str(intent_id)
                latest_rid = latest_run_by_step.get(intent_key)
                if not latest_rid or not cnt:
                    continue
                already = sum(
                    prim_counts.get(rid, 0) for rid in step_runs.get(intent_key, ())
                )
                missing = int(cnt) - already
                if missing > 0:
                    prim_counts[latest_rid] = prim_counts.get(latest_rid, 0) + missing
        except (OperationalError, ProgrammingError) as exc:
            if not repo.is_missing_table_error(exc):
                raise

        # Include active product Facts (both record_fact and conclude_intent),
        # excluding withdrawn Facts and avoiding double-counting across step runs.
        try:
            edge_tbl = t.investigation_intent_edges
            fact_tbl = t.investigation_facts
            fact_rows = conn.execute(
                select(
                    edge_tbl.c.intent_id,
                    func.count(edge_tbl.c.fact_id),
                    func.sum(case((fact_tbl.c.withdrawn_at.is_(None), 1), else_=0)),
                )
                .select_from(
                    edge_tbl.join(
                        fact_tbl,
                        (fact_tbl.c.project_id == edge_tbl.c.project_id)
                        & (fact_tbl.c.id == edge_tbl.c.fact_id),
                    )
                )
                .where(
                    edge_tbl.c.project_id == project_id,
                    edge_tbl.c.edge_role == "product",
                    edge_tbl.c.intent_id.in_(step_ids),
                )
                .group_by(edge_tbl.c.intent_id)
            ).all()
            fact_measured = True
            for intent_id, total_edges, active_edges in fact_rows:
                intent_key = str(intent_id)
                latest_rid = latest_run_by_step.get(intent_key)
                if not latest_rid or not total_edges:
                    continue
                sruns = step_runs.get(intent_key, ())
                already = sum(fact_counts.get(rid, 0) for rid in sruns)
                active = int(active_edges or 0)
                if active > already:
                    fact_counts[latest_rid] = fact_counts.get(latest_rid, 0) + (
                        active - already
                    )
                elif active < already:
                    excess = already - active
                    for rid in reversed(sruns):
                        if excess <= 0:
                            break
                        cur = fact_counts.get(rid, 0)
                        trim = min(cur, excess)
                        if trim:
                            fact_counts[rid] = cur - trim
                            excess -= trim
        except (OperationalError, ProgrammingError) as exc:
            if not repo.is_missing_table_error(exc):
                raise

    if prim_measured:
        prims_by_run = prim_counts
    if fact_measured:
        facts_by_run = fact_counts

    return obs_by_run, prims_by_run, finds_by_run, facts_by_run


def render_runtime_telemetry(
    project: Any,
    runs: Iterable[Any],
    *,
    traffic_root: Path | str | None = None,
    policy: Any = None,
    observations_by_run: Mapping[str, Any] | None = None,
    primitives_by_run: Mapping[str, Any] | None = None,
    findings_by_run: Mapping[str, Any] | None = None,
    facts_by_run: Mapping[str, Any] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Build a compact runtime telemetry view for Decide and scheduler deprioritization."""
    run_list = list(runs)
    project_id = str(_get(project, "id", "project_id", default=""))
    gateway = read_gateway_telemetry(project_id, traffic_root=traffic_root)
    efficiency = compute_branch_efficiency(
        run_list,
        observations_by_run=observations_by_run,
        primitives_by_run=primitives_by_run,
        findings_by_run=findings_by_run,
        facts_by_run=facts_by_run,
    )
    budget = evaluate_project_budget(project, run_list, policy=policy, now=now)

    advice: list[str] = list(budget.warnings)
    for item in gateway["high_block_prefixes"]:
        advice.append(item["advice"])
    for branch in efficiency["branches"].values():
        if branch["pivot_advice"]:
            advice.append(branch["pivot_advice"])

    return {
        "budget": budget.model_dump(mode="json"),
        "high_block_prefixes": gateway["high_block_prefixes"],
        "gateway_updated_at": gateway["updated_at"],
        "deprioritized_subgoals": efficiency["deprioritized_subgoals"],
        "deprioritized_branches": efficiency["deprioritized_branches"],
        "branch_efficiency": efficiency["branches"],
        "advice": advice,
    }
