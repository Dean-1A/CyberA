"""Pure Run/event response projections; no database access or execution transitions."""

import json
from typing import Any

from dispatcher_contracts import (
    AgentRunSpecV1,
    AttemptStatus,
    BudgetUsage,
    Run,
    RunAttempt,
    RunStatus,
    RunUsage,
)


def run_view(row, attempts, observability) -> Run:
    spec = AgentRunSpecV1.model_validate_json(row["spec_json"])
    totals = {
        "input_tokens": observability["input_tokens"] or 0,
        "output_tokens": observability["output_tokens"] or 0,
        "cache_read_tokens": observability["cache_read_tokens"] or 0,
        "cache_write_tokens": observability["cache_write_tokens"] or 0,
    }
    total_input = totals["input_tokens"] + totals["cache_read_tokens"]
    event_model = observability["model"]
    route = json.loads(row["llm_route_json"]) if row["llm_route_json"] else None
    model = event_model or (route["model_id"] if route else None)
    resumed_attempt_number = observability["resumed_attempt"]
    resumed_attempt = next(
        (
            item
            for item in reversed(attempts)
            if resumed_attempt_number is not None
            and int(item["attempt"]) == int(resumed_attempt_number)
            and item["session_id"]
        ),
        None,
    )
    return Run(
        input_context_budget=route["context_window"] - route["max_tokens"]
        if route and "context_window" in route
        else None,
        error_code=row["error_code"],
        error_detail=row["error_detail"],
        id=row["id"],
        client_id=row["client_id"],
        status=RunStatus(row["status"]),
        spec_sha256=row["spec_sha256"],
        correlation=spec.correlation,
        worker_profile=spec.worker_profile,
        llm_model_id=spec.llm_model_id,
        model=model,
        attempts=[
            RunAttempt(
                attempt=item["attempt"],
                status=AttemptStatus(item["status"]),
                worker_replica=item["worker_replica"],
                environment_id=item["environment_id"],
                session_id=item["session_id"],
                lease_expires_at=item["lease_expires_at"],
                started_at=item["started_at"],
                finished_at=item["finished_at"],
                error_code=item["error_code"],
                error_detail=item["error_detail"],
                budget=BudgetUsage.model_validate_json(item["budget_json"])
                if item["budget_json"]
                else None,
            )
            for item in attempts
        ],
        budget=BudgetUsage.model_validate_json(attempts[-1]["budget_json"])
        if attempts and attempts[-1]["budget_json"]
        else None,
        event_count=int(observability["event_count"] or 0),
        resumed_from_session=resumed_attempt is not None,
        browser_released=(
            all(
                not item.get("browser_json")
                or json.loads(item["browser_json"]).get("released") is True
                for item in attempts
            )
            if spec.execution.browser_access == "project"
            else None
        ),
        resume_session_id=(
            str(resumed_attempt["session_id"]) if resumed_attempt is not None else None
        ),
        usage=RunUsage(
            **totals,
            cache_hit_rate=(
                round(totals["cache_read_tokens"] / total_input, 4)
                if total_input
                else None
            ),
        ),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        finished_at=row["finished_at"],
    )


def event_view(row) -> dict[str, Any]:
    value = dict(row)
    counters = {
        "input_tokens": value.pop("input_tokens"),
        "output_tokens": value.pop("output_tokens"),
        "cache_read_tokens": value.pop("cache_read_tokens"),
        "cache_write_tokens": value.pop("cache_write_tokens"),
    }
    value["usage"] = (
        RunUsage(**{key: count or 0 for key, count in counters.items()}).model_dump(
            mode="json"
        )
        if any(count is not None for count in counters.values())
        else None
    )
    value["is_error"] = bool(value["is_error"])
    return value
