"""Execution eligibility and reservation within the caller's admission transaction."""

import json
import secrets
from datetime import timedelta

from dispatcher_contracts import AgentRunSpecV1, canonical_sha256
from sqlalchemy import insert, select, update

from agent_dispatcher.llm import leases as lease_store
from agent_dispatcher.llm.registry import RegistryError
from agent_dispatcher.persistence import agent_run_attempts, agent_runs
from agent_dispatcher.runs import rows as run_rows
from agent_dispatcher.runs.models import ClaimedRun
from agent_dispatcher.runs.rows import DispatcherAuthError, DispatcherStateError


def validate_client_profiles(config, spec, client_id):
    client = config.clients.get(client_id)
    if client is None:
        raise DispatcherAuthError("unknown client")
    for value, allowed in (
        (spec.worker_profile, client.worker_profiles),
        (spec.runtime.profile, client.runtime_profiles),
        (spec.llm_model_id, client.llm_models),
        *((model, client.llm_models) for model in spec.approval_model_ids),
    ):
        if value is not None and allowed is not None and value not in allowed:
            raise RegistryError("execution_profile_not_authorized", 403)


def provides_browser_service(runtime) -> bool:
    return (
        runtime.env.get("CYBER_AGENT_BROWSER_SERVICE") == "1"
        and runtime.options.get("browser_state_volume") is True
    )


def validate_execution_profiles(config, spec):
    runtime = config.runtime_profiles.get(spec.runtime.profile)
    if runtime is None or runtime.backend is not spec.runtime.kind:
        raise DispatcherStateError("runtime profile is unavailable")
    worker = config.worker_profiles.get(spec.worker_profile)
    if worker is None or spec.runtime.profile not in worker.runtime_profiles:
        raise DispatcherStateError("worker profile cannot use runtime profile")
    if not spec.llm_model_id:
        raise DispatcherStateError("Pi requires llm_model_id")
    if (spec.execution.browser_access == "project" or spec.execution.identity_sessions is not None) and (
        spec.correlation.task_kind != "execute" or not config.runtime_public_url
    ):
        raise DispatcherStateError(
            "project browser requires an Execute Run and runtime_public_url"
        )
    if (
        spec.execution.browser_access == "project" or spec.execution.identity_sessions is not None
    ) and not provides_browser_service(runtime):
        raise DispatcherStateError(
            "runtime profile does not provide a persistent project browser service"
        )
    identities = spec.execution.identity_sessions
    if identities is not None and identities.accounts and config.gateway_identity_token is None:
        # Published identities reach targets only through gateway injection.
        raise DispatcherStateError(
            "identity sessions require gateway identity injection: set gateway_identity_token "
            "and the recording gateway's identity_dispatcher_url and token file"
        )
    if spec.live_tools and not config.runtime_public_url:
        raise DispatcherStateError("live tools require runtime_public_url")
    if spec.approval_profile:
        if spec.approval_profile not in config.approval_profiles:
            raise DispatcherStateError("approval profile is unavailable")
        if not worker.approval_supported:
            raise DispatcherStateError("worker profile cannot enforce approvals")


def validate_resume(database, config, pool, spec, *, client_id):
    if spec.resume_session_from:
        with database.connection() as conn:
            parent = (
                conn.execute(
                    select(agent_runs).where(
                        agent_runs.c.namespace == config.namespace,
                        agent_runs.c.id == spec.resume_session_from,
                    )
                )
                .mappings()
                .one_or_none()
            )
        if parent is None or parent["client_id"] != client_id:
            raise DispatcherStateError(
                "resume_session_from must refer to a run owned by this client"
            )
        route = pool.route(spec.worker_profile, spec.llm_model_id)
        parent_route = (
            json.loads(parent["llm_route_json"]) if parent["llm_route_json"] else None
        )
        if route or parent_route:
            if not route or not parent_route:
                raise DispatcherStateError(
                    "resumed session requires identical model and API"
                )
            if (route["model_id"], route["api"]) != (
                parent_route["model_id"],
                parent_route["api"],
            ):
                # A failed parent may switch models on resume: the business
                # layer rotates persistent-failure slots across the stage
                # pool, keeping the session. Quota parents additionally must
                # not lose verified input-context compatibility.
                if parent["status"] != "failed":
                    raise DispatcherStateError(
                        "resumed session requires identical model and API unless the parent failed"
                    )
                supported = {
                    "openai-responses",
                    "openai-completions",
                    "anthropic-messages",
                }
                if (
                    route["api"] not in supported
                    or parent_route["api"] not in supported
                ):
                    raise DispatcherStateError("cross-model resume API unsupported")
                if (
                    parent["error_code"] == "model_quota_exhausted"
                    and route["context_window"] - route["max_tokens"]
                    < parent_route["context_window"] - parent_route["max_tokens"]
                ):
                    raise DispatcherStateError(
                        "cross-model resume cannot reduce the input context budget"
                    )
            parent_spec = AgentRunSpecV1.model_validate_json(parent["spec_json"])
            if canonical_sha256(parent_spec.runtime) != canonical_sha256(spec.runtime):
                raise DispatcherStateError(
                    "pooled resumed session requires the same runtime/environment spec"
                )


def eligible_worker(config, spec, client_id, pool_ready):
    worker = config.worker_profiles.get(spec.worker_profile)
    if worker is None or not pool_ready:
        return worker, "llm_configuration_unavailable"
    try:
        validate_execution_profiles(config, spec)
        validate_client_profiles(config, spec, client_id)
    except (DispatcherStateError, DispatcherAuthError, RegistryError):
        return worker, "local_execution_unavailable"
    return worker, None


def reserve_attempt(conn, config, pool, spec, candidate, route, key_id, replica, now):
    # Shared session users serialize on the origin Run first;
    # all Run locks are sorted and precede Key/Lease locks.
    for run_id in sorted({candidate["id"], candidate["llm_session_origin"]} - {None}):
        run_rows.run_row(conn, run_id, config.namespace)
    row = run_rows.run_row(conn, candidate["id"], config.namespace)
    session_busy = route and lease_store.session_busy(conn, row["llm_session_origin"])
    if session_busy:
        return None, "llm_session_active"
    if (
        row["status"] not in {"queued", "retry_wait"}
        or (row["next_attempt_at"] and row["next_attempt_at"] > now)
        or pool.unreleased(conn, row["id"])
        or (
            (spec.execution.browser_access == "project" or spec.execution.identity_sessions is not None)
            and run_rows.browser_unreleased(conn, row["id"])
        )
    ):
        return None, None
    attempt = row["attempt_count"] + 1
    expires = now + timedelta(seconds=spec.execution.lease_seconds)
    if route and not pool.reserve(
        conn,
        row["id"],
        attempt,
        route,
        key_id,
        replica,
        expires,
    ):
        return None, None
    token = secrets.token_urlsafe(32)
    approval = secrets.token_urlsafe(32) if spec.approval_profile else None
    tool_token = (
        secrets.token_urlsafe(32)
        if spec.live_tools
        or spec.execution.browser_access == "project"
        or spec.execution.identity_sessions is not None
        or spec.execution.agent_budget is not None
        else None
    )
    conn.execute(
        insert(agent_run_attempts).values(
            run_id=row["id"],
            attempt=attempt,
            status="leased",
            worker_replica=replica,
            token_hash=run_rows.hash_token(token),
            approval_token_hash=run_rows.hash_token(approval) if approval else None,
            tool_token_hash=run_rows.hash_token(tool_token) if tool_token else None,
            lease_expires_at=expires,
            created_at=now,
        )
    )
    conn.execute(
        update(agent_runs)
        .where(agent_runs.c.id == row["id"])
        .values(
            status="provisioning",
            attempt_count=attempt,
            next_attempt_at=None,
            llm_wait_reason=None,
            updated_at=now,
        )
    )
    return ClaimedRun(
        row["id"],
        row["client_id"],
        spec,
        attempt,
        token,
        approval,
        key_id,
        route,
        tool_token,
    ), None
