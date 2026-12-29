"""Recovery probes for paused gateways.

One minimal request goes through the paused Key itself. Any HTTP status below 400
counts as recovered: the probe asks whether the gateway answers, not whether a
reasoning model produced text, so its body is never parsed.
"""

from __future__ import annotations

import logging

import httpx
from dispatcher_contracts.model_faults import ModelFault

from agent_dispatcher.llm.errors import PoolConfigError
from agent_dispatcher.llm.faults import classify_model_fault
from agent_dispatcher.llm.generation import (
    GenerateRequest,
    http_client,
    prepare_request,
)

LOG = logging.getLogger(__name__)

PROBE_TIMEOUT_SECONDS = 30
SKIPPED = object()


def probe_key(pool, key_id):
    """None when the gateway answered, SKIPPED when it could not be tried, else the fault."""
    with pool.lock:
        snapshot = pool.registry.snapshot
        model_id = next(
            (
                model
                for (key, model), binding in snapshot.bindings.items()
                if key == key_id
                and binding["enabled"]
                and snapshot.models.get(model, {}).get("enabled")
            ),
            None,
        )
        if model_id is None:
            return ModelFault(
                kind="unknown", source="healthcheck", message="no enabled model binding to probe"
            )
        try:
            route = pool.model_route(model_id)
            # No thinking and a tiny output: the probe must not cost a reasoning pass.
            route = {
                **route,
                "thinking": None,
                "bindings": [b for b in route["bindings"] if b["key_id"] == key_id],
            }
            reserved = pool.reserve_direct(
                route, "gateway-probe", PROBE_TIMEOUT_SECONDS, include_paused=True
            )
        except (PoolConfigError, ValueError):
            return SKIPPED
        if reserved is None:
            return SKIPPED
    identity, binding, secret = reserved
    try:
        body = GenerateRequest(
            model_id=model_id,
            system_prompt="",
            user_message="ping",
            max_tokens=16,
            timeout_seconds=PROBE_TIMEOUT_SECONDS,
        )
        _, url, headers, payload = prepare_request(route, binding, secret, body)
        client = http_client()
        try:
            response = client.post(url, json=payload, headers=headers, timeout=PROBE_TIMEOUT_SECONDS)
        finally:
            client.close()
        if response.status_code < 400:
            return None
        return classify_model_fault(
            {"http_status": response.status_code, "message": response.text[:2000]},
            source="healthcheck",
            redact=pool.redact,
        )
    except httpx.HTTPError as exc:
        return ModelFault(kind="transient_error", source="healthcheck", message=type(exc).__name__)
    finally:
        pool.release_direct(identity)


def run_probes(pool, now=None) -> int:
    """Probe every paused Key whose pause ended; returns how many probes ran."""
    due = pool.breakers.claim_due_probes(now)
    for key_id in due:
        outcome = probe_key(pool, key_id)
        if outcome is None:
            if pool.breakers.probe_succeeded(key_id, now):
                LOG.warning("gateway recovered key=%s", key_id)
        elif outcome is SKIPPED:
            pool.breakers.release_probe(key_id)
        else:
            pool.breakers.probe_failed(key_id, outcome, now)
            LOG.warning("gateway still failing key=%s status=%s", key_id, outcome.http_status)
    return len(due)
