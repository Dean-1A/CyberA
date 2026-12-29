"""Synchronous result check before the Agent is told to stop.

The sandbox result tool asks here before it records a result. A repairable
rejection goes back to the Agent as a tool error, so it can fix the result in
the same attempt instead of stopping before the business owner's reason
arrives. The check is advisory: the durable result callback still decides, and
an unavailable check means "record as before", never a rejection.
"""

from __future__ import annotations

import logging

import httpx
import jsonschema
from dispatcher_contracts import CallbackAck, ResultPreflight, ResultSubmission

from agent_dispatcher.callbacks.outbox import callback_ref

LOG = logging.getLogger(__name__)
MAX_MESSAGE = 4000
# The sandbox records the result unchecked, exactly as before this check existed.
UNCHECKED = {"checked": False}


def preflight_body(
    run_id: str, spec, attempt: int, tool_name: str, arguments: dict
) -> dict:
    """The business owner's request body, the shared ResultPreflight contract."""
    return ResultPreflight(
        run_id=run_id,
        correlation=spec.correlation,
        attempt=attempt,
        result=ResultSubmission(tool_name=tool_name, arguments=arguments),
    ).model_dump(mode="json")


class ResultPreflightGateway:
    def __init__(self, service, config, *, client: httpx.Client | None = None):
        self.service, self.config = service, config
        self.client = client or httpx.Client()
        self.owns_client = client is None

    def close(self) -> None:
        if self.owns_client:
            self.client.close()

    def check(
        self,
        run_id: str,
        attempt: int,
        capability: str,
        tool_name: str,
        arguments: dict,
    ) -> dict:
        client_id, spec = self.service.authorize_worker_tool(
            run_id, attempt, capability
        )
        # The same checks record_result applies; failing them is always fixable
        # by the Agent and needs no business owner.
        local = self._local_rejection(spec, tool_name, arguments)
        if local is not None:
            return self._verdict(
                CallbackAck(accepted=False, repairable=True, message=local)
            )
        try:
            callback = self.config.clients[client_id].callbacks[
                callback_ref(self.config, client_id)
            ]
        except (KeyError, RuntimeError):
            return UNCHECKED
        if not callback.result_preflight_path:
            return UNCHECKED
        url = "{}/{}".format(
            callback.base_url.rstrip("/"), callback.result_preflight_path.lstrip("/")
        )
        try:
            body = preflight_body(run_id, spec, attempt, tool_name, arguments)
        except ValueError:
            return UNCHECKED  # Not expressible in the contract: the callback decides.
        try:
            response = self.client.post(
                url,
                json=body,
                headers={
                    "Authorization": f"Bearer {callback.token.get_secret_value()}",
                    "X-Dispatcher-Namespace": self.config.namespace,
                },
                timeout=min(
                    callback.timeout_seconds, callback.result_preflight_timeout_seconds
                ),
            )
        except httpx.HTTPError as exc:
            LOG.warning(
                "result preflight unavailable run=%s attempt=%s error=%s",
                run_id,
                attempt,
                type(exc).__name__,
            )
            return UNCHECKED
        if response.status_code != 200:
            # 404/405: an owner without this endpoint; anything else: not a verdict.
            LOG.warning(
                "result preflight skipped run=%s attempt=%s status=%s",
                run_id,
                attempt,
                response.status_code,
            )
            return UNCHECKED
        try:
            ack = CallbackAck.model_validate(response.json())
        except ValueError:
            LOG.warning("result preflight returned an invalid verdict run=%s", run_id)
            return UNCHECKED
        return self._verdict(ack)

    def _local_rejection(self, spec, tool_name: str, arguments: dict) -> str | None:
        tool = next((t for t in spec.result_tools if t.name == tool_name), None)
        if tool is None:
            return "result tool is not allowed by this run"
        try:
            jsonschema.validate(arguments, tool.input_schema)
        except jsonschema.ValidationError as exc:
            return f"result schema rejected: {exc.message}"
        if self.service.pool.redact_data(arguments) != arguments:
            return "result must not contain pool credentials"
        return None

    def _verdict(self, ack: CallbackAck) -> dict:
        return {
            "checked": True,
            "accepted": ack.accepted,
            "repairable": ack.repairable,
            "message": self.service.pool.redact(ack.message)[:MAX_MESSAGE],
        }
