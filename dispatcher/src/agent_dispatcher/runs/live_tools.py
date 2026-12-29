"""Run-scoped nonterminal tool gateway. Business state remains in the caller."""

import json
import math
import threading
import time

import httpx
import jsonschema
from dispatcher_contracts import LiveToolCall, LiveToolInvocation
from referencing import Registry

from agent_dispatcher.callbacks.outbox import callback_ref
from agent_dispatcher.runs.human_waits import REQUEST_ID, HumanLoginWaits
from agent_dispatcher.runs.rows import (
    DispatcherAuthError,
    DispatcherConflict,
    DispatcherNotFound,
    DispatcherStateError,
)


class LoginWaitUnavailable(RuntimeError):
    """A transient callback failure; the worker may retry its bounded wait."""


INFRA_FAILURE_THRESHOLD = 3
INFRA_FAILURE_TTL_SECONDS = 600
# Scenario-neutral: a Run may expose no human-handoff tool at all.
INFRA_BLOCKED_NEXT = (
    "record verified progress and end this Run as infrastructure_blocked"
)


class InfraCircuitBreaker:
    """Trips after consecutive transport/5xx backend failures per (run, attempt, tool).

    Stops a worker from burning its turn/time budget retrying an unreachable
    platform backend; business 4xx rejections do not trip the breaker.
    """

    def __init__(
        self,
        *,
        threshold: int = INFRA_FAILURE_THRESHOLD,
        ttl_seconds: int = INFRA_FAILURE_TTL_SECONDS,
        clock=time.monotonic,
    ):
        self.threshold = threshold
        self.ttl_seconds = ttl_seconds
        self.clock = clock
        self._lock = threading.Lock()
        self._failures: dict[tuple[str, int, str], tuple[int, float]] = {}

    def _prune(self, now: float):
        for key, (_, ts) in list(self._failures.items()):
            if now - ts > self.ttl_seconds:
                self._failures.pop(key, None)

    def is_open(self, run_id: str, attempt: int, tool_name: str) -> bool:
        now = self.clock()
        with self._lock:
            self._prune(now)
            count, _ = self._failures.get((run_id, attempt, tool_name), (0, 0.0))
            return count >= self.threshold

    def record_success(self, run_id: str, attempt: int, tool_name: str):
        with self._lock:
            self._failures.pop((run_id, attempt, tool_name), None)

    def record_failure(self, run_id: str, attempt: int, tool_name: str) -> int:
        now = self.clock()
        key = (run_id, attempt, tool_name)
        with self._lock:
            self._prune(now)
            count, _ = self._failures.get(key, (0, 0.0))
            count += 1
            self._failures[key] = (count, now)
            return count


def _expected_wait_kind(call: LiveToolCall) -> str | None:
    if call.tool_name == "browser_login" and call.arguments.get("action") == "request_credential":
        return "human_login"
    if call.tool_name == "ask_operator":
        return "operator_question"
    return None


def _expected_request_prefix(kind: str) -> str:
    return "lreq-" if kind == "human_login" else "oreq-"


class LiveToolGateway:
    def __init__(self, service, config, *, client=None):
        self.service, self.config = service, config
        self.client = client or httpx.Client()
        self.owns_client = client is None
        if not hasattr(service, "human_waits"):
            service.human_waits = HumanLoginWaits()
        self.human_waits = service.human_waits
        if not hasattr(service, "infra_breaker"):
            service.infra_breaker = InfraCircuitBreaker()
        self.infra_breaker = service.infra_breaker

    def close(self):
        if self.owns_client:
            self.client.close()

    def _rejection_detail(self, response):
        # Business callbacks publish JSON details; proxy HTML and other raw
        # error documents are not model context. Keep known provider keys hidden.
        try:
            payload = response.json()
        except ValueError:
            return response.reason_phrase
        detail = (
            payload.get("detail", payload.get("error"))
            if isinstance(payload, dict)
            else None
        )
        if not isinstance(detail, (str, dict, list)):
            return response.reason_phrase
        text = detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False)
        return self.service.pool.redact_data(text)[:4000]

    def invoke(self, run_id: str, call: LiveToolCall, capability: str):
        client_id, spec = self.service.authorize_worker_tool(
            run_id, call.attempt, capability
        )
        tool = next((t for t in spec.live_tools if t.name == call.tool_name), None)
        if tool is None:
            raise DispatcherStateError("tool is not enabled for this Run")
        try:
            jsonschema.Draft202012Validator(
                tool.input_schema, registry=Registry()
            ).validate(call.arguments)
        except jsonschema.ValidationError as exc:
            field = ".".join(map(str, exc.absolute_path)) or "$"
            message = f"invalid tool argument {field}: {exc.message[:2000]}"
            raise DispatcherStateError(
                self.service.pool.redact_data(message)
            ) from None
        if self.service.pool.redact_data(call.arguments) != call.arguments:
            raise DispatcherStateError("tool arguments contain protected credentials")
        wait_kind = _expected_wait_kind(call)
        if self.human_waits.active(run_id, call.attempt) and wait_kind is None:
            raise DispatcherConflict("Run is waiting for human input")
        if call.tool_name != "ask_operator" and self.infra_breaker.is_open(
            run_id, call.attempt, call.tool_name
        ):
            raise DispatcherConflict(
                f"infrastructure_blocked: {call.tool_name} backend failed "
                f"{self.infra_breaker.threshold} consecutive times; stop retrying, "
                f"{INFRA_BLOCKED_NEXT}"
            )
        callback = self.config.clients[client_id].callbacks[
            callback_ref(self.config, client_id)
        ]
        invocation = LiveToolInvocation(
            run_id=run_id, correlation=spec.correlation, **call.model_dump()
        )
        # Never retain a DB transaction during the network call.
        try:
            response = self.client.post(
                f"{callback.base_url.rstrip('/')}/tool",
                json=invocation.model_dump(mode="json"),
                headers={
                    "Authorization": f"Bearer {callback.token.get_secret_value()}",
                    "X-Dispatcher-Namespace": self.config.namespace,
                },
                timeout=callback.timeout_seconds,
            )
            if response.status_code == 409:
                self.infra_breaker.record_success(run_id, call.attempt, call.tool_name)
                raise DispatcherConflict(self._rejection_detail(response))
            response.raise_for_status()
            if len(response.content) > 200_000:
                raise DispatcherStateError("tool response exceeds 200 KiB")
            value = response.json()
            self.infra_breaker.record_success(run_id, call.attempt, call.tool_name)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code >= 500:
                failures = self.infra_breaker.record_failure(
                    run_id, call.attempt, call.tool_name
                )
                if failures >= self.infra_breaker.threshold:
                    raise DispatcherConflict(
                        f"infrastructure_blocked: {call.tool_name} backend returned HTTP "
                        f"{exc.response.status_code} {failures} consecutive times; "
                        f"stop retrying, {INFRA_BLOCKED_NEXT}"
                    ) from None
            else:
                self.infra_breaker.record_success(run_id, call.attempt, call.tool_name)
            # The server answered: relay its status and body so the worker can
            # tell a business rejection from an unreachable service.
            raise DispatcherStateError(
                "business tool error: HTTP {}: {}".format(
                    exc.response.status_code, self._rejection_detail(exc.response)
                )
            ) from None
        except httpx.HTTPError as exc:
            failures = self.infra_breaker.record_failure(
                run_id, call.attempt, call.tool_name
            )
            if failures >= self.infra_breaker.threshold:
                raise DispatcherConflict(
                    f"infrastructure_blocked: {call.tool_name} backend unreachable "
                    f"({type(exc).__name__}) {failures} consecutive times; "
                    f"stop retrying, {INFRA_BLOCKED_NEXT}"
                ) from None
            raise DispatcherStateError(
                "business tool service unreachable ({}); retry the same call identity".format(
                    type(exc).__name__
                )
            ) from None
        self.service.authorize_worker_tool(run_id, call.attempt, capability)
        if isinstance(value, dict) and "_dispatcher_wait" in value:
            marker = value["_dispatcher_wait"]
            if (
                wait_kind is None
                or not isinstance(marker, dict)
                or marker.get("kind") != wait_kind
                or marker.get("run_id") != run_id
                or type(marker.get("attempt")) is not int
                or marker.get("attempt") != call.attempt
                or not isinstance(marker.get("request_id"), str)
                or not REQUEST_ID.fullmatch(marker["request_id"])
                or not marker["request_id"].startswith(_expected_request_prefix(wait_kind))
                or marker.get("request_id") != value.get("request_id")
                or value.get("run_id") != run_id
                or type(value.get("attempt")) is not int
                or value.get("attempt") != call.attempt
                or value.get("pending") is not True
                or value.get("status") not in {"pending", "submitting"}
                or type(marker.get("expires_at")) not in (int, float)
                or not math.isfinite(marker["expires_at"])
                or marker.get("expires_at") != value.get("expires_at")
                or marker.get("poll_after_seconds") != 2
            ):
                raise DispatcherStateError("Invalid human wait response")
            if self.human_waits.finished(run_id, call.attempt, marker["request_id"]):
                return self._replayed_wait_result(
                    run_id, call.attempt, marker["request_id"], capability
                )
            try:
                self.human_waits.observe(run_id, call.attempt, value)
            except ValueError:
                raise DispatcherStateError("Invalid human wait response") from None
            # Durable receipts stay immutable. A replay after the original
            # deadline must get current terminal state, not restart the wait.
            if marker["expires_at"] <= time.time():
                return self._replayed_wait_result(
                    run_id, call.attempt, marker["request_id"], capability
                )
        return self.service.pool.redact_data(value)

    def _replayed_wait_result(self, run_id, attempt, request_id, capability):
        value = self.wait_status(run_id, attempt, request_id, capability)
        if value.get("status") == "cancelled" and value.get("reason") == "operator_no_account":
            return value  # Explicit skip, never a successful login or renewed wait.
        if value.get("status") not in {"handed_back", "submitted", "answered"}:
            # A replayed immutable pending receipt is not a successful completion
            # when the original request expired, was cancelled or still saves.
            raise DispatcherConflict("Human wait did not complete before its deadline")
        return value

    def wait_status(self, run_id: str, attempt: int, request_id: str, capability: str):
        if not REQUEST_ID.fullmatch(request_id):
            raise DispatcherStateError("Invalid human wait request identity")
        client_id, spec = self.service.authorize_worker_tool(run_id, attempt, capability)
        required_tool = "ask_operator" if request_id.startswith("oreq-") else "browser_login"
        if not any(tool.name == required_tool for tool in spec.live_tools):
            raise DispatcherStateError(f"{required_tool} tool is not enabled for this Run")
        poll_control = getattr(self.service, "poll_control", None)
        if poll_control is not None:
            control = poll_control(run_id, attempt, capability)
            if control and control.get("kind") in {"stop", "checkpoint"}:
                raise DispatcherConflict("Run has a pending stop or checkpoint")
        callback = self.config.clients[client_id].callbacks[
            callback_ref(self.config, client_id)
        ]
        try:
            response = self.client.post(
                f"{callback.base_url.rstrip('/')}/tool-waits/{request_id}",
                json={"run_id": run_id, "attempt": attempt},
                headers={
                    "Authorization": f"Bearer {callback.token.get_secret_value()}",
                    "X-Dispatcher-Namespace": self.config.namespace,
                },
                timeout=min(callback.timeout_seconds, 3),
            )
        except httpx.HTTPError:
            raise LoginWaitUnavailable("Human login status is temporarily unavailable") from None
        if response.status_code in {401, 403}:
            raise DispatcherAuthError("Human login callback authentication failed")
        if response.status_code == 404:
            # Terminal proof the request is gone: finish the tracked wait so
            # other live tools are not blocked until the original deadline.
            self.human_waits.finish(run_id, attempt, request_id)
            raise DispatcherNotFound("Human login request no longer exists")
        if response.status_code == 409:
            self.human_waits.finish(run_id, attempt, request_id)
            raise DispatcherConflict("Human login request is no longer active")
        if response.status_code >= 500:
            raise LoginWaitUnavailable("Human login status is temporarily unavailable")
        if response.status_code != 200 or len(response.content) > 200_000:
            raise DispatcherStateError("Invalid human login status response")
        try:
            value = response.json()
        except ValueError:
            raise DispatcherStateError("Invalid human login status response") from None
        if not isinstance(value, dict) or value.get("request_id") != request_id:
            raise DispatcherStateError("Invalid human login status response")
        # An expiry, cancellation, retry or lease loss during the callback
        # cannot resume a stale worker, even if the human just clicked done.
        self.service.authorize_worker_tool(run_id, attempt, capability)
        try:
            self.human_waits.observe(run_id, attempt, value)
        except ValueError:
            raise DispatcherStateError("Invalid human login status response") from None
        return self.service.pool.redact_data(value)
