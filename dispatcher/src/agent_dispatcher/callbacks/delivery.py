from __future__ import annotations

import logging
from typing import TYPE_CHECKING

import httpx
from dispatcher_contracts import CallbackAck

from agent_dispatcher.config import DispatcherConfig

if TYPE_CHECKING:
    from agent_dispatcher.runs.service import RunService

LOG = logging.getLogger(__name__)

# Only the receiver's explicit business errors can terminate delivery. The
# same HTTP statuses also come from routing and namespace configuration.
TERMINAL_CALLBACK_ERRORS = {
    404: "callback_result_missing",
    409: "callback_result_conflict",
}
# Safety net for unknown permanent failures: with the 256s backoff plateau this
# still allows roughly seven hours of retries before giving up.
MAX_CALLBACK_ATTEMPTS = 100


def _callback_ack(response: httpx.Response) -> CallbackAck:
    terminal_code = TERMINAL_CALLBACK_ERRORS.get(response.status_code)
    if terminal_code is not None:
        try:
            body = response.json()
        except ValueError:
            body = None
        error = body.get("error") if isinstance(body, dict) else None
        if isinstance(error, dict) and error.get("code") == terminal_code:
            message = error.get("message")
            if not isinstance(message, str) or not message:
                message = terminal_code
            return CallbackAck(accepted=False, message=message[:4000])
    response.raise_for_status()
    return CallbackAck.model_validate(response.json())


class CallbackDelivery:
    def __init__(
        self,
        service: RunService,
        config: DispatcherConfig,
        *,
        client: httpx.Client | None = None,
    ) -> None:
        self.service = service
        self.config = config
        self.client = client or httpx.Client()
        self._owns_client = client is None

    def close(self) -> None:
        if self._owns_client:
            self.client.close()

    def deliver_pending(self, limit: int = 100) -> int:
        delivered = 0
        for item in self.service.pending_callbacks(limit):
            if int(item["attempts"]) >= MAX_CALLBACK_ATTEMPTS:
                self.service.reject_callback(
                    item["id"],
                    repairable=False,
                    message=(
                        f"callback delivery abandoned after {item['attempts']} attempts"
                    ),
                )
                LOG.warning(
                    "callback delivery abandoned delivery=%s attempts=%s",
                    item["id"],
                    item["attempts"],
                )
                delivered += 1
                continue
            client_config = self.config.clients.get(item["client_id"])
            callback = (
                client_config.callbacks.get(item["callback_ref"])
                if client_config is not None
                else None
            )
            if callback is None:
                self.service.mark_callback_retry(
                    item["id"], "callback registration no longer exists", 300
                )
                continue
            try:
                response = self.client.post(
                    f"{callback.base_url.rstrip('/')}/result",
                    content=item["payload_json"].encode("utf-8"),
                    headers={
                        "Authorization": f"Bearer {callback.token.get_secret_value()}",
                        "Content-Type": "application/json",
                        "X-Dispatcher-Namespace": self.config.namespace,
                        "X-Dispatcher-Delivery-Id": item["id"],
                        "X-Dispatcher-Payload-SHA256": item["payload_sha256"],
                    },
                    timeout=callback.timeout_seconds,
                )
                ack = _callback_ack(response)
                if not ack.accepted:
                    self.service.reject_callback(
                        item["id"],
                        repairable=ack.repairable,
                        message=ack.message,
                    )
                    delivered += 1
                    continue
            except (httpx.HTTPError, ValueError, RuntimeError) as exc:
                attempts = int(item["attempts"]) + 1
                delay = min(300, max(2, 2**min(attempts, 8)))
                self.service.mark_callback_retry(item["id"], str(exc), delay)
                LOG.warning(
                    "callback delivery failed delivery=%s attempt=%s error=%s",
                    item["id"],
                    attempts,
                    exc,
                )
                continue
            self.service.mark_callback_delivered(item["id"])
            delivered += 1
        return delivered
