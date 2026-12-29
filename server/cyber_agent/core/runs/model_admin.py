"""Fixed Dispatcher admin transport; no user-controlled URL or credential responses."""

import logging

import httpx
from dispatcher_contracts.model_faults import BindingFaultList
from dispatcher_contracts.registry import (
    LlmConfigApplied,
    LlmConfigChange,
    LlmConfigPreview,
    LlmConfigView,
    LlmLeaseList,
    LlmRegistryStatus,
)

from cyber_agent.core.model_settings import SettingsError

LOG = logging.getLogger(__name__)
RESPONSES = {
    "config": LlmConfigView,
    "preview": LlmConfigPreview,
    "apply": LlmConfigApplied,
    "status": LlmRegistryStatus,
    "leases": LlmLeaseList,
    "binding-faults": BindingFaultList,
    "binding-faults/clear": BindingFaultList,
}


def _detail(response):
    try:
        payload = response.json()
    except Exception:
        return None
    raw = payload.get("detail") if isinstance(payload, dict) else None
    if isinstance(raw, str):
        return raw
    if isinstance(raw, list):
        parts = []
        for item in raw:
            if not isinstance(item, dict):
                continue
            loc = ".".join(str(p) for p in item.get("loc", []) if p != "body")
            msg = item.get("msg") or "invalid"
            if "api_key" in loc.split("."):
                msg = "invalid"
            parts.append(f"{loc}: {msg}" if loc else msg)
        return "; ".join(parts) or None
    return None


class ModelAdminClient:
    def __init__(self, base_url, token, *, client=None):
        self._owns_client = client is None
        self.client = client or httpx.Client(
            base_url=base_url,
            headers={"Authorization": f"Bearer {token}"},
            timeout=15,
            follow_redirects=False,
        )

    def close(self):
        if self._owns_client:
            self.client.close()

    def request(self, operation, *, change=None, params=None):
        if operation not in RESPONSES:
            raise SettingsError("unknown_registry_operation")
        payload = None
        if change is not None:
            payload = change.model_dump(mode="json")
            # SecretStr is deliberately excluded from ordinary DTO serialization.
            if isinstance(change, LlmConfigChange):
                for row, key in zip(payload["keys"], change.keys):
                    if key.api_key is not None:
                        row["api_key"] = key.api_key.get_secret_value()
        try:
            response = self.client.request(
                "POST" if change is not None else "GET",
                f"/v1/admin/llm/{operation}",
                json=payload,
                params=params,
            )
            if response.status_code >= 300:
                LOG.warning(
                    "dispatcher registry %s failed status=%s",
                    operation,
                    response.status_code,
                )
                code = (
                    response.status_code
                    if response.status_code in {401, 403, 409, 422, 503}
                    else 502
                )
                raise SettingsError(
                    "dispatcher_registry_request_failed",
                    code,
                    message=_detail(response),
                )
            return RESPONSES[operation].model_validate(response.json())
        except SettingsError:
            raise
        except Exception:
            LOG.warning("dispatcher registry %s unavailable", operation)
            raise SettingsError("dispatcher_registry_unavailable", 502) from None
