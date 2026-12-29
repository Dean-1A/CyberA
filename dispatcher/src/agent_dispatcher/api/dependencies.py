from __future__ import annotations

import hmac

from fastapi import Header, HTTPException

from agent_dispatcher.approvals import ApprovalService, EgressClassifier
from agent_dispatcher.config import DispatcherConfig
from agent_dispatcher.runs.daemon import DispatcherDaemon


class ApiDependencies:
    def __init__(
        self,
        config: DispatcherConfig,
        *,
        approvals: ApprovalService | None,
        classifier: EgressClassifier | None,
        daemon: DispatcherDaemon | None,
    ) -> None:
        self.config = config
        self.approvals = approvals
        self.classifier = classifier
        self.daemon = daemon

    def client_id(
        self,
        authorization: str | None = Header(default=None),
        x_dispatcher_namespace: str = Header(default="default"),
    ) -> str:
        prefix = "Bearer "
        if authorization is None or not authorization.startswith(prefix):
            raise HTTPException(401, "Dispatcher service token required")
        token = authorization.removeprefix(prefix).strip()
        for name, client in self.config.clients.items():
            if hmac.compare_digest(
                client.token.get_secret_value().encode(), token.encode()
            ):
                if x_dispatcher_namespace != self.config.namespace:
                    raise HTTPException(409, "Dispatcher namespace mismatch")
                return name
        raise HTTPException(401, "Invalid Dispatcher service token")

    def admin(self, authorization: str | None = Header(default=None)) -> None:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "Admin token required")
        token = authorization.removeprefix("Bearer ").strip()
        settings = self.config.llm_registry
        if settings and hmac.compare_digest(
            settings.admin_token.get_secret_value().encode(), token.encode()
        ):
            return
        if any(
            hmac.compare_digest(c.token.get_secret_value().encode(), token.encode())
            for c in self.config.clients.values()
        ):
            raise HTTPException(403, "Admin permission required")
        raise HTTPException(401, "Invalid admin token")

    @staticmethod
    def approval_capability(
        authorization: str | None = Header(default=None),
    ) -> str:
        prefix = "Bearer "
        if authorization is None or not authorization.startswith(prefix):
            raise HTTPException(401, "Run approval capability required")
        token = authorization.removeprefix(prefix).strip()
        if not token:
            raise HTTPException(401, "Run approval capability required")
        return token

    def require_approvals(self) -> tuple[ApprovalService, EgressClassifier]:
        if self.approvals is None or self.classifier is None:
            raise HTTPException(503, "Approval service is not configured")
        return self.approvals, self.classifier

    def require_runtime(self):
        runtime = self.daemon.runtime if self.daemon is not None else None
        if runtime is None or not hasattr(runtime, "get"):
            raise HTTPException(503, "Execution runtime is not attached to this API")
        return runtime
