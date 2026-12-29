"""Bounded, process-local registry of human requests; tool calls never wait on humans.

Shared by login_requests (browser takeover) and operator_requests (questions to
the operator). A pending request expires after ``wait_seconds``; a finished one
stays readable for ``retention_seconds``, or while its ``retain`` callback says
so. Callers hold ``lock`` around every read-modify-write.
"""

from __future__ import annotations

import secrets
import threading
import time

from cyber_agent.core.errors import ResourceMissing, StateConflict


class RequestStore:
    def __init__(
        self,
        prefix: str,
        *,
        wait_seconds: int,
        retention_seconds: int,
        limit: int,
        missing: str,
        foreign: str,
        full: str,
    ):
        self.prefix = prefix
        self.wait_seconds = wait_seconds
        self.retention_seconds = retention_seconds
        self.limit = limit
        self.messages = {"missing": missing, "foreign": foreign, "full": full}
        self.lock = threading.RLock()
        self.items: dict[str, dict] = {}

    def finish(self, item: dict, status: str, **fields) -> None:
        item.update(status=status, finished_at=time.time(), **fields)
        if item.get("on_finish"):
            item["on_finish"](status)

    def clean(self) -> None:
        now = time.time()
        for key, item in list(self.items.items()):
            if item["status"] == "pending" and now >= item["expires_at"]:
                self.finish(item, "expired")
            if item.get("finished_at", now) + self.retention_seconds < now and not (
                item.get("retain") and item["retain"]()
            ):
                self.items.pop(key, None)

    def add(self, **fields) -> dict:
        if len(self.items) >= self.limit:
            raise StateConflict(self.messages["full"])
        now = time.time()
        item = {
            "id": self.prefix + secrets.token_hex(6),
            "status": "pending",
            "created_at": now,
            "expires_at": now + self.wait_seconds,
            **fields,
        }
        self.items[item["id"]] = item
        return item

    def get(self, request_id: str, *, run_id=None, attempt=None, project_id=None) -> dict:
        """The request, checked against the given owner; raises when it is gone
        or belongs to another project, Run or attempt."""
        item = self.items.get(request_id)
        if item is None or (project_id is not None and item.get("project_id") != project_id):
            raise ResourceMissing(self.messages["missing"])
        if (run_id is not None and item["run_id"] != run_id) or (
            attempt is not None and item["attempt"] != attempt
        ):
            raise StateConflict(self.messages["foreign"])
        return item
