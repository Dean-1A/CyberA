"""Bounded, process-local operator questions (browser-decoupled ask_operator):
OTP codes and decisions only the operator can give. Storage is the shared
RequestStore, as for login_requests.
"""

from __future__ import annotations

from cyber_agent.core.errors import StateConflict
from cyber_agent.core.request_store import RequestStore

OPERATOR_WAIT_SECONDS = 1800
RETENTION_SECONDS = 3600
_store = RequestStore(
    "oreq-",
    wait_seconds=OPERATOR_WAIT_SECONDS,
    retention_seconds=RETENTION_SECONDS,
    limit=1024,
    missing="操作员提问不存在或已失效",
    foreign="操作员提问属于另一个 Run 或 attempt",
    full="操作员提问队列已满，请稍后重试",
)
_lock = _store.lock
_requests = _store.items


def _public(item: dict) -> dict:
    status = item["status"]
    out = {
        "request_id": item["id"],
        "project_id": item["project_id"],
        "step_id": item["step_id"],
        "run_id": item["run_id"],
        "attempt": item["attempt"],
        "kind": item["kind"],
        "question": item["question"],
        "status": status,
        "pending": status == "pending",
        "expires_at": item["expires_at"],
        "created_at": item["created_at"],
    }
    if item.get("answer") is not None:
        out["answer"] = item["answer"]
    if item.get("answered_by"):
        out["answered_by"] = item["answered_by"]
    if item.get("reason"):
        out["reason"] = item["reason"]
    return out


def create(
    project_id: str,
    run_id: str,
    attempt: int,
    step_id: str,
    kind: str,
    question: str,
) -> dict:
    with _lock:
        _store.clean()
        for item in _requests.values():
            if (
                item["status"] == "pending"
                and item["run_id"] == run_id
                and item["attempt"] == attempt
                and item["question"] == question
                and item["kind"] == kind
            ):
                return {**_public(item), "created": False}
        item = _store.add(
            project_id=project_id,
            step_id=step_id,
            run_id=run_id,
            attempt=attempt,
            kind=kind,
            question=question,
            answer=None,
            answered_by=None,
            reason=None,
        )
        return {**_public(item), "created": True}


def status(request_id: str, *, run_id: str | None = None, attempt: int | None = None) -> dict:
    with _lock:
        _store.clean()
        return _public(_store.get(request_id, run_id=run_id, attempt=attempt))


def list_for_project(project_id: str, *, pending_only: bool = False) -> list[dict]:
    with _lock:
        _store.clean()
        items = [
            _public(item)
            for item in _requests.values()
            if item["project_id"] == project_id
            and (not pending_only or item["status"] == "pending")
        ]
        items.sort(key=lambda row: row["created_at"], reverse=True)
        return items


def answer(
    project_id: str,
    request_id: str,
    answer_text: str,
    *,
    answered_by: str = "operator",
) -> dict:
    text = answer_text.strip()
    if not text:
        raise StateConflict("回复内容不能为空")
    with _lock:
        _store.clean()
        item = _store.get(request_id, project_id=project_id)
        if item["status"] != "pending":
            raise StateConflict(f"操作员提问已结束（状态：{item['status']}）")
        _store.finish(item, "answered", answer=text[:8000], answered_by=answered_by)
        return _public(item)


def cancel(request_id: str, *, run_id: str, attempt: int, reason: str | None = None) -> dict:
    with _lock:
        item = _store.get(request_id, run_id=run_id, attempt=attempt)
        if item["status"] == "pending":
            _store.finish(item, "cancelled", reason=reason or "run_inactive")
        return _public(item)


def cancel_ended(project_id: str, active_run_ids) -> None:
    """Close the project's pending questions whose Run has ended: nobody waits
    for their answer any more."""
    active = set(active_run_ids)
    with _lock:
        for item in _requests.values():
            if (item["project_id"] == project_id and item["status"] == "pending"
                    and item["run_id"] not in active):
                _store.finish(item, "cancelled", reason="run_ended")


def cancel_by_operator(
    project_id: str, request_id: str, *, reason: str = "operator_cancelled"
) -> dict:
    with _lock:
        _store.clean()
        item = _store.get(request_id, project_id=project_id)
        if item["status"] == "pending":
            _store.finish(item, "cancelled", reason=reason)
        return _public(item)


def clear_for_tests():
    with _lock:
        _requests.clear()
