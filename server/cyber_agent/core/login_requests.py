"""Bounded, process-local human login requests; tool calls never wait on humans."""

from __future__ import annotations

import time  # noqa: F401 - tests fake the clock through this module

from cyber_agent.core.request_store import RequestStore

HUMAN_WAIT_SECONDS = 1800
RETENTION_SECONDS = 3600
_store = RequestStore(
    "lreq-",
    wait_seconds=HUMAN_WAIT_SECONDS,
    retention_seconds=RETENTION_SECONDS,
    limit=1024,
    missing="凭据请求不存在或已失效",
    foreign="凭据请求属于另一个 Run 或 attempt",
    full="人工请求队列已满，请稍后重试",
)
_lock = _store.lock
_requests = _store.items
_finish = _store.finish
_clean = _store.clean


def _public(item):
    status = item["status"]
    reason = item.get("terminal_reason")
    no_account = reason == "operator_no_account"
    return {
        "request_id": item["id"],
        "scope": item["scope"],
        "run_id": item["run_id"],
        "attempt": item["attempt"],
        "session_id": item["session_id"],
        "status": status,
        "pending": status == "pending",
        "expires_at": item["expires_at"],
        "retry_after_seconds": 15,
        **(
            {"reason": reason, "handed_back": False}
            if reason
            else {}
        ),
        "note": (
            "用户已声明该站点没有可用账号，跳过该站点登录并继续匿名验证；"
            "该站点需登录的方向保留为缺口，其它站点照常登录，仅用户主动允许重试后再申请。"
            if no_account
            else "浏览器接管已失效；本次请求已结束，尚未确认交还或登录成功。请恢复浏览器后重新申请。"
            if reason == "browser_unavailable"
            else "用户已取消本次登录请求；项目账号设置不变，本次未确认登录成功。"
            if reason == "operator_cancelled"
            else "人工登录请求待处理；pending 不代表登录成功。Dispatcher worker "
            "会等待人工完成后自动继续本 Run，勿重复请求。"
            if status == "pending"
            else "人工已交还原页面；交还不代表登录成功，请在原页面检查访问结果。"
            if status == "handed_back"
            else "请求已取消或过期；请报告登录阻塞，本请求不会重新发送通知。"
        ),
    }


def create(
    scope: str,
    reason: str,
    *,
    run_id=None,
    attempt=1,
    session_id=None,
    active=True,
    on_finish=None,
    retain=None,
) -> dict:
    with _lock:
        _clean()
        if run_id is not None:
            for item in _requests.values():
                if (
                    item["run_id"],
                    item["attempt"],
                    item["session_id"],
                    item["scope"],
                ) == (run_id, attempt, session_id, scope):
                    return {**_public(item), "created": False}
        item = _store.add(
            scope=scope,
            reason=reason,
            run_id=run_id,
            attempt=attempt,
            session_id=session_id,
            active=active,
            on_finish=on_finish,
            retain=retain,
        )
        return {**_public(item), "created": True}


def lookup(run_id, attempt, session_id):
    with _lock:
        _clean()
        for item in _requests.values():
            if (item["run_id"], item["attempt"], item["session_id"]) == (
                run_id,
                attempt,
                session_id,
            ):
                return {**_public(item), "created": False}
    return None


def activate(request_id):
    with _lock:
        if request_id in _requests:
            _requests[request_id]["active"] = True


def discard(request_id):
    with _lock:
        item = _requests.pop(request_id, None)
        if item:
            _finish(item, "discarded")


def status(request_id, *, run_id=None, attempt=None):
    with _lock:
        _clean()
        return _public(_store.get(request_id, run_id=run_id, attempt=attempt))


def cancel(request_id, *, run_id, attempt, reason=None):
    """Cancel only this owner's live request after business authorization expires."""
    with _lock:
        # Check ownership before any mutation, including expiry cleanup.
        item = _store.get(request_id, run_id=run_id, attempt=attempt)
        _clean()
        if item["status"] == "pending":
            if reason in {
                "operator_no_account", "operator_cancelled", "browser_unavailable"
            }:
                item["terminal_reason"] = reason
            _finish(item, "cancelled")
        return _public(item)


def reap_expired():
    with _lock:
        _clean()


def for_runs(run_ids, *, include_inactive=False):
    """Runtime pending requests for already-authorized project Run IDs."""
    with _lock:
        _clean()
        return [
            {**_public(item), "reason": item["reason"]}
            for item in _requests.values()
            if (item["active"] or include_inactive)
            and item["run_id"] in run_ids
            and item["status"] == "pending"
        ]


def finish(request_id, status, *, missing_ok=False):
    with _lock:
        _clean()
        if missing_ok and request_id not in _requests:
            return None
        item = _store.get(request_id)
        if item["status"] == "pending":
            _finish(item, status)
        return _public(item)
