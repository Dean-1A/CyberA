"""Human takeover of the Worker's existing page; no browser or credentials live here."""

from __future__ import annotations

import re
import threading
import time
import uuid
from copy import deepcopy
from dataclasses import dataclass, field
from enum import IntEnum

import httpx

from cyber_agent.core import login_requests
from cyber_agent.core.errors import (
    DependencyUnavailable,
    DomainError,
    ResourceExpired,
    ResourceMissing,
    StateConflict,
)
from cyber_agent.core.runs.client import DispatcherClient
from cyber_agent.notifications.feishu import notify_login_request


class Work(IntEnum):
    """Outstanding remote work for a session. recover() handles the highest first;
    a higher obligation subsumes a lower one, which is decided again when it resolves."""

    HANDBACK = 1  # Confirm the operator's handback of a live request.
    CLOSE = 2  # Release a lease whose request has ended.
    CANCEL = 3  # Cancel the Run whose takeover may already have landed.
    PREPARE = 4  # Confirm a proactive preparation that may hold a lease.


@dataclass
class Session:
    id: str
    project_id: str
    run_id: str
    attempt: int
    epoch: str
    config: object = field(repr=False)
    account: str = "A"
    expected_site: str | None = None
    proactive: bool = False
    holder_run: str = ""
    holder_attempt: int = 1
    ticketed: bool = False

    request_id: str | None = None
    human: bool = False
    human_reason: str = ""
    work: Work | None = None
    cancel_sent: bool = False
    prepare_started: bool = False
    activation_pending: bool = False  # Activation IPC in flight, alongside any work.
    activation_sent: bool = False
    prepare_payload: dict | None = field(default=None, repr=False)
    handback_receipt: dict | None = field(default=None, repr=False)
    failure_code: str = ""
    recovery_required: bool = False
    next_probe_at: float = 0
    probe_lock: object = field(default_factory=threading.Lock, repr=False)
    action_lock: object = field(default_factory=threading.RLock, repr=False)
    created_at: float = field(default_factory=time.monotonic)

    @property
    def scope(self):
        return "project-default" if self.account == "A" else "project-b"

    def require(self, work):
        """Record outstanding work unless a higher obligation already covers it."""
        if self.work is None or work > self.work:
            self.work = work

    def resolve(self, *works):
        """Drop the outstanding work when it is one of ``works``."""
        if self.work in works:
            self.work = None

    @property
    def prepare_pending(self):
        return self.work is Work.PREPARE

    @property
    def cancel_pending(self):
        return self.work is Work.CANCEL

    @property
    def close_pending(self):
        return self.work is Work.CLOSE

    @property
    def handback_pending(self):
        return self.work is Work.HANDBACK

    @property
    def cleanup_pending(self):
        """Lease or Run cleanup still owed; a new login must wait for it."""
        return self.work in (Work.PREPARE, Work.CANCEL, Work.CLOSE) or self.activation_pending

    @property
    def busy(self):
        """Any outstanding work or in-flight activation keeps the session and its request."""
        return self.work is not None or self.activation_pending


class BrowserControlChanged(StateConflict):
    code = "browser_human_control"


class BrowserCommandFailed(StateConflict):
    def __init__(self, message, code):
        super().__init__(message)
        self.code = code


class BrowserTransportFailure(DependencyUnavailable):
    code = "browser_transport_error"


LOST_CONTROL_CODES = {
    "browser_result_unknown", "browser_not_holder", "browser_stale_epoch",
    "browser_release_pending", "browser_human_control", "browser_service_closed",
    "browser_project_mismatch", "browser_backend_unavailable", "browser_timeout",
}
COMPENSATE_CODES = {
    "browser_result_unknown", "browser_release_pending", "browser_service_closed",
    "browser_backend_unavailable", "browser_timeout", "browser_transport_error",
}
DISPATCHER_CONTROL_ERRORS = {
    "attempt capability is expired or revoked": "browser_not_holder",
    "browser attempt does not exist": "browser_not_holder",
    "browser attempt has already released control": "browser_not_holder",
    "browser control has not been acquired": "browser_not_holder",
    "browser Run is not owned by this client": "browser_not_holder",
    "browser control epoch is stale": "browser_stale_epoch",
}


def _error_detail(exc):
    try:
        return exc.response.json().get("detail")
    except (ValueError, AttributeError):
        return None


class ProjectBrowsers:
    """Only request metadata is process-local; identity and page stay in the Worker."""

    def __init__(self, client_factory=DispatcherClient):
        self._sessions: dict[str, Session] = {}
        self._lock = threading.RLock()
        self._client_factory = client_factory
        self._recover_cursor: str | None = None
        # (session, receipt) -> result. The app wires the scenario's handback
        # policy here so every confirmed handback is finalized the same way;
        # without one, a confirmed handback just finishes.
        self.handback_finalizer = self.finish_handback

    def _rpc(self, session, operation, *, request_id=None, timeout=None, **arguments):
        client = self._client_factory(session.config)
        try:
            if operation == "prepare":
                return client.prepare_browser(
                    session.project_id, **arguments,
                    **({"timeout": timeout} if timeout is not None else {}),
                )
            if session.ticketed and (operation in {"takeover", "handback", "human"} or (session.proactive and operation == "status")):
                arguments.update(account=session.account, ticket=session.request_id)
            return client.browser_command(
                session.holder_run or session.run_id,
                session.holder_attempt if session.proactive else session.attempt,
                operation,
                epoch=session.epoch or None,
                request_id=request_id or uuid.uuid4().hex,
                arguments=arguments,
                **({"project_id": session.project_id} if session.proactive else {}),
                **({"timeout": timeout} if timeout is not None else {}),
            )
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            detail = _error_detail(exc)
            code = (
                f"browser_{detail}"
                if isinstance(detail, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", detail)
                else "browser_conflict"
            )
            if status == 409 and isinstance(detail, str):
                code = DISPATCHER_CONTROL_ERRORS.get(detail, code)
            elif status == 404 and isinstance(detail, str) and detail in {"run does not exist", "attempt does not exist"}:
                code = "browser_not_holder"
            if status == 409 and detail == "browser_upgrade_required":
                raise BrowserCommandFailed("该项目的 Worker 尚未升级双账号浏览器", code) from None
            if status == 409 and detail == "browser_busy":
                raise BrowserCommandFailed(
                    "AI 正在使用浏览器，需要登录时它会发起请求，或等当前 Step 结束后再登录", code
                ) from None
            if status == 409 and detail == "human_control":
                raise BrowserControlChanged(
                    "浏览器操作权已改变，请从项目页打开当前接管画面"
                ) from None
            if status in {404, 409, 422} or code in LOST_CONTROL_CODES:
                raise BrowserCommandFailed(
                    "项目浏览器操作权已结束或改变，请刷新项目状态", code
                ) from None
            raise BrowserTransportFailure(
                "项目浏览器暂不可用；请恢复运行环境，不要重复登录"
            ) from None
        except (httpx.HTTPError, RuntimeError):
            raise BrowserTransportFailure(
                "项目浏览器暂不可用；操作结果不明时请先观察，不要重复输入"
            ) from None
        finally:
            client.close()

    def ensure(self, config, project_id, run_id, attempt, account="A"):
        """Allocate only local request metadata; no IPC while the tool transaction is open."""
        with self._lock:
            self._prune()
            epoch = ""
            for session in reversed(list(self._sessions.values())):
                if (
                    session.project_id,
                    session.run_id,
                    session.attempt,
                    session.account,
                ) == (
                    project_id,
                    run_id,
                    attempt,
                    account,
                ):
                    request = login_requests.lookup(run_id, attempt, session.id)
                    if session.busy or not request or request["pending"]:
                        return session
                    # A new call after handback needs its own operator link. Keep
                    # the Worker page fenced to the same control epoch.
                    epoch = session.epoch
                    break
            if len(self._sessions) >= 1024:
                raise DependencyUnavailable("浏览器接管请求过多，请稍后重试")
            sid = "pb-" + uuid.uuid4().hex
            session = Session(sid, project_id, run_id, attempt, epoch, config, account)
            self._sessions[sid] = session
            return session

    def prepare(self, config, project_id, account, runtime, entry_url):
        return self.prepare_rpc(self.begin_prepare(config, project_id, account, runtime, entry_url))

    def begin_prepare(self, config, project_id, account, runtime, entry_url):
        """Register the original ticket while the caller holds its business lock."""
        with self._lock:
            self._prune()
            session = None
            for candidate in reversed(list(self._sessions.values())):
                if candidate.proactive and (candidate.project_id, candidate.account) == (project_id, account):
                    request = self._state(candidate)
                    if request["pending"] or candidate.cleanup_pending:
                        session = candidate
                        break
            if session is None:
                session = self.ensure(config, project_id, f"{project_id}/login/{uuid.uuid4().hex}", 1, account)
                session.proactive = session.ticketed = True
                request = self.request_human(session, f"登录账号 {account}")
                session.prepare_payload = deepcopy({
                    "runtime": runtime, "entry_url": entry_url, "account": account, "independent": True,
                    "ticket": request["request_id"], "expires_at": request["expires_at"],
                })
                session.require(Work.PREPARE)
                login_requests.activate(request["request_id"])
            return session

    def prepare_rpc(self, session):
        """Confirm preparation outside the caller's project transaction."""
        if session.prepare_pending and session.probe_lock.acquire(blocking=False):
            try:
                self._prepare(session)
            except DomainError:
                if not session.prepare_pending:
                    raise
            finally:
                session.probe_lock.release()
        return {"session_id": session.id, "account": session.account, "human": session.human,
                "prepare_pending": session.prepare_pending}

    def _prepare(self, session, *, timeout=None):
        with session.action_lock:
            if not self._state(session)["pending"] and not session.prepare_started:
                session.resolve(Work.PREPARE, Work.CLOSE)
                return None  # Cancelled before any preparation was dispatched.
            session.prepare_started = True
        try:
            receipt = self._rpc(session, "prepare", timeout=timeout, **session.prepare_payload)
            if (receipt.get("human_account") != session.account or not receipt.get("human")
                or not receipt.get("epoch") or not receipt.get("run_id")
                or type(receipt.get("attempt")) is not int):
                raise BrowserTransportFailure("Worker 未确认该账号的人工操作权")
        except DomainError as exc:
            code = getattr(exc, "code", "browser_transport_error")
            with session.action_lock:
                state = self._state(session)
                uncertain = code in {"browser_transport_error", "browser_timeout", "browser_result_unknown"}
                if state["pending"]:
                    session.failure_code = code
                if not uncertain:
                    if state["pending"]:
                        login_requests.cancel(session.request_id, run_id=session.run_id,
                                              attempt=session.attempt, reason="browser_unavailable")
                    # A rejected prepare took no lease, so nothing is left to close.
                    session.resolve(Work.PREPARE, Work.CLOSE)
                elif not state["pending"]:
                    session.require(Work.CLOSE)
            raise
        with session.action_lock:
            session.epoch = receipt["epoch"]
            session.holder_run = receipt["run_id"]
            session.holder_attempt = receipt["attempt"]
            session.resolve(Work.PREPARE)
            state = self._state(session)
            session.human = state["pending"]
            if state["pending"]:
                session.failure_code = ""
            else:
                session.require(Work.CLOSE)
        return receipt

    @staticmethod
    def _state(session):
        return login_requests.status(session.request_id, run_id=session.run_id, attempt=session.attempt)

    def _prune(self):
        now = time.monotonic()
        for sid, session in list(self._sessions.items()):
            if now - session.created_at > 3600 and not session.human and not session.busy:
                self._sessions.pop(sid, None)

    def get_session(self, sid, run_id=None, *, attempt=None):
        if not sid.startswith("pb-"):
            raise ResourceMissing("登录会话不存在")
        with self._lock:
            session = self._sessions.get(sid)
        if session is None:
            raise ResourceExpired("项目浏览器接管已结束，请从项目页重新进入")
        if (run_id is not None and run_id != session.run_id) or (
            attempt is not None and attempt != session.attempt
        ):
            raise StateConflict("项目浏览器属于另一个 Run 或 attempt")
        return session

    def request_human(self, session, reason):
        existing = login_requests.lookup(session.run_id, session.attempt, session.id)
        if existing:
            return existing

        def finished(status):
            if status in {"expired", "cancelled"}:
                session.require(Work.CLOSE)
            session.human = False
            if status == "discarded":
                session.request_id = None
            if status == "expired" and not session.proactive:
                # The one human wait with no in-app pull unless the page is open.
                notify_login_request(
                    "expired",
                    project_id=session.project_id,
                    run_id=session.run_id,
                    reason=reason,
                    account=session.account,
                )

        request = login_requests.create(
            session.scope,
            reason,
            run_id=session.run_id,
            attempt=session.attempt,
            session_id=session.id,
            active=False,
            on_finish=finished,
            retain=lambda: session.busy,
        )
        if request["created"]:
            session.request_id = request["request_id"]
            session.human_reason = reason
            if session.proactive:
                return request
            notify_login_request(
                "pending",
                project_id=session.project_id,
                run_id=session.run_id,
                reason=reason,
                account=session.account,
                session_id=session.id,
                expires_at=request.get("expires_at"),
            )
        return request

    def _activation_ended(self, session):
        """Caller holds action_lock: drop activation once the request ended."""
        if self._state(session)["pending"]:
            return False
        session.human = False
        if not session.activation_sent:
            session.resolve(Work.CLOSE)
        return True

    def activate(self, session, request, *, entry_url=None):
        """Called after the durable tool receipt commits, never in its transaction."""
        with session.action_lock:
            if session.request_id != request["request_id"]:
                return
            state = self._state(session)
            if not state["pending"]:
                session.human = False
                return
            session.activation_pending = True
        # Only the single-flight probe lock spans IPC. Cancellation and business
        # decisions remain free to take their short metadata locks meanwhile.
        session.probe_lock.acquire()
        try:
            with session.action_lock:
                session.activation_pending = True
                if self._activation_ended(session):
                    return
            status = self._rpc(session, "status")
            with session.action_lock:
                if self._activation_ended(session):
                    return
                session.ticketed = status.get("accounts") == ["A", "B"]
                if session.account == "B" and not session.ticketed:
                    raise BrowserControlChanged("该项目的 Worker 尚未升级双账号浏览器")
                epoch = status.get("epoch")
                if (not isinstance(epoch, str) or not epoch
                    or (session.epoch and session.epoch != epoch)):
                    raise StateConflict("当前 Run 的浏览器操作权已改变")
                session.epoch = epoch
                session.activation_sent = True
            self._rpc(
                session,
                "takeover",
                request_id=request["request_id"],
                expires_at=request["expires_at"],
                **({"entry_url": entry_url} if entry_url and session.ticketed else {}),
            )
        except DomainError as exc:
            code = getattr(exc, "code", "browser_stale_epoch")
            with self._lock, session.action_lock:
                state = self._state(session)
                session.human = False
                if state["pending"]:
                    self._unavailable(session, code, compensate=session.activation_sent)
                elif session.activation_sent:
                    # Preserve the operator's terminal reason while retaining
                    # compensation for a takeover that may already have landed.
                    if code in COMPENSATE_CODES:
                        session.require(Work.CANCEL)
                        session.failure_code = code
                        session.recovery_required = True
                    else:
                        session.require(Work.CLOSE)
                else:
                    session.resolve(Work.CLOSE)
            raise
        else:
            with session.action_lock:
                state = self._state(session)
                session.human = state["pending"]
                if not state["pending"]:
                    session.require(Work.CLOSE)
        finally:
            with session.action_lock:
                session.activation_pending = False
            session.probe_lock.release()

    def _cancel(self, session, *, timeout=1.5):
        client = self._client_factory(session.config)
        try:
            result = client.get_run(session.run_id, timeout=timeout) if session.cancel_sent else client.cancel_run(
                session.run_id,
                "Browser takeover could not be confirmed",
                environment_action="retain",
                timeout=timeout,
                expected_attempt=session.attempt,
            )
        except httpx.HTTPStatusError as exc:
            detail = _error_detail(exc)
            if exc.response.status_code == 409 and detail == "succeeded run cannot be cancelled":
                session.cancel_sent = True
                return
            if exc.response.status_code != 409 or detail != "cancellation attempt is stale":
                return
            # The attempt advanced; cancellation must never target its successor.
            session.resolve(Work.CANCEL, Work.CLOSE, Work.HANDBACK)
            session.human = False
            return
        except (httpx.HTTPError, ValueError, RuntimeError):
            return  # Existing coordinator ticks retry; never claim control is free.
        finally:
            client.close()
        with session.action_lock:
            session.cancel_sent = True
            if getattr(result, "browser_released", None) is True or any(
                item.attempt > session.attempt for item in getattr(result, "attempts", [])
            ):
                session.resolve(Work.CANCEL, Work.CLOSE, Work.HANDBACK)
                session.human = False

    def _unavailable(self, session, code, *, compensate=True, from_probe=False):
        # ensure() uses this same metadata lock. Publish cleanup intent before
        # the request's terminal state can make a new login generation eligible.
        with self._lock, session.action_lock:
            state = self._state(session)
            if not state["pending"] or (from_probe and session.handback_pending):
                return state
            session.failure_code = code
            session.recovery_required = True
            # Proactive sessions release their own lease; Run takeovers cancel the Run.
            target = (Work.CLOSE if session.proactive else Work.CANCEL) if compensate else None
            if session.work is not Work.PREPARE:
                session.work = target
            result = login_requests.cancel(
                session.request_id, run_id=session.run_id, attempt=session.attempt,
                reason="browser_unavailable",
            )
            if session.work is not Work.PREPARE:
                session.work = target  # Its finish callback requested a close; this decides.
            return result

    def _human_rpc(self, session, operation, **arguments):
        try:
            return self._rpc(session, operation, **arguments)
        except DomainError as exc:
            code = getattr(exc, "code", "")
            with session.action_lock:
                if not self._state(session)["pending"]:
                    raise  # A late reply cannot rewrite an already-final result.
                if operation == "human" and session.handback_pending and code == "browser_human_control":
                    raise BrowserCommandFailed("正在确认交还结果，请稍后重试", "browser_handback_pending") from None
                if operation == "human" and arguments.get("action") == "screenshot" and code in {
                    "browser_frame_unavailable", "browser_timeout", "browser_transport_error"
                }:
                    session.failure_code = code
                    raise
                if code not in LOST_CONTROL_CODES:
                    session.failure_code = code
            mutation_lost = operation == "human" and arguments.get("action") != "screenshot" and code == "browser_transport_error"
            if operation == "handback" and code in {"browser_timeout", "browser_transport_error"}:
                with session.action_lock:
                    if self._state(session)["pending"]:
                        session.failure_code = code
                raise  # The same handback identity can still confirm its result.
            if code in LOST_CONTROL_CODES or mutation_lost:
                result = self._unavailable(
                    session, code,
                    compensate=code in COMPENSATE_CODES,
                    from_probe=operation == "human" and (
                        arguments.get("action") == "screenshot" or code == "browser_human_control"
                    ),
                )
                if result["pending"] and session.handback_pending:
                    raise BrowserCommandFailed("正在确认交还结果，请稍后重试", "browser_handback_pending") from None
            raise

    def reconcile(self, request_id, *, run_id, attempt):
        """Reconcile one authorized wait outside project and database locks."""
        result = login_requests.status(request_id, run_id=run_id, attempt=attempt)
        if not result["pending"] or not result.get("session_id"):
            return result
        session = self.get_session(result["session_id"], run_id, attempt=attempt)
        if session.request_id != request_id or not session.human:
            return result
        if time.monotonic() < session.next_probe_at or not session.probe_lock.acquire(blocking=False):
            return result
        try:
            result = login_requests.status(request_id, run_id=run_id, attempt=attempt)
            if not result["pending"] or time.monotonic() < session.next_probe_at:
                return result
            session.next_probe_at = time.monotonic() + 2
            return self._probe(session)
        finally:
            session.probe_lock.release()

    def _probe(self, session):
        with session.action_lock:
            state = self._state(session)
            if not state["pending"]:
                return state
            handing_back = session.handback_pending
        if handing_back:
            try:
                self.handback_rpc(session, timeout=1.5)
            except DomainError:
                pass
            return self._state(session)  # Business policy owns finalization.
        try:
            status = self._rpc(session, "status", timeout=1.5)
        except DomainError as exc:
            code = getattr(exc, "code", "")
            if code in LOST_CONTROL_CODES:
                return self._unavailable(session, code, compensate=code in COMPENSATE_CODES, from_probe=True)
            with session.action_lock:
                state = self._state(session)
                if state["pending"] and not session.handback_pending:
                    session.failure_code = code
                return state
        with session.action_lock:
            state = self._state(session)
            if not state["pending"] or session.handback_pending:
                return state  # The status snapshot preceded a concurrent done.
            identity = {
                "project_id": session.project_id, "run_id": session.holder_run or session.run_id,
                "attempt": session.holder_attempt if session.proactive else session.attempt,
                "epoch": session.epoch,
            }
            code, compensate = "", False
            if any(key in status and status[key] != value for key, value in identity.items()):
                code = "browser_stale_epoch"
            elif any(status.get(key) is not None and status[key] != value for key, value in {
                "human_ticket": session.request_id, "human_account": session.account,
            }.items()):
                code = "browser_human_control"
            elif status.get("uncertain") or status.get("release_pending") or status.get("closed"):
                code = "browser_result_unknown" if status.get("uncertain") else "browser_service_closed" if status.get("closed") else "browser_release_pending"
                compensate = True
            elif status.get("control") == "handing_back":
                session.failure_code = "browser_handback_pending"
                return state
            elif (("human" in status and not status["human"])
                  or ("control" in status and status["control"] != "human")
                  or any(key in status and status[key] != value for key, value in {
                      "human_account": session.account, "human_ticket": session.request_id,
                  }.items())):
                code = "browser_human_control"
            else:
                session.failure_code = ""
                return state
        return self._unavailable(session, code, compensate=compensate, from_probe=True)

    def recover(self):
        login_requests.reap_expired()
        with self._lock:
            sessions = list(self._sessions.values())
            ids = [s.id for s in sessions]
            if self._recover_cursor in ids:
                pivot = ids.index(self._recover_cursor) + 1
                sessions = sessions[pivot:] + sessions[:pivot]
            now = time.monotonic()
            # Human waits are probed at the same 2s cadence as reconcile.
            pending = [s for s in sessions if s.busy
                       or (s.proactive and s.human and now >= s.next_probe_at)][:4]
            if pending:
                self._recover_cursor = pending[-1].id
        for session in pending:
            if session.activation_pending:
                continue
            if not session.probe_lock.acquire(blocking=False):
                continue
            try:
                if session.activation_pending:
                    continue
                if session.prepare_pending:
                    self._prepare(session, timeout=1.5)
                elif session.cancel_pending:
                    self._cancel(session)
                elif session.close_pending:
                    self._close_rpc(session)
                elif session.handback_pending:
                    self.complete_handback(session, timeout=1.5)
                elif session.proactive and session.human and time.monotonic() >= session.next_probe_at:
                    session.next_probe_at = time.monotonic() + 2
                    self._probe(session)
            except (DomainError, httpx.HTTPError, ValueError, LookupError, RuntimeError):
                continue  # Retain the same identity for the next fair pass.
            finally:
                session.probe_lock.release()

    def list_sessions(self):
        login_requests.reap_expired()
        with self._lock:
            self._prune()
            sessions = list(self._sessions.values())
        return [self._session_view(s) for s in sessions]

    def session_view(self, sid):
        return self._session_view(self.get_session(sid))

    def _session_view(self, s):
        with s.action_lock:
            request = login_requests.lookup(s.run_id, s.attempt, s.id) or {}
            return {
                "site": s.expected_site,
                "session_id": s.id,
                "request_id": s.request_id,
                "project_id": s.project_id,
                "run_id": s.run_id,
                "attempt": s.attempt,
                "scope": s.scope,
                "account": s.account,
                "proactive": s.proactive,
                "can_navigate": s.ticketed,
                "failure_code": s.failure_code,
                "recovery_required": s.recovery_required,
                "cleanup_pending": s.cleanup_pending,
                "prepare_pending": s.prepare_pending,
                "handback_pending": s.handback_pending,
                "activation_pending": s.activation_pending,
                "human": s.human,
                "credentialless": True,
                "reason": s.human_reason,
                "takeover_status": request.get("status"),
                "takeover_reason": request.get("reason"),
            }

    def _human_session(self, sid):
        session = self.get_session(sid)
        return self._require_human(session)

    def _require_human(self, session):
        if session.prepare_pending and session.request_id and self._state(session)["pending"]:
            raise BrowserCommandFailed("浏览器正在准备，请稍后重试", "browser_preparing")
        if not session.human or not session.request_id:
            raise BrowserCommandFailed(
                "页面不在人工控制中", session.failure_code or "browser_request_ended"
            )
        if not login_requests.status(session.request_id)["pending"]:
            raise BrowserCommandFailed("人工请求已结束，不能使用过期操作权", "browser_request_ended")
        return session

    def _input_session(self, sid):
        session = self._human_session(sid)
        if session.handback_pending:
            raise BrowserCommandFailed("正在确认交还结果，请稍后重试", "browser_handback_pending")
        return session

    def screenshot(self, sid):
        return self._human_rpc(self._input_session(sid), "human", action="screenshot")

    @staticmethod
    def _result(state):
        return {**state, "handed_back": state["status"] == "handed_back"}

    def begin_handback(self, sid):
        session = self.get_session(sid)
        with session.action_lock:
            if session.request_id:
                state = self._state(session)
                if not state["pending"]:
                    return self._result(state)
            self._require_human(session)
            session.require(Work.HANDBACK)
            return session

    def handback_rpc(self, session, *, timeout=None):
        with session.action_lock:
            if session.handback_receipt is not None:
                return session.handback_receipt
        receipt = self._human_rpc(
            session, "handback", request_id=f"handback-{session.request_id}",
            timeout=timeout,
        )
        with session.action_lock:
            session.handback_receipt = receipt
        return receipt

    def complete_handback(self, session, *, timeout=None):
        """Confirm the handback with the Worker, then finalize it."""
        return self.finalize_handback(session, self.handback_rpc(session, timeout=timeout))

    def finalize_handback(self, session, receipt=None):
        """Apply the wired handback policy."""
        receipt = receipt if receipt is not None else session.handback_receipt
        return self.handback_finalizer(session, receipt)

    def finish_handback(self, session, receipt=None):
        with session.action_lock:
            if receipt is None:
                receipt = session.handback_receipt
            if receipt is None:
                raise StateConflict("尚未确认浏览器交还结果")
            result = login_requests.finish(session.request_id, "handed_back")
            session.resolve(Work.HANDBACK, Work.CLOSE)
            session.human = False
            session.handback_receipt = receipt
            # The receipt proves only this ticket was safely handed back.
            if not session.cancel_pending:
                session.failure_code = ""
                session.recovery_required = False
            return self._result(result)

    def human_action(self, sid, action, **arguments):
        """Operator input on the page; handback uses begin/complete_handback."""
        session = self._input_session(sid)
        return self._human_rpc(session, "human", action=action, **arguments)

    def dismiss(self, sid):
        session = self.get_session(sid)
        with self._lock, session.action_lock:
            if not session.request_id:
                raise StateConflict("此会话没有待处理的人工登录请求")
            result = login_requests.cancel(
                session.request_id, run_id=session.run_id, attempt=session.attempt,
                reason="operator_cancelled",
            )
            if result.get("reason") == "operator_cancelled":
                session.require(Work.CLOSE)
            view = self._session_view(session)
            return {
                **self._result(result),
                **{key: view[key] for key in (
                    "failure_code", "recovery_required", "cleanup_pending",
                    "prepare_pending", "handback_pending",
                )},
            }

    def close(self, sid, *, run_id=None, attempt=None):
        session = self.get_session(sid, run_id, attempt=attempt)
        with self._lock, session.action_lock:
            if session.request_id:
                state = self._state(session)
                if state["status"] == "handed_back":
                    return
                session.require(Work.CLOSE)
                login_requests.finish(session.request_id, "cancelled", missing_ok=True)
            session.human = False

    def _close_rpc(self, session):
        if not session.epoch:
            session.resolve(Work.CLOSE)  # A confirmed rejected prepare acquired no lease.
            return
        try:
            receipt = self.handback_rpc(session, timeout=1.5)
        except DomainError as exc:
            code = getattr(exc, "code", "browser_transport_error")
            with session.action_lock:
                if code in LOST_CONTROL_CODES - COMPENSATE_CODES:
                    session.resolve(Work.CLOSE, Work.HANDBACK)  # Old ticket cannot touch its successor.
                else:
                    session.failure_code = code
                    session.recovery_required = True
                    if not session.proactive:
                        session.require(Work.CANCEL)
            return
        self.finish_handback(session, receipt)


browsers = ProjectBrowsers()
