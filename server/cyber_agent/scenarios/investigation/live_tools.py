"""Investigation nonterminal tools. The Dispatcher forwards only scoped calls."""

import json
from contextlib import contextmanager
from contextvars import ContextVar

import httpx
import jsonschema
from dispatcher_contracts import LiveToolInvocation, canonical_sha256
from fastapi import APIRouter, Header, Path
from fastapi.encoders import jsonable_encoder
from pydantic import Field, ValidationError
from referencing import Registry
from sqlalchemy import insert, select

from cyber_agent.core.errors import DependencyUnavailable, InvalidInput, StateConflict
from cyber_agent.core.projects.models import CAPABILITIES, ProjectStatus
from cyber_agent.core.runs.callbacks import (
    authenticate_dispatcher,
)
from cyber_agent.core.runs.models import PENDING_STATUSES, TERMINAL_STATUSES
from cyber_agent.core.runs.repository import get_run, list_runs, lock_run
from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.tables import investigation_tool_receipts
from cyber_agent.scenarios.investigation import (
    budgeting,
    operator_ask,
    skeptic_verifier,
    worker_readback,
)
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets.models import ObservationArgumentsError
from cyber_agent.scenarios.investigation.fgs import tools as fgs_tools
from cyber_agent.scenarios.investigation.fgs.context import correction_reason
from cyber_agent.scenarios.investigation.fgs.kinds import (
    CONCLUDE_KINDS,
    DECIDE_KINDS,
    EXECUTE_KINDS,
)
from cyber_agent.scenarios.investigation.models import FactInput, StrictModel

# Tools stripped from skeptic_verifier Runs to enforce zero-history isolation.
SKEPTIC_EXCLUDED_TOOLS: tuple[str, ...] = (
    "list_sibling_steps",
    "search_sibling_traces",
    "read_sibling_trace",
    "get_graph",
    "get_node",
    "get_asset_context",
    "list_primitives",
    "record_primitive",
    "update_primitive",
    "list_hypotheses",
    "upsert_hypothesis",
)

_effects = ContextVar("live_tool_effects", default=None)


def defer_effect(commit, rollback=lambda: None):
    """Publish process-local effects only after receipt commit and lock release."""
    effects = _effects.get()
    if effects is None:
        commit()  # Direct handler callers own their transaction boundary.
    else:
        effects.append((commit, rollback))


@contextmanager
def status_read_lock(lock):
    # A status poll must not queue HTTP workers behind another tool's I/O.
    # The worker retries a short 503 without extending the human deadline.
    if not lock.acquire(blocking=False):
        raise DependencyUnavailable("Project is busy; retry login status shortly")
    try:
        yield
    finally:
        lock.release()


@contextmanager
def rollback_effects():
    """Undo reservations before releasing the project lock on transaction error."""
    try:
        yield
    except BaseException:
        effects = _effects.get()
        for _, rollback in reversed(effects):
            rollback()
        effects.clear()
        raise


@contextmanager
def committed_effects():
    effects = []
    token = _effects.set(effects)
    try:
        yield
    except BaseException:
        for _, rollback in reversed(effects):
            rollback()
        raise
    else:
        for commit, _ in effects:
            commit()
    finally:
        _effects.reset(token)


class ToolWaitRequest(StrictModel):
    run_id: str = Field(
        strict=True,
        min_length=1,
        max_length=256,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/~-]*$",
    )
    attempt: int = Field(strict=True, ge=1)


class ProgressArguments(StrictModel):
    summary: str = Field(min_length=1, max_length=8000)
    blocked: bool = False
    artifact_paths: list[str] = Field(default_factory=list, max_length=32)


class RecordFactArguments(StrictModel):
    fact: FactInput
    corrects: list[str] = Field(default_factory=list, max_length=32)


def tool_specs(
    kind,
    binding,
    *,
    browser_access=None,
    operator_questions=False,
    executor_role=None,
):
    """``operator_questions``: the project is attended right now
    (operator_ask.attended), so Execute may ask its operator."""
    additions = binding.product_tool_specs(kind)
    specs = {
        spec["name"]: spec for spec in [*fgs_tools.specs(kind, binding), *additions]
    }
    for spec in binding.live_tool_specs(kind):
        specs[spec["name"]] = spec
    if operator_questions and kind in EXECUTE_KINDS:
        specs[operator_ask.NAME] = operator_ask.tool_spec()
    # Login help needs the project's shared browser; Runs without it get no
    # browser_login.
    if browser_access != "project" or kind != "execute":
        specs.pop("browser_login", None)
    # True zero-history isolation for skeptic_verifier: never expose sibling,
    # graph, asset-history, primitive, or hypothesis tools; expose the dedicated
    # verdict settlement tool on Execute/Conclude runs for findings-capable scenes.
    if executor_role == "skeptic_verifier":
        for excluded_tool in SKEPTIC_EXCLUDED_TOOLS:
            specs.pop(excluded_tool, None)
        if kind in (EXECUTE_KINDS | CONCLUDE_KINDS) and (
            "findings" in CAPABILITIES.get(binding.project_type, ())
        ):
            for spec in skeptic_verifier.SKEPTIC_TOOL_SPECS:
                specs[spec["name"]] = spec
    return list(specs.values())


def record_fact(conn, project_id, intent_id, fact):
    existing = next(
        (
            row
            for row in repo.rows(conn, repo.facts, project_id)
            if row["claim"] == fact.claim
            and row["evidence"] == fact.evidence
            and row["withdrawn_at"] is None
        ),
        None,
    )
    created = (
        repo.public_row(existing)
        if existing
        else repo.create_fact(conn, project_id, fact.model_dump())
    )
    if existing and (fact.asset_ids or fact.observation_ids):
        from cyber_agent.scenarios.investigation.assets.service import link_fact

        link_fact(conn, project_id, created["id"], fact.asset_ids, fact.observation_ids)
    from cyber_agent.scenarios.investigation.assets.service import fact_refs

    created.update(fact_refs(conn, project_id, created["id"]))
    linked = any(
        e["intent_id"] == intent_id
        and e["fact_id"] == created["id"]
        and e["edge_role"] == "product"
        for e in repo.rows(conn, repo.edges, project_id)
    )
    if not linked:
        conn.execute(
            insert(repo.edges).values(
                project_id=project_id,
                intent_id=intent_id,
                fact_id=created["id"],
                edge_role="product",
            )
        )
        if existing:
            repo.advance_frontier(
                conn, project_id, source_kind="fact", source_id=created["id"]
            )
    return created


def record_correction(conn, project_id, intent_id, fact, corrects):
    """Save a Fact that corrects Facts this Step saved, and withdraw those.

    Withdrawing at once keeps the wrong version from becoming later Steps'
    evidence. Another Step's Fact stays for Decide to judge: a later finding
    often narrows it rather than refutes it.
    """
    own = {
        edge["fact_id"]
        for edge in repo.rows(conn, repo.edges, project_id)
        if edge["intent_id"] == intent_id and edge["edge_role"] == "product"
    }
    foreign = [fact_id for fact_id in corrects if fact_id not in own]
    if foreign:
        raise repo.SolvingConflict(
            f"nothing was recorded: corrects takes only Facts this Step saved, "
            f"not {', '.join(foreign)}. Name them in the new Fact's claim instead; "
            "Decide judges whether to withdraw them."
        )
    created = record_fact(conn, project_id, intent_id, fact)
    if created["id"] in corrects:
        raise repo.SolvingConflict(
            f"nothing was recorded: the new Fact repeats {created['id']} word for "
            "word; write the corrected claim or evidence."
        )
    try:
        withdrawn = repo.withdraw_facts(
            conn,
            project_id,
            corrects,
            correction_reason(created["id"]),
        )
    except repo.SolvingConflict as error:
        raise repo.SolvingConflict(
            f"nothing was recorded: {error}. Record the correction without "
            "corrects; Decide judges whether to withdraw the earlier Fact."
        ) from error
    return {"fact": created, "withdrawn": withdrawn}


def store_receipt(conn, project_id, invocation, payload_hash, value):
    if len(json.dumps(value, ensure_ascii=False).encode()) > 190_000:
        raise repo.SolvingConflict("live tool response exceeds bounds")
    conn.execute(
        insert(investigation_tool_receipts).values(
            project_id=project_id,
            run_id=invocation.run_id,
            attempt=invocation.attempt,
            tool_call_id=invocation.tool_call_id,
            tool_name=invocation.tool_name,
            payload_hash=payload_hash,
            value_json=value,
            created_at=utc_now(),
        )
    )


def owned_worker(conn, project, run, invocation):
    if run.task_kind not in DECIDE_KINDS:
        raise repo.SolvingConflict("only Decide can inspect or steer workers")
    args = invocation.arguments
    target = get_run(conn, args["run_id"])
    if (
        target.project_id != project.id
        or target.context.get("goal_id") != run.context["goal_id"]
        or target.task_kind not in {"execute", "execute_conclude"}
    ):
        raise repo.SolvingConflict("worker is outside this Goal")
    if target.status not in PENDING_STATUSES - {"result_committing"}:
        raise repo.SolvingConflict("worker is not running")
    step = repo.record(conn, repo.intents, project.id, target.work_ref)
    if step["claimed_run_id"] != target.run_id:
        raise repo.SolvingConflict("worker no longer owns this Step")
    return target


def _control_call(fn, *args, **kwargs):
    """Nested Dispatcher callbacks: keep upstream rejections business-visible.

    An upstream 4xx (e.g. control refused for a stopping Run) must reach the
    worker as a 409 with the Dispatcher's reason, not surface as a transport
    failure the global handler would relabel "upstream unavailable".
    """
    try:
        return fn(*args, **kwargs)
    except httpx.HTTPStatusError as exc:
        detail = (exc.response.text or "").strip()[:1500] or exc.response.reason_phrase
        raise ValueError(
            f"dispatcher control rejected: HTTP {exc.response.status_code}: {detail}"
        ) from None


def dispatch_control(coordinator, invocation, target, *, expected_attempt=None):
    name, args = invocation.tool_name, invocation.arguments
    kind = "steer" if name == "steer_work" else "stop"
    message = args.get("message") or args.get("reason")
    attempts = getattr(target, "attempts", None) or []
    if expected_attempt is None:
        expected_attempt = attempts[-1].attempt if attempts else None
    queued = _control_call(
        coordinator.client.enqueue_control,
        target.run_id,
        kind,
        message,
        expected_attempt=expected_attempt,
    )
    return {"queued": True, **queued}


def execute(conn, project, run, invocation, scenario):
    # Defense-in-depth: block zero-history excluded tools on skeptic_verifier runs.
    if (
        (getattr(run, "context", None) or {}).get("executor_role") == "skeptic_verifier"
        and invocation.tool_name in SKEPTIC_EXCLUDED_TOOLS
    ):
        raise repo.SolvingConflict(
            f"tool {invocation.tool_name} is disabled under skeptic_verifier zero-history isolation"
        )
    if invocation.tool_name == "submit_skeptic_verdict":
        return skeptic_verifier.handle_skeptic_tool(conn, project, run, invocation)
    # Binding handlers share the service's scoped authorization and receipts.
    # None delegates to the generic handler; empty/false responses are handled.
    handled = operator_ask.handle_live_tool(conn, project, run, invocation)
    if handled is not None:
        return handled
    handled = scenario.binding.handle_live_tool(conn, project, run, invocation, scenario)
    if handled is not None:
        return handled
    handled = fgs_tools.execute(conn, project, run, invocation, scenario)
    if handled is not None:
        return handled
    from cyber_agent.scenarios.investigation.assets.tools import execute as asset_tool

    handled = asset_tool(conn, project, run, invocation, scenario.binding)
    if handled is not None:
        return handled
    name, args = invocation.tool_name, invocation.arguments
    if name not in {"report_progress", "record_fact"}:
        raise repo.SolvingConflict("unknown live tool")
    # Invoke already verified run_is_active under this lock: for Execute kinds
    # that includes claimed_run_id ownership of this Intent.
    intent = repo.record(conn, repo.intents, project.id, run.work_ref)
    if name == "report_progress":
        value = ProgressArguments.model_validate(args)
        previous = budgeting.execution(intent)
        budgeting.set_execution(
            conn,
            project.id,
            run.work_ref,
            checkpoint=value.summary,
            artifact_paths=value.artifact_paths,
            blocked=value.blocked,
            progress_at=utc_now().isoformat(),
        )
        if value.blocked != previous.get("blocked", False):
            repo.advance_frontier(
                conn, project.id, source_kind="step", source_id=run.work_ref
            )
        return {"saved": True, "intent_id": run.work_ref}
    if name == "record_fact":
        value = RecordFactArguments.model_validate(args)
        if value.corrects:
            return record_correction(
                conn, project.id, run.work_ref, value.fact, value.corrects
            )
        return {"fact": record_fact(conn, project.id, run.work_ref, value.fact)}


class LiveToolService:
    def __init__(self, coordinator):
        self.coordinator = coordinator

    def tool_wait_status(self, request_id: str, body: ToolWaitRequest):
        """Read current business state and reconcile bounded login or operator waits."""
        from cyber_agent.core import login_requests, operator_requests
        from cyber_agent.core.project_browser import browsers

        is_operator = request_id.startswith("oreq-")
        store = operator_requests if is_operator else login_requests
        owner = {"run_id": body.run_id, "attempt": body.attempt}
        # A different owner must not cancel or inspect this request.
        store.status(request_id, **owner)
        coordinator = self.coordinator
        try:
            with coordinator.database.connection() as conn:
                original = get_run(conn, body.run_id)
            with (
                status_read_lock(coordinator.locks.for_project(original.project_id)),
                coordinator.database.transaction() as conn,
            ):
                project, run = lock_run(conn, body.run_id)
                if (
                    project.status is not ProjectStatus.ACTIVE
                    or run.status not in PENDING_STATUSES - {"result_committing"}
                ):
                    raise repo.SolvingConflict("Project or Run is no longer active")
                scenario = coordinator.scenarios.get(project.project_type)
                if not run.context.get("runtime_version") or not scenario.run_is_active(
                    conn, project, run
                ):
                    raise repo.SolvingConflict(
                        "Run belongs to an obsolete Goal or Intent"
                    )
        except (ValueError, LookupError):
            # Only this request, not other runs or attempts, loses its prompt.
            store.cancel(request_id, **owner)
            raise
        if is_operator:
            return operator_requests.status(request_id, **owner)
        # Browser IPC must run after both the transaction and project lock end.
        result = browsers.reconcile(request_id, **owner)
        if result.get("session_id"):
            session = browsers.get_session(result["session_id"], **owner)
            # The receipt outlives finalization; finalize only while still open.
            if session.handback_receipt is not None and (
                result["pending"] or session.handback_pending
            ):
                browsers.finalize_handback(session)
                result = login_requests.status(request_id, **owner)
        return result

    def invoke(
        self,
        invocation: LiveToolInvocation,
        *,
        _settled_run_ids=None,
    ):
        coordinator = self.coordinator
        kind = coordinator.results.run_kinds.get(invocation.correlation.task_kind)
        if kind is not None:
            return kind.invoke_live_tool(coordinator, invocation)
        payload_hash = canonical_sha256(
            {"name": invocation.tool_name, "arguments": invocation.arguments}
        )
        with coordinator.database.connection() as conn:
            original = get_run(conn, invocation.run_id)
        target = None
        readback = None
        sibling_search = None
        sibling_read = None
        close_runs = None
        with (
            committed_effects(),
            coordinator.locks.for_project(original.project_id),
            rollback_effects(),
            coordinator.database.transaction() as conn,
        ):
            project, run = lock_run(conn, invocation.run_id)
            if invocation.correlation != run.spec.correlation:
                raise repo.SolvingConflict("live tool correlation mismatch")
            existing = (
                conn.execute(
                    select(investigation_tool_receipts).where(
                        investigation_tool_receipts.c.run_id == run.run_id,
                        investigation_tool_receipts.c.attempt == invocation.attempt,
                        investigation_tool_receipts.c.tool_call_id
                        == invocation.tool_call_id,
                    )
                )
                .mappings()
                .one_or_none()
            )
            if existing:
                if existing["payload_hash"] != payload_hash:
                    raise repo.SolvingConflict(
                        "tool call identity already has another payload"
                    )
                return existing["value_json"]
            if (
                project.status is not ProjectStatus.ACTIVE
            ) or run.status not in PENDING_STATUSES - {"result_committing"}:
                raise repo.SolvingConflict("Project or Run is no longer active")
            scenario = coordinator.scenarios.get(project.project_type)
            if not run.context.get("runtime_version") or not scenario.run_is_active(
                conn, project, run
            ):
                raise repo.SolvingConflict("Run belongs to an obsolete Goal or Intent")
            tool = next(
                (
                    tool
                    for tool in run.spec.live_tools
                    if tool.name == invocation.tool_name
                ),
                None,
            )
            if tool is None:
                raise repo.SolvingConflict("tool is not enabled for this Run")
            jsonschema.Draft202012Validator(
                tool.input_schema, registry=Registry()
            ).validate(invocation.arguments)
            # The jsonschema pass enforces THIS run's frozen tool contract
            # (e.g. add_subgoal success_criteria became required after
            # 20260915 while older frozen schemas still allow None); handler
            # Pydantic models are the shared structural authority.
            if invocation.tool_name == "close_subgoal":
                from cyber_agent.scenarios.investigation.fgs.graph import (
                    require_open_subgoal,
                    require_settled_subgoal,
                )

                subgoal_id = invocation.arguments["subgoal_id"]
                require_open_subgoal(conn, project.id, subgoal_id)
                step_ids = require_settled_subgoal(conn, project.id, subgoal_id)
                linked = [
                    r
                    for r in list_runs(conn, project.id)
                    if r.work_ref in step_ids and r.spec.llm_model_id is not None
                ]
                ids = {r.run_id for r in linked}
                if _settled_run_ids is None:
                    close_runs = ids
                elif not ids.issubset(_settled_run_ids):
                    raise repo.SolvingConflict(
                        "SubGoal work changed during settlement check; retry"
                    )
            if invocation.tool_name == "get_worker_output":
                readback = worker_readback.locate(conn, project, run, invocation.arguments)
            elif invocation.tool_name == "search_sibling_traces":
                sibling_search = worker_readback.locate_sibling_search(
                    conn, project, run, invocation.arguments
                )
            elif invocation.tool_name == "read_sibling_trace":
                sibling_read = worker_readback.locate_sibling_step(
                    conn, project, run, invocation.arguments
                )
            elif invocation.tool_name in {"steer_work", "stop_work"}:
                target = owned_worker(conn, project, run, invocation)
            elif close_runs is None:
                value = jsonable_encoder(
                    execute(conn, project, run, invocation, scenario)
                )
                store_receipt(conn, project.id, invocation, payload_hash, value)
                return value
        if close_runs is not None:
            # No network while holding a DB connection. Re-enter to check the
            # current graph/ownership and receipt before committing the closure.
            remote = (
                {r.id: r for r in coordinator.client.get_runs(sorted(close_runs))}
                if close_runs
                else {}
            )
            unsettled = [
                rid
                for rid in close_runs
                if rid not in remote
                or remote[rid].status.value not in TERMINAL_STATUSES
                or any(a.finished_at is None for a in remote[rid].attempts)
            ]
            if unsettled:
                raise repo.SolvingConflict(
                    f"wait for Dispatcher Run settlement: {sorted(unsettled)}"
                )
            return self.invoke(invocation, _settled_run_ids=close_runs)
        if readback is not None:
            value = jsonable_encoder(_control_call(
                worker_readback.read, coordinator.client, coordinator.config.callback_token,
                coordinator.config.namespace, readback, invocation.arguments,
            ))
        elif sibling_search is not None:
            value = jsonable_encoder(_control_call(
                worker_readback.search_siblings,
                coordinator.client,
                sibling_search,
                invocation.arguments,
            ))
        elif sibling_read is not None:
            value = jsonable_encoder(_control_call(
                worker_readback.read,
                coordinator.client,
                coordinator.config.callback_token,
                coordinator.config.namespace,
                sibling_read,
                invocation.arguments,
                exclude_kinds=worker_readback.SIBLING_EXCLUDED_KINDS,
            ))
        else:
            expected_attempt = None
            if invocation.tool_name in {"steer_work", "stop_work"}:
                remote = _control_call(coordinator.client.get_run, target.run_id)
                if not remote.attempts or remote.attempts[-1].finished_at is not None:
                    raise repo.SolvingConflict("worker has no live attempt")
                expected_attempt = remote.attempts[-1].attempt
            value = jsonable_encoder(dispatch_control(self.coordinator, invocation, target, expected_attempt=expected_attempt))
        with (
            coordinator.locks.for_project(original.project_id),
            coordinator.database.transaction() as conn,
        ):
            existing = (
                conn.execute(
                    select(investigation_tool_receipts).where(
                        investigation_tool_receipts.c.run_id == invocation.run_id,
                        investigation_tool_receipts.c.attempt == invocation.attempt,
                        investigation_tool_receipts.c.tool_call_id
                        == invocation.tool_call_id,
                    )
                )
                .mappings()
                .one_or_none()
            )
            if existing:
                return existing["value_json"]
            store_receipt(conn, original.project_id, invocation, payload_hash, value)
            return value


class AccountValueRequest(ToolWaitRequest):
    account: str = Field(pattern=r"^[AB]$")
    site: str = Field(min_length=1, max_length=2048)
    field: str = Field(pattern=r"^(phone|email|password)$")


def create_router(resolve, token, namespace):
    router = APIRouter()

    def authenticate(authorization, x_dispatcher_namespace):
        authenticate_dispatcher(authorization, x_dispatcher_namespace, token, namespace)

    @router.post("/internal/dispatcher/tool-waits/{request_id}")
    def tool_wait_status(
        body: ToolWaitRequest,
        request_id: str = Path(pattern=r"^(?:lreq|oreq)-[a-f0-9]{12}$", max_length=17),
        authorization: str | None = Header(default=None),
        x_dispatcher_namespace: str = Header(default="default"),
    ):
        authenticate(authorization, x_dispatcher_namespace)
        try:
            return LiveToolService(resolve()).tool_wait_status(request_id, body)
        except (ValueError, LookupError) as exc:
            raise StateConflict(str(exc)[:4000]) from None

    @router.post("/internal/dispatcher/account-value")
    def account_value(body: AccountValueRequest,
                      authorization: str | None = Header(default=None),
                      x_dispatcher_namespace: str = Header(default="default")):
        authenticate(authorization, x_dispatcher_namespace)
        from cyber_agent.api.routes.project_accounts import require_account
        from cyber_agent.scenarios.investigation.dast.accounts import resolve_value

        coordinator = resolve()
        with coordinator.database.connection() as conn:
            original = get_run(conn, body.run_id)
        with coordinator.locks.for_project(original.project_id), coordinator.database.transaction() as conn:
            project, run = lock_run(conn, body.run_id)
            policy = getattr(run.spec.execution, "identity_sessions", None)
            if policy is not None and body.account not in policy.accounts:
                raise StateConflict("当前执行未获权使用此测试账号")
            require_account(conn, project.id, body.account)
            from cyber_agent.scenarios.investigation.login_availability import (
                unavailable,
            )
            from cyber_agent.scenarios.investigation.origin import normalize_origin
            if unavailable(conn, project.id, normalize_origin(body.site)):
                raise StateConflict("用户已跳过该站点登录")
            scenario = coordinator.scenarios.get(project.project_type)
            if (project.status is not ProjectStatus.ACTIVE
                    or run.status not in PENDING_STATUSES - {"result_committing"}
                    or run.task_kind != "execute" or run.spec.execution.browser_access != "project"
                    or not scenario.run_is_active(conn, project, run)):
                raise StateConflict("当前执行不能填写项目账号")
            return resolve_value(conn, project.id, body.account, body.site, body.field)

    @router.post("/internal/dispatcher/tool")
    def invoke(
        body: LiveToolInvocation,
        authorization: str | None = Header(default=None),
        x_dispatcher_namespace: str = Header(default="default"),
    ):
        authenticate(authorization, x_dispatcher_namespace)
        from cyber_agent.persistence.database import ContentionError

        service = LiveToolService(resolve())
        try:
            # Shared buckets make cross-project identity deadlocks possible
            # (design §4.3): writes are idempotent via receipts, so one retry
            # recovers the lost lock-order race instead of failing the call.
            for attempt in (1, 2):
                try:
                    return service.invoke(body)
                except ContentionError:
                    if attempt == 2:
                        raise
        except ValidationError as exc:
            # ValidationError.__str__ includes submitted values; return only the
            # field path and correction, never echo a credential-bearing input.
            errors = exc.errors(
                include_input=False, include_context=False, include_url=False
            )
            message = "; ".join(
                f"{'.'.join(map(str, error['loc'])) or '$'}: {error['msg']}"
                for error in errors[:16]
            )
            raise InvalidInput({"code": "invalid_arguments", "message": message[:4000]}) from None
        except ObservationArgumentsError as exc:
            raise InvalidInput({"code": "invalid_arguments", "message": str(exc)[:4000]}) from None
        except jsonschema.ValidationError as exc:
            field = ".".join(map(str, exc.absolute_path)) or "$"
            raise InvalidInput({
                    "code": "invalid_arguments",
                    "message": f"{field}: {exc.message[:2000]}",
                }) from None
        except (ValueError, LookupError) as exc:
            raise StateConflict(str(exc)[:4000]) from None

    return router
