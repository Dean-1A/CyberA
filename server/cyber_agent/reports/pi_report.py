"""Report Runs reuse project evidence with a frozen reproduction permission."""

import base64
import json
import re
from importlib import resources
from uuid import uuid4

import httpx
import jsonschema
from dispatcher_contracts import AgentRunSpecV1, ResultSubmission, canonical_sha256
from referencing import Registry
from sqlalchemy import func, select, update
from sqlalchemy.exc import OperationalError, ProgrammingError

from cyber_agent.core.projects.repository import get_project
from cyber_agent.core.runs.callbacks import ResultRejected
from cyber_agent.core.runs.models import PENDING_STATUSES, TERMINAL_STATUSES, RunDraft
from cyber_agent.core.runs.repository import (
    RunConflict,
    freeze_run,
    get_run,
    list_runs,
    observe_run,
    require_report_ready,
)
from cyber_agent.persistence.scope import project_scope
from cyber_agent.persistence.tables import investigation_project_outcomes, project_runs
from cyber_agent.prompt_resources import tool_description
from cyber_agent.reports import agent_report, artifacts, storage
from cyber_agent.reports.profiles import (
    ReportProfile,
    load_profile,
    profile_context,
    report_sections,
)


def tools(*, traffic=False):
    sources = ["PROJECT", "FINDINGS", "FINDING", "FACTS", "FACT", "ASSETS", "ASSET", "FILE", "RUNS"]
    traffic_argument = {}
    if traffic:
        sources.append("TRAFFIC")
        traffic_argument = {
            "if": {"properties": {"source": {"const": "TRAFFIC"}}},
            "then": {"required": ["argument"], "properties": {"argument": {"pattern": agent_report.TRAFFIC_ARGUMENT}}},
        }
    return [{
        "name": "report_material", "description": tool_description("report_material"),
        "input_schema": {
            "type": "object", "additionalProperties": False, "required": ["source"],
            "properties": {
                "source": {"enum": sources},
                "argument": {"type": "string", "maxLength": 4096, "default": ""},
                "offset": {"type": "integer", "minimum": 0, "default": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": 16000, "default": 12000},
            },
            **traffic_argument,
        },
    }, {
        "name": "report_trajectory", "description": tool_description("report_trajectory"),
        "input_schema": {
            "type": "object", "additionalProperties": False, "required": ["run_id"],
            "properties": {
                "run_id": {"type": "string", "minLength": 1, "maxLength": 256},
                "after_seq": {"type": "integer", "minimum": 0, "default": 0},
                "offset": {"type": "integer", "minimum": 0, "default": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": 16000, "default": 12000},
            },
        },
    }, {
        "name": "save_report_draft", "description": tool_description("save_report_draft"),
        "input_schema": {
            "type": "object", "additionalProperties": False, "required": ["section", "order", "markdown"],
            "properties": {
                "section": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,64}$"},
                "order": {"type": "integer", "minimum": 0, "maximum": 999},
                "markdown": {"type": "string", "minLength": 1, "maxLength": 40000},
            },
        },
    }, {
        "name": "get_report_draft", "description": tool_description("get_report_draft"),
        "input_schema": {"type": "object", "additionalProperties": False,
                         "properties": {"run_id": {"type": "string", "minLength": 1, "maxLength": 256},
                                        "offset": {"type": "integer", "minimum": 0, "default": 0},
                                        "limit": {"type": "integer", "minimum": 1, "maximum": 16000, "default": 12000}}},
    }, {
        "name": "save_report_artifact", "description": tool_description("save_report_artifact"),
        "input_schema": {
            "type": "object", "additionalProperties": False, "required": ["name"],
            "oneOf": [{"required": ["path"]}, {"required": ["content"]}, {"required": ["source_run_id"]}],
            "properties": {
                "name": {"type": "string", "minLength": 1, "maxLength": 160},
                "path": {"type": "string", "minLength": 1, "maxLength": 4096},
                "submissions": {"type": "array", "items": {"type": "integer", "minimum": 1}, "minItems": 1, "maxItems": 64, "uniqueItems": True},
                "poc": {"type": "boolean", "default": False},
                "content": {"type": "string", "minLength": 1, "maxLength": 131072},
                "encoding": {"enum": ["utf-8", "base64"], "default": "utf-8"},
                "source": {"type": "string", "maxLength": 4096, "default": ""},
                "source_run_id": {"type": "string", "minLength": 1, "maxLength": 256},
            },
            "allOf": [{
                "if": {"properties": {"encoding": {"const": "base64"}}, "required": ["encoding"]},
                "else": {"properties": {"content": {"maxLength": 32768}}},
            }],
        },
    }], [{
        "name": "submit_report", "description": tool_description("submit_report"),
        "input_schema": {
            "type": "object", "additionalProperties": False,
            "oneOf": [{"required": ["markdown"]}, {"required": ["draft_revision"]}],
            "properties": {"markdown": {"type": "string", "minLength": 1, "maxLength": 2_000_000},
                           "draft_revision": {"type": "string", "pattern": "^[a-f0-9]{32}$"}},
        },
    }]


def start_report(coordinator, project_id, model_id, profile=None, allow_reproduction=True):
    profile = profile or load_profile("project-summary")
    with coordinator.locks.for_project(project_id):
        with coordinator.database.connection() as conn:
            project = get_project(conn, project_id)
            # Fail before any Dispatcher call; freeze_run checks again under the lock.
            require_report_ready(project)
            runs = list_runs(conn, project_id, include_reports=True)
            if any(r.task_kind == "report" and r.status in PENDING_STATUSES for r in runs):
                raise RunConflict("本项目已有报告任务，请等待完成或取消后重试。")
            runs = [r for r in runs if r.task_kind != "report"]
            source = next((r for r in reversed(runs) if r.environment_id), None)
            if source is None:
                raise RunConflict("原项目工作区不存在，无法启动报告 Agent。")
            overview = agent_report.overview(conn, project_id)
        allow_reproduction = allow_reproduction and "report_reproduction" in project.capabilities
        environment = coordinator.client.get_environment(source.environment_id)
        capabilities = coordinator.client.capabilities()
        runtime, worker_profile = source.spec.runtime, source.worker_profile
        if runtime.profile not in capabilities.runtime_profiles:
            if environment.state.value != "destroyed":
                raise RunConflict(f"原工作区仍存在，但运行配置 {runtime.profile} 已不可用；请恢复该配置后重试，报告不会替换原工作区。")
            current = coordinator.scenarios.get(project.project_type).config
            if current.runtime_profile not in capabilities.runtime_profiles:
                raise RunConflict(f"原运行配置 {runtime.profile} 已移除，当前报告恢复配置 {current.runtime_profile} 也不可用。")
            runtime = runtime.model_copy(update={"profile": current.runtime_profile, "workspace": None})
            worker_profile = current.worker_profile
        if worker_profile not in capabilities.worker_profiles:
            worker_profile = coordinator.scenarios.get(project.project_type).config.worker_profile
            if worker_profile not in capabilities.worker_profiles:
                raise RunConflict("当前报告 Worker 配置不可用，请检查 Dispatcher 配置。")
        live, results = tools(
            traffic="recorded_egress" in project.capabilities,
        )
        context = {
            **overview, "source_run_id": source.run_id,
            "workspace_policy": "prefer_original_else_history",
            "original_environment_state": environment.state.value,
            "source_runtime_profile": source.spec.runtime.profile,
            "runtime_profile": runtime.profile,
            "allow_reproduction": allow_reproduction,
            "workspace_roots": ["/home/user", "/home/kali", "/workspace", "/tmp/agent-dispatcher/runs/" + project_id],
        }
        prompt = resources.files("cyber_agent.reports").joinpath("report-agent.md").read_text(encoding="utf-8")
        values = {"REPORT_PROFILE": profile_context(profile), "PROJECT_CONTEXT": json.dumps(context, ensure_ascii=False)}
        prompt = re.sub(r"\{\{([A-Z_]+)\}\}", lambda match: values.get(match[1], match[0]), prompt)
        spec = AgentRunSpecV1.create(
            run_id=f"{project_id}/report/{uuid4().hex}",
            correlation={"project_id": project_id, "scenario": project.project_type.value,
                         "task_kind": "report", "labels": {
                             "report_environment_id": environment.id,
                             "report_external_id": environment.external_id,
                             "report_reproduction": "allowed" if allow_reproduction else "disabled",
                         }},
            worker_profile=worker_profile, llm_model_id=model_id,
            runtime=runtime, prompt={"text": prompt},
            result_tools=results, live_tools=live,
            execution={"timeout_seconds": 3600, "idle_timeout_seconds": 600,
                       "retry": {"max_attempts": 1}, "browser_access": "none",
                       "agent_budget": {"max_seconds": 3000, "max_turns": 120}},
        )
        with coordinator.database.transaction() as conn:
            run = freeze_run(conn, get_project(conn, project_id), RunDraft(
                spec=spec, context={"report_profile": profile.model_dump(mode="json")},
            ))
        # The durable pending row makes the reaper retain the workspace.
        try:
            remote = _remote_report(coordinator, run)
        except Exception:
            # Fence an ambiguous delayed create, including after a disconnect.
            with coordinator.database.transaction() as conn:
                request_cancel(conn, run)
            raise
        _observe_report(coordinator, run, remote)
        return run.run_id


def request_cancel(conn, run):
    conn.execute(update(project_runs).where(
        project_scope(conn, project_runs.c.project_id), project_runs.c.run_id == run.run_id,
    ).values(context_json={**run.context, "cancel_requested": True}))


def project_run(coordinator, owner, run_id, *, report, message):
    """Another Run of the same project: a report or an investigation Run."""
    with coordinator.database.connection() as conn:
        other = get_run(conn, run_id)
    if other.project_id != owner.project_id or (other.task_kind == "report") is not report:
        raise RunConflict(message)
    return other


def read_material(coordinator, invocation):
    with coordinator.database.connection() as conn:
        run = get_run(conn, invocation.run_id)
        get_project(conn, run.project_id)
        if (run.task_kind != "report" or run.status not in PENDING_STATUSES - {"result_committing"}
                or invocation.correlation != run.spec.correlation
                or run.context.get("cancel_requested")):
            raise RunConflict("report material call is no longer authorized")
        tool = next((t for t in run.spec.live_tools if t.name == invocation.tool_name), None)
        if tool is None:
            raise RunConflict("report material call is no longer authorized")
        jsonschema.Draft202012Validator(tool.input_schema, registry=Registry()).validate(invocation.arguments)
    remote = coordinator.client.get_run(run.run_id)
    if remote.status.value not in {"running", "waiting_approval"} or not remote.attempts or remote.attempts[-1].attempt != invocation.attempt:
        raise RunConflict("report attempt is no longer active")
    args = invocation.arguments
    redact = run.context.get("report_profile", {}).get("redact_evidence", False)
    if invocation.tool_name in {"save_report_draft", "save_report_artifact"}:
        with coordinator.locks.for_project(run.project_id):
            with coordinator.database.connection() as conn:
                current = get_run(conn, run.run_id)
                if current.status not in PENDING_STATUSES - {"result_committing"} or current.context.get("cancel_requested"):
                    raise RunConflict("report draft call is no longer authorized")
            if invocation.tool_name == "save_report_artifact":
                if "path" in args:
                    content = coordinator.client.read_report_artifact(run.run_id, invocation.attempt, args["path"])
                    source = f"{run.run_id}: {args['path']}"
                elif "source_run_id" in args:
                    previous = project_run(coordinator, run, args["source_run_id"], report=True,
                                           message="attachment does not belong to this project report history")
                    item, content = artifacts.read_artifact(run.project_id, previous.run_id, args["name"], namespace=coordinator.database.namespace)
                    source = f"{previous.run_id}: {item['source']}"
                else:
                    content = base64.b64decode(args["content"], validate=True) if args.get("encoding") == "base64" else args["content"].encode("utf-8")
                    source = args.get("source", "")
                item = artifacts.save_artifact(run.project_id, run.run_id, args["name"], content, source=source,
                                               submissions=args.get("submissions", []),
                                               poc=args.get("poc", False),
                                               namespace=coordinator.database.namespace)
                return {"saved": True, **item}
            draft = storage.save_report_draft(run.project_id, run.run_id, args["section"], args["order"], args["markdown"],
                                             call_id=invocation.tool_call_id, attempt=invocation.attempt, namespace=coordinator.database.namespace)
        return {"saved": True, "draft_revision": draft["revision"], "chars": len(draft["markdown"]),
                "sections": [{"id": s["id"], "order": s["order"]} for s in draft["sections"]],
                **draft_readiness(run, draft, namespace=coordinator.database.namespace)}
    if invocation.tool_name == "get_report_draft":
        owner_run_id = args.get("run_id", run.run_id)
        if owner_run_id != run.run_id:
            project_run(coordinator, run, owner_run_id, report=True,
                        message="draft does not belong to this project report history")
        draft = storage.load_report_draft(run.project_id, owner_run_id, namespace=coordinator.database.namespace)
        if draft is None:
            return {"draft_revision": None, "content": "", "next_offset": None}
        return {"draft_revision": draft["revision"], **paged(draft["markdown"], args),
                **(draft_readiness(run, draft, namespace=coordinator.database.namespace) if owner_run_id == run.run_id else {})}
    if invocation.tool_name == "report_trajectory":
        original = project_run(coordinator, run, args["run_id"], report=False,
                               message="trajectory does not belong to this project investigation")
        events = coordinator.client.get_events(original.run_id, since=args.get("after_seq", 0), limit=20)
        return {**paged(agent_report.encode(events, redact=redact), args),
                "next_after_seq": events[-1].get("id", events[-1]["seq"]) if len(events) == 20 else None,
                "source": "persisted_trajectory", "original_files_may_be_missing": True}
    with coordinator.database.connection() as conn:
        if args["source"] == "RUNS":
            query = args.get("argument", "").casefold()
            body = agent_report.encode([{
                "run_id": r.run_id, "task_kind": r.task_kind, "step": r.work_ref,
                "status": r.status, "environment_id": r.environment_id,
                "files_root": f"/tmp/agent-dispatcher/runs/{r.run_id}",
            } for r in list_runs(conn, run.project_id)
                if not query or query in r.run_id.casefold() or query in (r.work_ref or "").casefold()])
        else:
            body = agent_report.read_material(conn, run.project_id, args["source"], args.get("argument", ""), redact=redact)
    return paged(body, args)


def paged(body, args):
    return agent_report.page(body, args.get("offset", 0), args.get("limit", 12000))


def _saved_submission(run, result, namespace):
    """Read the immutable publication without consulting a mutable draft directory."""
    revision = run.run_id.rsplit("/", 1)[-1]
    saved = storage.load_report_revision(run.project_id, revision, namespace=namespace)
    if saved is None:
        return None
    # Older publications did not store a submission digest. When the original
    # result contains the document, it must still match the archived bytes.
    digest = saved.get("submission_sha256")
    if (
        (digest is not None and digest != canonical_sha256(result))
        or ("markdown" in result.arguments and result.arguments["markdown"] != saved["markdown"])
    ):
        raise storage.CorruptReport("report revision belongs to a different submission")
    return saved


def result_markdown(run, result, *, namespace="default"):
    if getattr(run, "status", None) == "succeeded":
        saved = _saved_submission(run, result, namespace)
        if saved is not None:
            return saved["markdown"]
    if "draft_revision" in result.arguments:
        draft = storage.load_report_draft(run.project_id, run.run_id, revision=result.arguments["draft_revision"], namespace=namespace)
        if not draft:
            raise ValueError("report draft does not exist")
        return draft["markdown"]
    return result.arguments["markdown"]


def validate_result(run, result, *, namespace="default"):
    if result.tool_name != "submit_report":
        raise ValueError("report requires submit_report")
    jsonschema.Draft202012Validator(run.spec.result_tools[0].input_schema, registry=Registry()).validate(result.arguments)
    profile = ReportProfile.model_validate(run.context["report_profile"])
    markdown = agent_report.validate_report(result_markdown(run, result, namespace=namespace), profile)
    if profile.format == "src" and profile.require_poc:
        files = artifacts.list_artifacts(run.project_id, run.run_id, namespace=namespace)
        covered = {number for item in files if item.get("poc") for number in item.get("submissions", [])}
        missing = [str(section["number"]) for section in report_sections(markdown)
                   if section["number"] is not None and section["number"] not in covered]
        if missing:
            raise ValueError("SRC submissions missing archived PoC files: " + ", ".join(missing)
                             + "; archive their PoCs with poc=true and submissions, or move incomplete issues to 待补材料")
    return markdown


def draft_readiness(run, draft, *, namespace="default"):
    """Give the running Agent the same delivery checks before terminal submission."""
    result = ResultSubmission(tool_name="submit_report", arguments={"draft_revision": draft["revision"]})
    try:
        validate_result(run, result, namespace=namespace)
    except ValueError as exc:
        return {"ready": False, "validation_error": str(exc)}
    return {"ready": True, "validation_error": None}


def commit_report(database, run):
    from cyber_agent.scenarios.investigation import traffic_evidence
    from cyber_agent.scenarios.investigation.completion_summary import (
        _is_missing_schema_error,
        build_completion_summary,
    )

    profile = ReportProfile.model_validate(run.context["report_profile"])
    revision = run.run_id.rsplit("/", 1)[-1]
    saved = _saved_submission(run, run.result, database.namespace)
    if saved is not None:
        # A callback retry must not consult current evidence, counts or outcome.
        # The storage layer verifies the existing files and repairs the pointer
        # only if this publication was interrupted.
        return storage.save_report(
            run.project_id,
            saved["markdown"],
            run.spec.llm_model_id,
            namespace=database.namespace,
            profile=profile.model_dump(mode="json"),
            generation_id=revision,
            outcome_version=saved.get("outcome_version"),
            completion_summary=saved.get("completion_summary"),
            submission_sha256=saved.get("submission_sha256"),
        )

    markdown = validate_result(run, run.result, namespace=database.namespace)
    artifact_files = []
    for item in artifacts.list_artifacts(
        run.project_id, run.run_id, namespace=database.namespace
    ):
        meta, content = artifacts.read_artifact(
            run.project_id, run.run_id, item["name"], namespace=database.namespace
        )
        artifact_files.append((meta, content))

    # A concurrent review must not give one publication the summary of version
    # N and the version number of N+1. Ordinary connections use READ COMMITTED.
    with database.snapshot() as conn:
        # An empty index is legitimate. Failed reads must leave the previous
        # revision published and let the normal result recovery retry the save.
        traffic_files = list(traffic_evidence.export_files(conn, run.project_id))
        completion_summary = build_completion_summary(conn, get_project(conn, run.project_id))
        try:
            outcome_version = conn.execute(
                select(func.max(investigation_project_outcomes.c.version)).where(
                    investigation_project_outcomes.c.project_id == run.project_id
                )
            ).scalar_one_or_none()
        except (OperationalError, ProgrammingError) as exc:
            if not _is_missing_schema_error(exc):
                raise
            outcome_version = None

    return storage.save_report(
        run.project_id,
        markdown,
        run.spec.llm_model_id,
        namespace=database.namespace,
        profile=profile.model_dump(mode="json"),
        generation_id=revision,
        outcome_version=outcome_version,
        completion_summary=completion_summary,
        submission_sha256=canonical_sha256(run.result),
        artifact_files=artifact_files,
        traffic_files=traffic_files,
    )


class ReportRunKind:
    """Report Runs: a durable report file, not scenario business rows, is the result."""

    task_kind = "report"

    def __init__(self, database):
        self.database = database

    def accepts_result(self, conn, project, run):
        # Reports run beside a paused or terminal project; only cancellation fences them.
        return not run.context.get("cancel_requested")

    def recovers_result(self, conn, project, run):
        return True

    def validate_result(self, conn, project, run, result):
        try:
            validate_result(run, result, namespace=self.database.namespace)
        except ValueError as exc:
            raise ResultRejected(str(exc)) from exc

    def commit_external_result(self, project, run):
        commit_report(self.database, run)

    def accept_result(self, conn, project, run):
        """No business rows: Run success alone records the accepted report."""

    def invoke_live_tool(self, coordinator, invocation):
        return read_material(coordinator, invocation)

    def sync_run(self, coordinator, run, *, environment_action=None):
        sync_report(coordinator, run.run_id, environment_action=environment_action, run=run)


def sync_report(coordinator, run_id, *, environment_action=None, run=None):
    """The one path that creates, cancels and observes a report's Dispatcher Run.

    The coordinator tick reaches every pending report and every terminal report
    still lacking an environment handle. Any project cleanup action cancels a
    pending report; the report itself always retains the shared workspace.
    `run` is the caller's current read, when it has one.
    """
    if run is None:
        with coordinator.database.connection() as conn:
            run = get_run(conn, run_id)
    if environment_action is not None and run.status not in TERMINAL_STATUSES:
        cancel_report(coordinator, run_id)
        return
    remote = _remote_report(coordinator, run)
    if remote is not None:
        _observe_report(coordinator, run, remote)


def _remote_report(coordinator, run):
    client = coordinator.client
    if run.status in TERMINAL_STATUSES:
        if run.environment_id:
            return None
        try:
            return client.get_run(run.run_id)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                return None
            raise
    if run.status == "result_committing":
        return None  # ResultService owns the durable submission.
    if run.context.get("cancel_requested"):
        return client.cancel_run(run.run_id, "report cancellation requested", environment_action="retain", spec=run.spec)
    return client.create_run(run.spec) if run.status == "queued" else client.get_run(run.run_id)


def _observe_report(coordinator, run, remote):
    with coordinator.locks.for_project(run.project_id), coordinator.database.transaction() as conn:
        observe_run(conn, get_run(conn, run.run_id, lock=True), remote)


def cancel_report(coordinator, run_id):
    with coordinator.database.connection() as conn:
        run = get_run(conn, run_id)
    if run.task_kind != "report":
        raise RunConflict("not a report Run")
    with coordinator.locks.for_project(run.project_id):
        with coordinator.database.transaction() as conn:
            current = get_run(conn, run_id, lock=True)
            if current.status in TERMINAL_STATUSES:
                return
            request_cancel(conn, current)
        sync_report(coordinator, run_id)

