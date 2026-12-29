"""Durable project report Runs and persisted report downloads."""

import re
from typing import Annotated, Any, Literal

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from cyber_agent.api.dependencies import services
from cyber_agent.core.projects.repository import get_project
from cyber_agent.core.runs.repository import RunConflict, get_run
from cyber_agent.persistence.scope import namespace
from cyber_agent.reports import artifacts, pi_report, storage
from cyber_agent.reports.agent_report import validate_markdown
from cyber_agent.reports.profiles import list_profiles, load_profile
from cyber_agent.scenarios.investigation.completion_summary import (
    build_completion_summary,
    build_evidence_card,
)

router = APIRouter(prefix="/api/projects/{project_id}", tags=["final-report"])
Services = Annotated[Any, Depends(services)]
MESSAGES = {
    400: "该模型或请求不受支持，请在「模型与额度」检查配置或换一个模型。",
    403: "当前服务无权使用这个模型，请在「模型与额度」检查授权。",
    404: "项目或模型不存在，或模型服务尚未更新，请刷新后重试。",
    409: "模型配置已变更，请刷新后重试。",
    422: "报告材料超过模型接口限制或配置不兼容，请选择更合适的模型。",
    429: "所选模型额度已占满，请稍后重试或选择其他模型。",
    503: "所选模型暂不可用，请在「模型与额度」检查密钥、绑定和可用额度。",
    504: "报告生成超时，请重试或选择其他模型。",
    502: "模型生成失败或输出不完整，请重试或选择其他模型；已收到的内容仅为草稿。",
}


class ReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    model_id: str = Field(min_length=1, max_length=128)
    profile_id: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9-]{0,63}$")
    allow_reproduction: bool = True


def requested_profile(body):
    try:
        return load_profile(body.profile_id) if body.profile_id else None
    except (ValueError, OSError):
        raise HTTPException(422, "报告规范不存在或配置无效，请检查配置后重试。") from None


def report_error(status):
    status = status if status in MESSAGES else 502
    return HTTPException(status, MESSAGES[status])


def authorize(container, project_id, *, write=False):
    """Check access and return the namespace that owns the project's report files.

    History reads (GETs routed by HistoryMiddleware) see only the owner's saved
    files, never this server's own; generating or cancelling stays owner-local.
    """
    try:
        storage.validate_project_id(project_id)
        with container.database.connection() as conn:
            owner = namespace(conn)
            if write and owner != container.database.namespace:
                raise HTTPException(403, "历史项目报告仅可读取。", headers={"Cache-Control": "no-store"})
            get_project(conn, project_id)
            return owner
    except (ValueError, LookupError):
        raise HTTPException(404, "项目不存在。", headers={"Cache-Control": "no-store"}) from None


@router.get("/report/profiles")
def report_profiles(project_id: str, container: Services):
    authorize(container, project_id)
    try:
        return {"profiles": [{"id": p.id, "name": p.name, "version": p.version,
                              "format": p.format} for p in list_profiles()]}
    except (ValueError, OSError):
        raise HTTPException(503, "报告规范配置无效，请联系管理员。") from None


def run_view(run, namespace="default"):
    from datetime import datetime, timezone
    finished = run.finished_at or datetime.now(timezone.utc)
    start = run.created_at.replace(tzinfo=timezone.utc)
    if run.status == "succeeded" and run.result:
        markdown = pi_report.result_markdown(run, run.result, namespace=namespace)
    else:
        draft = storage.load_report_draft(run.project_id, run.run_id, namespace=namespace)
        markdown = (draft or {}).get("markdown", "")
    message = None
    if run.status in {"failed", "yielded"}:
        code = run.context.get("dispatcher_error_code", "")
        detail = run.error_detail or ""
        message = "模型生成连接中断，报告未完成；已保存的草稿和材料可继续使用。" if code == "model_unknown" and "terminated" in detail.lower() else "报告任务未完成，已保存的草稿和材料仍保留，可查看执行过程后重试。"
    return {"id": run.run_id.rsplit("/", 1)[-1], "run_id": run.run_id,
            "status": run.status, "model_id": run.spec.llm_model_id,
            "profile_id": run.context.get("report_profile", {}).get("id"),
            "allow_reproduction": run.spec.correlation.labels.get("report_reproduction") == "allowed",
            "error_message": message,
            "elapsed": max(0, int((finished.replace(tzinfo=timezone.utc) - start).total_seconds())),
            "markdown": markdown}


@router.get("/report/runs/latest")
def latest_report_run(project_id: str, container: Services):
    from sqlalchemy import select

    from cyber_agent.persistence.tables import project_runs
    owner = authorize(container, project_id)
    with container.database.connection() as conn:
        run_id = conn.execute(select(project_runs.c.run_id).where(
            project_runs.c.project_id == project_id, project_runs.c.task_kind == "report",
        ).order_by(project_runs.c.created_at.desc()).limit(1)).scalar_one_or_none()
        if run_id is None:
            return Response(status_code=204, headers={"Cache-Control": "no-store"})
        return JSONResponse(run_view(get_run(conn, run_id), owner), headers={"Cache-Control": "no-store"})


@router.post("/report/runs")
def create_report_run(project_id: str, body: ReportRequest, container: Services):
    authorize(container, project_id, write=True)
    if container.coordinator is None:
        raise report_error(503)
    try:
        run_id = pi_report.start_report(container.coordinator, project_id, body.model_id, requested_profile(body), body.allow_reproduction)
        with container.database.connection() as conn:
            return run_view(get_run(conn, run_id), container.database.namespace)
    except RunConflict as exc:
        raise HTTPException(409, str(exc)) from None
    except httpx.HTTPStatusError as exc:
        raise report_error(exc.response.status_code) from None
    except httpx.TimeoutException:
        raise report_error(504) from None
    except (httpx.RequestError, ValueError, OSError):
        raise report_error(502) from None


def owned_report_run(container, project_id, generation_id):
    authorize(container, project_id, write=True)
    if not re.fullmatch(r"[a-f0-9]{32}", generation_id):
        raise report_error(404)
    with container.database.connection() as conn:
        try:
            return get_run(conn, f"{project_id}/report/{generation_id}")
        except LookupError:
            raise report_error(404) from None


@router.post("/report/runs/{generation_id}/cancel")
def stop_report_run(project_id: str, generation_id: str, container: Services):
    run = owned_report_run(container, project_id, generation_id)
    if container.coordinator is None:
        raise report_error(503)
    pi_report.cancel_report(container.coordinator, run.run_id)
    return {"cancel_requested": True}


@router.get("/report/final/saved")
def saved_report(project_id: str, container: Services):
    """The latest persisted report; 204 when none was generated yet."""
    owner = authorize(container, project_id)
    try:
        stored = storage.load_report(project_id, namespace=owner)
    except (storage.CorruptReport, OSError):
        raise HTTPException(500, "已保存报告无法读取，请联系管理员。", headers={"Cache-Control": "no-store"}) from None
    if stored is None:
        # 204 distinguishes absent reports from nonexistent/inaccessible projects.
        from fastapi import Response
        return Response(status_code=204, headers={"Cache-Control": "no-store"})
    try:
        validate_markdown(stored.get("markdown"))
    except ValueError:
        raise HTTPException(
            422, "已保存内容不是有效的完整报告，请重新生成；原始快照已保留。",
            headers={"Cache-Control": "no-store"},
        ) from None
    payload = dict(stored)
    if "completion_summary" in payload:
        payload["completion_summary_source"] = "report_snapshot"
    else:
        # Pre-snapshot reports cannot reconstruct the original counts. Label
        # current values explicitly instead of presenting them as historical.
        with container.database.snapshot() as conn:
            if hasattr(conn, "execute"):
                project = get_project(conn, project_id)
                if hasattr(project, "id") and hasattr(project, "status"):
                    payload["completion_summary"] = build_completion_summary(conn, project)
                    payload["completion_summary_source"] = "current_project"
    return JSONResponse(payload, headers={"Cache-Control": "no-store"})


@router.get("/report/evidence-card")
def report_evidence_card(
    project_id: str,
    container: Services,
    kind: Literal["finding", "fact"] = Query(...),
    ref_id: str = Query(..., alias="id", min_length=1, max_length=128),
):
    """Offline, read-only evidence card for a Finding or Fact cited in a report."""
    authorize(container, project_id, write=False)
    try:
        with container.database.snapshot() as conn:
            card = build_evidence_card(conn, project_id, kind=kind, ref_id=ref_id)
    except LookupError:
        raise HTTPException(
            404,
            "证据来源不存在或不属于该项目。",
            headers={"Cache-Control": "no-store"},
        ) from None
    except ValueError as exc:
        raise HTTPException(
            422,
            str(exc),
            headers={"Cache-Control": "no-store"},
        ) from None
    return JSONResponse(card, headers={"Cache-Control": "no-store"})


@router.get("/report/final/bundle")
def download_report_bundle(project_id: str, container: Services, revision: str | None = None):
    """Pin the export to the revision on screen, including pre-manifest reports."""
    owner = authorize(container, project_id)
    if revision is not None and not re.fullmatch(r"[a-f0-9]{32}", revision):
        raise HTTPException(404, "指定的历史报告版本不存在。", headers={"Cache-Control": "no-store"})
    try:
        saved = (
            storage.load_report_revision(project_id, revision, namespace=owner)
            if revision is not None
            else storage.load_report(project_id, namespace=owner)
        )
        if saved is None:
            raise HTTPException(404, "指定的报告版本不存在。", headers={"Cache-Control": "no-store"})
        validate_markdown(saved["markdown"])
        content = artifacts.export_saved_bundle(project_id, saved, namespace=owner)
    except artifacts.RedactionLeakageError:
        raise HTTPException(
            409,
            "外部交付脱敏校验未通过，为防止敏感凭证泄露已中止导出。",
            headers={"Cache-Control": "no-store"},
        ) from None
    except storage.ManifestIntegrityError:
        raise HTTPException(
            409,
            "历史报告清单完整性校验失败，禁止回退到动态拼装。",
            headers={"Cache-Control": "no-store"},
        ) from None
    except (OSError, ValueError, KeyError, TypeError):
        raise HTTPException(500, "报告或附件无法读取，请检查归档文件。", headers={"Cache-Control": "no-store"}) from None
    return Response(content, media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="{project_id}-report-poc.zip"',
        "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
    })


@router.get("/report/revisions/{revision}/bundle")
def download_frozen_report_bundle(
    project_id: str,
    revision: str,
    container: Services,
    delivery_mode: Literal["external_delivery", "internal_audit"] = Query("external_delivery"),
):
    """Download an immutable, SHA-256-verified historical report bundle (no live fallback)."""
    owner = authorize(container, project_id)
    if not re.fullmatch(r"[a-f0-9]{32}", revision):
        raise HTTPException(
            404,
            "指定的历史报告版本不存在。",
            headers={"Cache-Control": "no-store"},
        )
    try:
        content = artifacts.export_frozen_bundle(
            project_id,
            revision=revision,
            delivery_mode=delivery_mode,
            namespace=owner,
        )
    except FileNotFoundError:
        raise HTTPException(
            404,
            "指定的历史报告版本不存在。",
            headers={"Cache-Control": "no-store"},
        ) from None
    except artifacts.RedactionLeakageError:
        raise HTTPException(
            409,
            "外部交付脱敏校验未通过，为防止敏感凭证泄露已中止导出。",
            headers={"Cache-Control": "no-store"},
        ) from None
    except storage.ManifestIntegrityError:
        raise HTTPException(
            409,
            "历史报告清单完整性校验失败，禁止回退到动态拼装。",
            headers={"Cache-Control": "no-store"},
        ) from None
    except (OSError, ValueError):
        raise HTTPException(
            500,
            "历史报告打包读取失败，请联系管理员。",
            headers={"Cache-Control": "no-store"},
        ) from None
    suffix = "audit" if delivery_mode == "internal_audit" else "external"
    return Response(content, media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="{project_id}-{revision}-{suffix}.zip"',
        "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
    })
