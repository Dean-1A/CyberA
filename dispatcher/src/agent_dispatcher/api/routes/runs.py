from __future__ import annotations

from dispatcher_contracts import (
    CancelRunRequest,
    Capabilities,
    CreateRunRequest,
    GetRunsRequest,
    LlmCapacity,
    Run,
)
from fastapi import APIRouter, Depends, HTTPException, Query, Response

from agent_dispatcher.api.dependencies import ApiDependencies
from agent_dispatcher.config import DispatcherConfig
from agent_dispatcher.runs.admission import provides_browser_service
from agent_dispatcher.runs.event_window import (
    EventSearch,
    EventWindow,
    read_window,
    search_events,
)
from agent_dispatcher.runs.resume import ResumeCheckRequest, ResumeChecks, check_many
from agent_dispatcher.runs.service import RunService


def create_runs_router(
    config: DispatcherConfig,
    service: RunService,
    dependencies: ApiDependencies,
) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/llm/capacity", response_model=LlmCapacity)
    def llm_capacity(client: str = Depends(dependencies.client_id)) -> LlmCapacity:
        from agent_dispatcher.llm.capacity import capacity

        return capacity(service.pool, client)

    @router.get("/v1/capabilities", response_model=Capabilities)
    def capabilities(
        _client: str = Depends(dependencies.client_id),
    ) -> Capabilities:
        return Capabilities(
            service_version="0.1.0",
            runtime_profiles=sorted(config.runtime_profiles),
            worker_profiles=sorted(config.worker_profiles),
            approval_profiles=sorted(config.approval_profiles),
            live_tools_worker_profiles=sorted(config.worker_profiles)
            if config.runtime_public_url
            else [],
            agent_budget_worker_profiles=sorted(config.worker_profiles),
            approval_worker_profiles=sorted(
                name
                for name, profile in config.worker_profiles.items()
                if profile.approval_supported
            ),
            browser_service_runtime_profiles=sorted(
                name
                for name, profile in config.runtime_profiles.items()
                if provides_browser_service(profile)
            ),
        )

    @router.post("/v1/runs", response_model=Run)
    def create_run(
        body: CreateRunRequest,
        response: Response,
        client: str = Depends(dependencies.client_id),
    ) -> Run:
        run, created = service.create(body.spec, client_id=client)
        response.status_code = 201 if created else 200
        return run

    @router.post("/v1/runs/resume-check", response_model=ResumeChecks)
    def resume_check(
        body: ResumeCheckRequest,
        response: Response,
        client: str = Depends(dependencies.client_id),
    ) -> ResumeChecks:
        response.headers["Cache-Control"] = "no-store"
        return check_many(service, dependencies.require_runtime(), body.run_ids, client)

    @router.post("/v1/runs/event-window")
    def read_work_events(body: EventWindow, client: str = Depends(dependencies.client_id)):
        with service.database.connection() as conn:
            return read_window(conn, config.namespace, client, body)

    @router.post("/v1/runs/event-search")
    def search_work_events(body: EventSearch, client: str = Depends(dependencies.client_id)):
        with service.database.connection() as conn:
            return search_events(conn, config.namespace, client, body)

    @router.post("/v1/runs/query", response_model=list[Run])
    def get_runs(
        body: GetRunsRequest,
        client: str = Depends(dependencies.client_id),
    ) -> list[Run]:
        return service.get_many(body.run_ids, client_id=client)

    @router.post("/v1/runs/{run_id:path}/cancel", response_model=Run)
    def cancel_run(
        run_id: str,
        body: CancelRunRequest,
        client: str = Depends(dependencies.client_id),
    ) -> Run:
        return service.cancel(
            run_id,
            client,
            body.reason,
            body.environment_action,
            spec=body.spec,
            expected_attempt=body.expected_attempt,
        )

    @router.get("/v1/runs/{run_id:path}/report-artifact")
    def read_report_artifact(
        run_id: str,
        path: str = Query(min_length=1, max_length=4096),
        attempt: int = Query(ge=1),
        client: str = Depends(dependencies.client_id),
    ) -> Response:
        def binding():
            run = service.get(run_id, client_id=client)
            if (run.correlation.task_kind != "report" or run.status.value not in {"running", "waiting_approval"}
                    or not run.attempts or run.attempts[-1].attempt != attempt
                    or not run.attempts[-1].environment_id):
                raise HTTPException(409, "Report attempt is no longer active")
            return run.attempts[-1].environment_id

        environment_id = binding()
        runtime = dependencies.require_runtime()
        try:
            environment = runtime.handle(environment_id, client)
            content = runtime.read_work_artifact(environment, run_id, attempt, path)
        except (ValueError, NotImplementedError) as exc:
            raise HTTPException(422, str(exc)) from None
        except LookupError:
            raise HTTPException(409, "Report environment no longer exists") from None
        if binding() != environment_id:
            raise HTTPException(409, "Report execution environment changed")
        return Response(content, media_type="application/octet-stream", headers={"Cache-Control": "no-store"})

    @router.get("/v1/runs/{run_id:path}/events")
    def get_events(
        run_id: str,
        client: str = Depends(dependencies.client_id),
        since: int = Query(default=0, ge=0),
        limit: int = Query(default=2000, ge=1, le=2000),
    ) -> dict:
        return {"events": service.events(run_id, client, since, limit)}

    @router.get("/v1/runs/{run_id:path}", response_model=Run)
    def get_run(
        run_id: str,
        client: str = Depends(dependencies.client_id),
    ) -> Run:
        return service.get(run_id, client_id=client)

    return router
