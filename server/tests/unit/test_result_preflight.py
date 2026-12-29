"""Result tools are judged before the Agent stops: preflight runs the durable
callback's checks and stores nothing."""

from contextlib import contextmanager, nullcontext
from types import SimpleNamespace as NS
from unittest.mock import Mock

import pytest
from dispatcher_contracts import (
    CallbackAck,
    CorrelationMetadata,
    ResultCallback,
    ResultPreflight,
    ResultSubmission,
    ResultToolSpec,
    canonical_sha256,
)
from fastapi import FastAPI
from fastapi.testclient import TestClient

from cyber_agent.api.errors import install_errors
from cyber_agent.api.routes.dispatcher_callbacks import create_callback_router
from cyber_agent.core.projects.models import ProjectStatus, ProjectType
from cyber_agent.core.runs import callbacks
from cyber_agent.core.runs.callbacks import ResultRejected, ResultService

SCHEMA = {
    "type": "object",
    "properties": {"summary": {"type": "string"}},
    "required": ["summary"],
    "additionalProperties": False,
}
CORRELATION = CorrelationMetadata(
    project_id="p1", scenario="dast", work_item_id="i1", task_kind="execute"
)


class Conn:
    def __init__(self):
        self.rollbacks = 0

    def rollback(self):
        self.rollbacks += 1


@pytest.fixture
def results(monkeypatch):
    run = NS(
        run_id="r1",
        project_id="p1",
        scenario=ProjectType.DAST,
        task_kind="execute",
        status="running",
        submission_id=None,
        payload_hash=None,
        spec=NS(
            correlation=CORRELATION,
            result_tools=[
                ResultToolSpec(name="finish_intent", input_schema=SCHEMA),
                ResultToolSpec(name="save_checkpoint", input_schema=SCHEMA),
            ],
        ),
    )
    project = NS(
        id="p1",
        status=ProjectStatus.ACTIVE,
        project_type=ProjectType.DAST,
        require_type=lambda kind: None,
    )
    scenario = NS(validate_result=Mock())
    conns, committed = [], []

    @contextmanager
    def connect():
        conn = Conn()
        conns.append(conn)
        yield conn

    monkeypatch.setattr(callbacks, "get_run", lambda conn, run_id: run)
    monkeypatch.setattr(callbacks, "get_project", lambda conn, project_id: project)
    monkeypatch.setattr(callbacks, "lock_run", lambda conn, run_id: (project, run))
    monkeypatch.setattr(
        callbacks,
        "record_committing",
        lambda conn, run, callback: committed.append(callback),
    )
    service = ResultService(
        NS(connection=connect, transaction=connect),
        NS(get=lambda kind: scenario),
        NS(for_project=lambda project_id: nullcontext()),
    )
    monkeypatch.setattr(service, "recover_run", lambda run_id: None)
    return NS(
        service=service,
        run=run,
        project=project,
        scenario=scenario,
        conns=conns,
        committed=committed,
    )


def preflight(service, tool, arguments):
    return service.preflight(
        ResultPreflight(
            run_id="r1",
            correlation=CORRELATION,
            attempt=1,
            result=ResultSubmission(tool_name=tool, arguments=arguments),
        )
    )


def callback(service, tool, arguments):
    result = ResultSubmission(tool_name=tool, arguments=arguments)
    return service.receive(
        ResultCallback(
            delivery_id="d1",
            run_id="r1",
            correlation=CORRELATION,
            attempt=1,
            submission_id="s1",
            payload_sha256=canonical_sha256(result),
            result=result,
        )
    )


def no_review(*args):
    raise ResultRejected("本任务还没有 Review。先用 record_audit_result 保存结论")


@pytest.mark.parametrize(
    "tool,arguments,validator,hint",
    [
        ("finish_intent", {"summary": "done"}, None, None),
        ("conclude_intent", {"summary": "done"}, None, "finish_intent, save_checkpoint"),
        ("finish_intent", {"summary": 3}, None, "at summary"),
        ("finish_intent", {"summary": "x"}, no_review, "record_audit_result"),
    ],
    ids=["passes", "not-a-result-tool", "schema", "business"],
)
def test_preflight_answers_like_the_callback_and_stores_nothing(
    results, tool, arguments, validator, hint
):
    results.scenario.validate_result.side_effect = validator
    early = preflight(results.service, tool, arguments)
    assert results.committed == []
    assert [conn.rollbacks for conn in results.conns] == [1]
    final = callback(results.service, tool, arguments)
    assert early == final
    assert len(results.committed) == int(final.accepted)
    if hint:
        assert not final.accepted and final.repairable and hint in final.message


def test_preflight_matches_an_already_recorded_submission(results):
    result = ResultSubmission(tool_name="finish_intent", arguments={"summary": "done"})
    results.run.submission_id = "s1"
    results.run.payload_hash = canonical_sha256(result)
    assert preflight(results.service, "finish_intent", {"summary": "done"}).accepted
    other = preflight(results.service, "finish_intent", {"summary": "other"})
    assert not other.accepted and not other.repairable
    results.scenario.validate_result.assert_not_called()


def test_preflight_refuses_inactive_projects_without_repair(results):
    results.project.status = ProjectStatus.FAILED
    ack = preflight(results.service, "finish_intent", {"summary": "done"})
    assert ack == CallbackAck(accepted=False, message="Project or Run is no longer active")


def test_preflight_route_uses_the_callback_prefix_and_auth():
    service = NS(
        receive=Mock(),
        preflight=Mock(
            return_value=CallbackAck(accepted=False, repairable=True, message="fix it")
        ),
    )
    app = FastAPI()
    install_errors(app)
    app.include_router(create_callback_router(service, "callback"))
    body = ResultPreflight(
        run_id="r1",
        correlation=CORRELATION,
        attempt=1,
        result=ResultSubmission(tool_name="finish_intent", arguments={}),
    ).model_dump(mode="json")
    with TestClient(app) as client:
        path = "/internal/dispatcher/result-preflight"
        denied = client.post(path, json=body, headers={"Authorization": "Bearer no"})
        assert denied.status_code == 401
        service.preflight.assert_not_called()
        ok = client.post(path, json=body, headers={"Authorization": "Bearer callback"})
    assert ok.status_code == 200
    assert ok.json() == {"accepted": False, "repairable": True, "message": "fix it"}
    service.receive.assert_not_called()
