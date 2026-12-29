import json
from contextlib import contextmanager, nullcontext
from datetime import datetime, timedelta
from types import SimpleNamespace as NS

import httpx
import pytest

from cyber_agent.core.projects.models import CAPABILITIES, ProjectStatus, ProjectType
from cyber_agent.core.runs.repository import RunConflict
from cyber_agent.scenarios.investigation import model_recovery as recovery
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.scenario import InvestigationScenario

NOW = datetime(2026, 11, 3, 12)


class FakeProject(NS):
    @property
    def capabilities(self):
        return CAPABILITIES[self.project_type]


def run(identity="r1", *, kind="execute", work="i001", code="model_unknown", detail=None, status="failed", at=NOW):
    return NS(
        run_id=identity, task_kind=kind, work_ref=work, status=status,
        error_detail=detail or json.dumps({"kind": "unknown", "source": "model_request", "http_status": 200, "message": "terminated"}),
        context={"goal_id": "g001", "segment": 0, "dispatcher_error_code": code},
        environment_id="env1", event_count=1, created_at=at,
        spec=NS(llm_model_id="model1", resume_session_from=None),
    )


@pytest.mark.parametrize("code,detail,allowed", [
    ("model_unknown", {"kind": "unknown", "source": "model_request", "message": "terminated"}, True),
    ("model_unknown", {"kind": "unknown", "source": "model_request", "message": "Connection error."}, True),
    # Kind-level whitelist: gateway 4xx without auth/quota semantics is still
    # transport-unknown; the bounded recovery budget caps the cost of retrying it.
    ("model_unknown", {"kind": "unknown", "source": "model_request", "message": "invalid arguments"}, True),
    # New probe catch-all shape: transport failure without an HTTP status.
    ("model_unknown", {"kind": "unknown", "source": "healthcheck", "message": "RemoteDisconnected: Remote end closed connection without response"}, True),
    ("model_transient_error", {"kind": "transient_error", "source": "healthcheck", "http_status": 429}, True),
    ("model_transient_error", {"kind": "transient_error", "source": "model_request", "http_status": 503}, True),
    ("model_unknown", {"kind": "unknown", "source": "tool", "message": "terminated"}, False),
    ("model_quota_exhausted", {"kind": "quota_exhausted", "source": "model_request", "http_status": 402}, False),
    ("model_access_or_auth_error", {"kind": "access_or_auth_error", "source": "model_request", "http_status": 401}, False),
])
def test_only_explicit_transient_model_faults(code, detail, allowed):
    assert recovery.recoverable_model_failure(run(code=code, detail=json.dumps(detail))) is allowed


@pytest.mark.parametrize("detail", [
    None,
    "",
    "some other worker failure",
    'Traceback (most recent call last):\n  File "<string>", line 53, in main\n'
    "urllib.error.URLError: <urlopen error Tunnel connection failed: 407 Proxy Authentication Required>\n",
])
def test_unclassified_probe_failures_stay_closed(detail):
    # A silently killed probe arrives as model_unknown (source healthcheck), not here.
    item = run(code="worker_unhealthy", detail="placeholder")
    item.error_detail = detail
    assert not recovery.recoverable_model_failure(item)


@pytest.mark.parametrize("detail", [
    "pool session environment changed; refusing a new session",
    "finish_intent requires this Intent's persisted Facts",
    "agent exited without a Result Tool call",
    "worker_unhealthy",
])
def test_runtime_and_business_errors_never_recover(detail):
    assert not recovery.recoverable_model_failure(run(code="executor_error", detail=detail))


@pytest.fixture
def frontier(monkeypatch):
    project = FakeProject(id="p1", project_type=ProjectType.DAST, status=ProjectStatus.FAILED)
    state = {"phase": "solving", "active_goal_id": "g001"}
    rows = [run(), run("r2", work="i002"), run("reason", kind="decide", work="decide")]
    monkeypatch.setattr(repo, "scope", lambda *a: (project, state))
    monkeypatch.setattr(repo, "rows", lambda *a: [
        {"id": "i001", "concluded_at": None, "execution_json": {}},
        {"id": "i002", "concluded_at": None, "execution_json": {}},
    ])
    monkeypatch.setattr(recovery, "list_runs", lambda *a, **kw: rows)
    return project, rows


def test_frontier_checks_multiple_slots_and_keeps_history(frontier):
    project, rows = frontier
    before = [vars(r).copy() for r in rows]
    _, selected = recovery.recovery_frontier(None, project)
    assert [r.run_id for r in selected] == ["r1", "r2", "reason"]
    assert [vars(r) for r in rows] == before


@pytest.mark.parametrize("status", list(ProjectStatus))
def test_failed_is_only_recoverable_project_state(frontier, status):
    project, _ = frontier
    project.status = status
    if status is ProjectStatus.FAILED:
        recovery.recovery_frontier(None, project)
    else:
        with pytest.raises(RunConflict):
            recovery.recovery_frontier(None, project)


def test_a_scene_without_model_recovery_reruns_instead_of_recovering(frontier, monkeypatch):
    # A scene that destroys a failed workspace has nothing left to resume.
    project, _ = frontier
    monkeypatch.setitem(CAPABILITIES, project.project_type, tuple(
        c for c in CAPABILITIES[project.project_type] if c != "model_recovery"
    ))
    with pytest.raises(RunConflict, match="model recovery"):
        recovery.recovery_frontier(None, project)


def test_reject_unfailed_project_pending_and_business_sibling(frontier):
    project, rows = frontier
    project.status = ProjectStatus.ACTIVE
    with pytest.raises(RunConflict, match="only failed Projects"):
        recovery.recovery_frontier(None, project)
    project.status = ProjectStatus.FAILED
    rows.append(run("report", kind="report", status="running"))
    with pytest.raises(RunConflict, match="cleanup"):
        recovery.recovery_frontier(None, project)
    rows.pop()
    rows[1].error_detail = "finish_intent requires this Intent's persisted Facts"
    with pytest.raises(RunConflict, match=r"non-recoverable failures: .*r2 \(model_unknown\)"):
        recovery.recovery_frontier(None, project)


@pytest.mark.parametrize("change", [
    {"recoverable": False, "reason": "environment_identity_mismatch"},
    {"environment_id": "different"}, {"session_id": None}, {"external_id": None},
])
def test_failed_preflight_is_closed(change):
    check = {"run_id": "r1", "recoverable": True, "session_id": "s1", "environment_id": "env1", "external_id": "container1"}
    check.update(change)
    with pytest.raises(RunConflict):
        recovery.validate_checks([run()], {"checks": [check]})


def test_incomplete_preflight_is_closed():
    with pytest.raises(RunConflict):
        recovery.validate_checks([run()], {"checks": []})


def test_budget_epoch_is_an_explicit_state_read():
    # Goals are sequential, so a single project-scoped instant replaces the
    # per-goal planning-event lookup the boundary used to be derived from.
    assert recovery.recovery_boundary({}) is None
    assert recovery.recovery_boundary({"recovery_boundary_at": NOW}) == NOW


def test_old_execute_failures_no_longer_exhaust_budget_but_new_ones_do():
    scenario = object.__new__(InvestigationScenario)
    scenario.config = NS(max_scenario_attempts=3)
    old = [run(f"r{i}") for i in range(5)]
    boundary = NOW + timedelta(seconds=1)
    eligible = recovery.budget_runs(old, boundary)
    assert eligible == []
    assert not scenario._draft_blocked(None, NS(id="p1"), "execute", old, budget_previous=eligible)
    fresh = [run(f"new{i}", at=boundary + timedelta(seconds=1)) for i in range(3)]
    assert len(recovery.budget_runs(old + fresh, boundary)) == 3


def test_recovery_decide_resumes_prior_session_without_reusing_run_id():
    scenario = object.__new__(InvestigationScenario)
    parent = run("p1/g001/decide/2.4", kind="decide", work="decide")
    state = {"frontier_revision": 3, "active_goal_id": "g001", "recovery_boundary_at": NOW}
    identity = scenario._draft_identity(NS(id="p1"), state, [parent], "decide", None, None)
    assert identity[-1] == parent.run_id
    assert identity[3] != parent.run_id


def test_client_batches_resume_checks():
    from cyber_agent.core.runs.client import DispatcherClient

    calls = []
    def handle(request):
        ids = json.loads(request.content)["run_ids"]
        calls.append(ids)
        assert request.url.path == "/v1/runs/resume-check"
        return httpx.Response(200, json={"checks": [{"run_id": r} for r in ids]})
    http = httpx.Client(base_url="http://dispatcher", transport=httpx.MockTransport(handle))
    client = DispatcherClient(NS(namespace="test"), client=http)
    ids = [f"r{i}" for i in range(201)]
    assert len(client.get_resume_checks(ids)["checks"]) == 201
    assert [len(batch) for batch in calls] == [100, 100, 1]
    http.close()


@pytest.fixture
def service(monkeypatch, frontier):
    project, rows = frontier
    in_transaction = False
    events = []
    boundaries = []

    @contextmanager
    def transaction():
        nonlocal in_transaction
        assert not in_transaction
        in_transaction = True
        try:
            yield None
        finally:
            in_transaction = False

    def get_project(*args, **kwargs):
        return project

    def check(ids):
        assert not in_transaction
        return {"checks": [{"run_id": r.run_id, "recoverable": True, "environment_id": r.environment_id, "external_id": "container1", "session_id": "session1"} for r in rows]}

    def set_status(conn, identity, status):
        project.status = status

    monkeypatch.setattr(recovery, "get_project", get_project)
    monkeypatch.setattr("cyber_agent.core.projects.repository.set_status", set_status)
    monkeypatch.setattr(repo, "advance_frontier", lambda *args, **kw: events.append(kw))
    monkeypatch.setattr(repo, "mark_recovery_boundary", lambda *args: boundaries.append(args))
    original_scope = repo.scope
    monkeypatch.setattr(repo, "scope", lambda *args: (project, {**original_scope(*args)[1], "frontier_revision": 10}))
    scene = NS(admission_status=lambda *a: ProjectStatus.INITIALIZING, configured_timeout=lambda conn: 100, binding=NS(timed_out=lambda *a: False))
    service = NS(
        database=NS(transaction=transaction),
        locks=NS(for_project=lambda identity: nullcontext()),
        scenarios=NS(get=lambda kind: scene),
        coordinator=NS(client=NS(get_resume_checks=check)),
        detail=lambda identity: {"project": project},
    )
    return service, project, rows, events, boundaries


def test_explicit_recovery_queues_once_and_preserves_all_run_terminals(service):
    app, project, rows, events, boundaries = service
    statuses = [r.status for r in rows]
    result = recovery.recover_project(app, project.id)
    assert result.status is ProjectStatus.WAITING
    assert [r.status for r in rows] == statuses
    assert events == [{"delay": 0, "source_kind": "model_recovery", "source_id": "g001"}]
    assert [call[1] for call in boundaries] == [project.id]
    with pytest.raises(RunConflict):
        recovery.recover_project(app, project.id)
    assert len(events) == 1
    assert len(boundaries) == 1


def test_runtime_verification_failure_does_not_reset_budget_or_queue(service):
    app, project, rows, events, boundaries = service
    app.coordinator.client.get_resume_checks = lambda ids: {"checks": []}
    with pytest.raises(RunConflict):
        recovery.recover_project(app, project.id)
    assert project.status is ProjectStatus.FAILED
    assert events == []
    assert boundaries == []


def test_project_change_between_checks_and_commit_fails_closed(service):
    app, project, rows, events, boundaries = service
    check = app.coordinator.client.get_resume_checks
    def race(ids):
        result = check(ids)
        rows[0].error_detail = "finish_intent requires this Intent's persisted Facts"
        return result
    app.coordinator.client.get_resume_checks = race
    with pytest.raises(RunConflict):
        recovery.recover_project(app, project.id)
    assert project.status is ProjectStatus.FAILED
    assert not events
    assert not boundaries


def test_exhausted_project_timeout_cannot_be_reset_by_recovery(service):
    app, project, _, events, boundaries = service
    app.scenarios.get(ProjectType.DAST).binding.timed_out = lambda *a: True
    with pytest.raises(RunConflict, match="timeout"):
        recovery.recover_project(app, project.id)
    assert not events
    assert not boundaries


def test_decide_failure_streak_resets_at_explicit_recovery(monkeypatch):
    from cyber_agent.scenarios.investigation.fgs import scheduler
    from tests.unit.scenarios.test_investigation_binding_hooks import schedule_fixture

    old = [run(f"d{i}", kind="decide", work="decide") for i in range(5)]
    for r in old:
        r.context["goal_id"] = "g1"
    fixture = schedule_fixture(monkeypatch, runs=old)
    monkeypatch.setattr(recovery, "recovery_boundary", lambda *a: NOW + timedelta(seconds=1))
    # Were the old streak counted, reconcile would fail before selecting any draft.
    drafts = scheduler.reconcile(fixture.scenario, object(), fixture.project, 3)
    assert drafts
