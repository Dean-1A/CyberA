from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest
from dispatcher_contracts import (
    AgentRunSpecV1,
    ResultCallback,
    ResultSubmission,
    Run,
    RunAttempt,
    RunStatus,
    canonical_sha256,
)
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import delete, select, update

from cyber_agent.api.errors import install_errors
from cyber_agent.api.routes.dispatcher_callbacks import create_callback_router
from cyber_agent.core.projects.models import (
    Project,
    ProjectStatus,
    ProjectType,
    new_project_id,
)
from cyber_agent.core.projects.repository import (
    get_project,
    insert_project,
    set_status,
    set_title,
)
from cyber_agent.core.runs.callbacks import ResultRejected
from cyber_agent.core.runs.client import DispatcherServerConfig
from cyber_agent.core.runs.coordinator import RunCoordinator
from cyber_agent.core.runs.models import RunDraft
from cyber_agent.core.runs.repository import (
    RunConflict,
    freeze_run,
    get_run,
    list_run_states,
    list_runs,
)
from cyber_agent.core.scenarios import ScenarioRegistry
from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.tables import model_settings, project_runs, projects


class Scenario:
    def __init__(self, kind):
        self.project_type = kind
        self.external = set()
        self.reject = False
        self.fail_external = False
        self.fail_commit = False
        self.repeat = False
        self.released = []

    def advance_project(self, project):
        pass

    def admission_status(self, conn, project):
        return ProjectStatus.ACTIVE

    def held_run_ids(self, conn, project):
        return set()

    def run_is_active(self, conn, project, run):
        return True

    def reconcile(self, conn, project, capacity, *, admit=None):
        existing = list_runs(conn, project.id)
        if capacity == 0 or (existing and not self.repeat):
            return []
        spec = AgentRunSpecV1.create(
            run_id=f"{project.id}/test/{len(existing)}",
            correlation={
                "project_id": project.id,
                "scenario": project.project_type.value,
                "task_kind": "test",
            },
            worker_profile="test-worker",
            llm_model_id="model-a",
            runtime={
                "kind": "docker",
                "profile": "test-code",
                "environment_key": project.id,
            },
            prompt=f"Immutable source view: {project.title}",
            result_tools=[
                {
                    "name": "submit",
                    "input_schema": {
                        "type": "object",
                        "properties": {"title": {"type": "string"}},
                        "required": ["title"],
                        "additionalProperties": False,
                    },
                }
            ],
        )
        return [
            RunDraft(
                spec=spec,
                work_ref="test",
                context={"work_item_ids": [len(existing) + 1]},
            )
        ]

    def validate_result(self, conn, project, run, result):
        if self.reject:
            raise ResultRejected("business references are invalid")

    def commit_external_result(self, project, run):
        self.external.add((project.id, run.payload_hash))
        if self.fail_external:
            raise RuntimeError("crashed after external MERGE")

    def accept_result(self, conn, project, run):
        set_title(conn, project.id, run.result.arguments["title"])
        if self.fail_commit:
            raise RuntimeError("relational write failed")

    def release_run(self, conn, project, run):
        self.released.append(run.run_id)

    def pause_project(self, conn, project):
        pass

    def delete_project(self, conn, project):
        pass


class Client:
    def __init__(self, db):
        self.db = db
        self.runs = {}
        self.specs = []
        self.cancelled = []
        self.environments = {}
        self.on_create = None

    def no_transaction(self):
        assert self.db._engine.pool.checkedout() == 0, (
            "network operation held a DB connection"
        )

    def get_llm_capacity(self):
        from tests.llm_capacity_support import capacity_snapshot

        self.no_transaction()
        return capacity_snapshot()

    def get_run(self, run_id):
        self.no_transaction()
        if run_id not in self.runs:
            response = httpx.Response(
                404, request=httpx.Request("GET", "http://dispatcher.test/runs")
            )
            raise httpx.HTTPStatusError(
                "missing", request=response.request, response=response
            )
        return self.runs[run_id].model_copy(deep=True)

    def get_runs(self, run_ids):
        self.no_transaction()
        return [
            self.runs[run_id].model_copy(deep=True)
            for run_id in run_ids
            if run_id in self.runs
        ]

    def create_run(self, spec):
        self.no_transaction()
        self.specs.append(spec.model_dump(mode="json"))
        now = utc_now()
        remote = Run(
            id=spec.run_id,
            client_id="cyber-agent",
            status="queued",
            spec_sha256=canonical_sha256(spec),
            correlation=spec.correlation,
            created_at=now,
            updated_at=now,
        )
        self.runs[remote.id] = remote
        if self.on_create:
            self.on_create(remote)
        return remote.model_copy(deep=True)

    def enqueue_control(self, run_id, kind, message, *, expected_attempt=None):
        self.no_transaction()
        self.controls = getattr(self, "controls", [])
        self.controls.append((run_id, kind, message, expected_attempt))
        return {"id": "ctl1", "kind": kind, "message": message}

    def cancel_run(self, run_id, reason, *, environment_action, spec=None):
        self.no_transaction()
        self.cancelled.append((run_id, environment_action))
        if run_id not in self.runs:
            assert spec is not None and spec.run_id == run_id
            self.runs[run_id] = Run(
                id=run_id,
                client_id="cyber-agent",
                status="cancelled",
                spec_sha256=canonical_sha256(spec),
                correlation=spec.correlation,
                created_at=utc_now(),
                updated_at=utc_now(),
            )
        self.runs[run_id] = self.runs[run_id].model_copy(
            update={"status": RunStatus.CANCELLED}
        )
        return self.runs[run_id]

    def get_environment(self, environment_id):
        self.no_transaction()
        return SimpleNamespace(
            state=SimpleNamespace(value=self.environments[environment_id])
        )

    def destroy_environment(self, environment_id):
        self.no_transaction()
        self.environments[environment_id] = "destroyed"

    def stop_environment(self, environment_id):
        self.no_transaction()
        self.environments[environment_id] = "stopped"

    def get_events(self, run_id, *, since, limit=2000):
        self.no_transaction()
        return [{"seq": since, "run_id": run_id}]


@pytest.fixture
def rig(core_database):
    from tests.model_settings_support import configure_models

    configure_models(core_database)
    owners = []
    # Two projects of the one scene share its adapter; external commits are
    # recorded per project.
    for index in range(2):
        now = utc_now()
        owner = Project(
            id=new_project_id(),
            project_type=ProjectType.DAST,
            title=f"owner-{index}",
            status="active",
            created_at=now,
            updated_at=now,
        )
        with core_database.transaction() as conn:
            insert_project(conn, owner)
        owners.append(owner)
    adapters = [Scenario(kind) for kind in ProjectType]
    config = DispatcherServerConfig(
        base_url="http://dispatcher.test",
        token="client",
        callback_token="callback",
    )
    client = Client(core_database)
    coordinator = RunCoordinator(
        core_database, ScenarioRegistry(adapters), config, client=client
    )
    yield SimpleNamespace(
        db=core_database,
        owners=owners,
        adapters=adapters,
        client=client,
        coordinator=coordinator,
    )
    with core_database.transaction() as conn:
        for owner in owners:
            conn.execute(
                delete(project_runs).where(project_runs.c.project_id == owner.id)
            )
            conn.execute(delete(projects).where(projects.c.id == owner.id))


def callback(spec, *, title="committed", submission_id="s1"):
    result = ResultSubmission(tool_name="submit", arguments={"title": title})
    return ResultCallback(
        delivery_id="delivery",
        run_id=spec.run_id,
        correlation=spec.correlation,
        attempt=1,
        submission_id=submission_id,
        payload_sha256=canonical_sha256(result),
        result=result,
    )


def first_run(rig, index=0):
    rig.coordinator.reconcile_project(rig.owners[index].id)
    with rig.db.connection() as conn:
        return list_runs(conn, rig.owners[index].id)[0]


def test_run_states_match_full_runs_without_parsing_specs(rig):
    for index in range(len(rig.owners)):
        rig.coordinator.reconcile_project(rig.owners[index].id)
    with rig.db.connection() as conn:
        for owner in rig.owners:
            full = list_runs(conn, owner.id)
            states = list_run_states(conn, owner.id)
            assert [
                (s.run_id, s.task_kind, s.work_ref, s.status, s.context, s.llm_model_id)
                for s in states
            ] == [
                (r.run_id, r.task_kind, r.work_ref, r.status, r.context, r.llm_model_id)
                for r in full
            ]
        assert any(list_run_states(conn, owner.id) for owner in rig.owners)


def test_callback_dispatch_schema_correlation_and_idempotency(rig):
    run = first_run(rig)
    app = FastAPI()
    install_errors(app)
    app.include_router(create_callback_router(rig.coordinator.results, "callback"))
    body = callback(run.spec)
    with TestClient(app) as client:
        assert (
            client.post(
                "/internal/dispatcher/result", json=body.model_dump(mode="json")
            ).status_code
            == 401
        )
        headers = {"Authorization": "Bearer callback"}
        bad = body.model_copy(
            update={
                "correlation": body.correlation.model_copy(
                    update={"scenario": "other"}
                )
            }
        )
        assert (
            client.post(
                "/internal/dispatcher/result",
                headers=headers,
                json=bad.model_dump(mode="json"),
            ).status_code
            == 409
        )
        invalid = body.model_copy(update={"payload_sha256": "0" * 64})
        assert not client.post(
            "/internal/dispatcher/result",
            headers=headers,
            json=invalid.model_dump(mode="json"),
        ).json()["accepted"]
        assert client.post(
            "/internal/dispatcher/result",
            headers=headers,
            json=body.model_dump(mode="json"),
        ).json()["accepted"]
        assert client.post(
            "/internal/dispatcher/result",
            headers=headers,
            json=body.model_dump(mode="json"),
        ).json()["accepted"]
        different = callback(run.spec, title="different")
        assert (
            client.post(
                "/internal/dispatcher/result",
                headers=headers,
                json=different.model_dump(mode="json"),
            ).status_code
            == 409
        )
    assert {project for project, _ in rig.adapters[0].external} == {run.project_id}
    with rig.db.connection() as conn:
        assert get_run(conn, run.run_id).status == "succeeded"
        assert get_project(conn, run.project_id).title == "committed"
    # A stale queued response cannot undo the accepted callback.
    rig.coordinator.sync_run(run.run_id)
    with rig.db.connection() as conn:
        assert get_run(conn, run.run_id).status == "succeeded"


@pytest.mark.parametrize("where", ["external", "mysql"])
def test_result_committing_recovers_without_rerunning_agent(rig, where):
    index = 1
    run = first_run(rig, index)
    adapter = rig.adapters[0]
    adapter.fail_external = where == "external"
    adapter.fail_commit = where == "mysql"
    body = callback(run.spec)
    with pytest.raises(RuntimeError):
        rig.coordinator.results.receive(body)
    with rig.db.connection() as conn:
        assert get_run(conn, run.run_id).status == "result_committing"
        assert get_project(conn, run.project_id).title == rig.owners[index].title
    with pytest.raises(RunConflict):
        rig.coordinator.results.receive(callback(run.spec, title="replacement"))
    adapter.fail_external = adapter.fail_commit = False
    restarted = RunCoordinator(
        rig.db, rig.coordinator.scenarios, rig.coordinator.config, client=rig.client
    )
    restarted.results.recover_pending()
    assert restarted.results.receive(body).accepted
    assert len(adapter.external) == 1
    assert len(rig.client.specs) == 1
    with rig.db.connection() as conn:
        assert get_project(conn, run.project_id).title == "committed"
        assert get_run(conn, run.run_id).status == "succeeded"


def test_result_committing_on_terminal_project_finalizes_instead_of_retrying(rig):
    run = first_run(rig, 0)
    adapter = rig.adapters[0]
    adapter.fail_external = True
    body = callback(run.spec)
    with pytest.raises(RuntimeError):
        rig.coordinator.results.receive(body)
    adapter.fail_external = False
    adapter.external.clear()
    with rig.db.transaction() as conn:
        set_status(conn, run.project_id, ProjectStatus.FAILED)

    rig.coordinator.results.recover_pending()

    with rig.db.connection() as conn:
        row = (
            conn.execute(
                select(project_runs).where(project_runs.c.run_id == run.run_id)
            )
            .mappings()
            .one()
        )
    assert row["status"] == "failed"
    assert row["finished_at"] is not None
    assert row["error_detail"]
    assert row["submission_id"] == body.submission_id
    assert row["payload_hash"] == body.payload_sha256
    assert row["result_json"] == body.result.model_dump(mode="json")
    # The external commit boundary is never reached for a terminal project.
    assert adapter.external == set()


def test_corrupt_pending_result_is_isolated_and_never_committed(rig, caplog):
    runs = [first_run(rig, index) for index in (0, 1)]
    adapter = rig.adapters[0]
    for run in runs:
        adapter.fail_external = True
        with pytest.raises(RuntimeError):
            rig.coordinator.results.receive(callback(run.spec))
        adapter.fail_external = False
        adapter.external.clear()
    corrupt, healthy = runs
    altered = {"tool_name": "submit", "arguments": {"title": "tampered content"}}
    with rig.db.transaction() as conn:
        conn.execute(
            update(project_runs)
            .where(project_runs.c.run_id == corrupt.run_id)
            .values(result_json=altered)
        )

    rig.coordinator.results.recover_pending()

    assert {project for project, _ in adapter.external} == {healthy.project_id}
    assert corrupt.run_id in caplog.text
    assert "ValidationError" in caplog.text
    assert "tampered content" not in caplog.text
    with rig.db.connection() as conn:
        with pytest.raises(ValidationError, match="result hash"):
            get_run(conn, corrupt.run_id)
        pending = (
            conn.execute(
                select(project_runs).where(project_runs.c.run_id == corrupt.run_id)
            )
            .mappings()
            .one()
        )
        assert pending["status"] == "result_committing"
        assert pending["result_json"] == altered
        assert pending["payload_hash"] == callback(corrupt.spec).payload_sha256
        assert get_project(conn, corrupt.project_id).title == rig.owners[0].title
        assert get_run(conn, healthy.run_id).status == "succeeded"
        assert get_project(conn, healthy.project_id).title == "committed"


def test_preflight_rejection_does_not_lock_submission(rig):
    run = first_run(rig)
    rig.adapters[0].reject = True
    response = rig.coordinator.results.receive(callback(run.spec))
    assert not response.accepted and response.repairable
    with rig.db.connection() as conn:
        assert get_run(conn, run.run_id).submission_id is None
    rig.adapters[0].reject = False
    assert rig.coordinator.results.receive(
        callback(run.spec, submission_id="fixed")
    ).accepted


def test_lost_create_response_replays_only_frozen_spec(rig):
    def lost(remote):
        rig.client.runs.pop(remote.id)
        raise httpx.ReadTimeout("lost response")

    rig.client.on_create = lost
    with pytest.raises(httpx.ReadTimeout):
        rig.coordinator.reconcile_project(rig.owners[0].id)
    original = rig.client.specs[0]
    with rig.db.transaction() as conn:
        set_title(conn, rig.owners[0].id, "context changed after reservation")
        run = list_runs(conn, rig.owners[0].id)[0]
        assert run.status == "create_error"
    rig.client.on_create = None
    restarted = RunCoordinator(
        rig.db, rig.coordinator.scenarios, rig.coordinator.config, client=rig.client
    )
    restarted.sync_run(run.run_id)
    assert rig.client.specs == [original, original]
    with rig.db.transaction() as conn:
        owner = get_project(conn, run.project_id, lock=True)
        changed = RunDraft(
            spec=run.spec.model_copy(
                update={
                    "prompt": run.spec.prompt.model_copy(update={"text": "different"})
                }
            ),
            context=run.context,
        )
        with pytest.raises(RunConflict):
            freeze_run(conn, owner, changed)


def test_fairness_with_single_global_slot(rig):
    with rig.db.transaction() as conn:
        conn.execute(
            update(model_settings).values(admission_json={"max_active_runs": 1})
        )
    for adapter in rig.adapters:
        adapter.repeat = True
    chosen = []
    cycle = len(rig.owners)
    for _ in range(cycle * 2):
        rig.coordinator.tick()
        spec = AgentRunSpecV1.model_validate(rig.client.specs[-1])
        chosen.append(spec.correlation.project_id)
        rig.coordinator.results.receive(callback(spec))
        rig.client.runs[spec.run_id] = rig.client.runs[spec.run_id].model_copy(
            update={"status": RunStatus.SUCCEEDED}
        )
    assert len(set(chosen[:cycle])) == cycle
    assert chosen[:cycle] == chosen[cycle:]


@pytest.mark.parametrize("destroy", [False, True])
def test_cleanup_missing_create_error_cancels_without_recreating(rig, monkeypatch, destroy):
    run = first_run(rig)
    frozen = run.spec.model_copy(update={"approval_profile": "dast"})
    with rig.db.transaction() as conn:
        conn.execute(update(project_runs).where(project_runs.c.run_id == run.run_id).values(
            status="create_error", spec_json=frozen.model_dump(mode="json"),
            spec_sha256=canonical_sha256(frozen),
        ))
    rig.client.runs.pop(run.run_id)
    create = Mock(side_effect=AssertionError("cleanup must not create executable work"))
    monkeypatch.setattr(rig.client, "create_run", create)
    if destroy:
        rig.coordinator.delete_project(run.project_id)
    else:
        rig.coordinator.pause_project(run.project_id)
    create.assert_not_called()
    terminal = rig.client.runs[run.run_id]
    assert terminal.status == "cancelled"
    assert terminal.spec_sha256 == canonical_sha256(frozen)
    assert not terminal.attempts
    assert (run.run_id, "destroy" if destroy else "stop") in rig.client.cancelled
    with rig.db.connection() as conn:
        if destroy:
            assert not list_runs(conn, run.project_id)
            assert not conn.execute(select(projects).where(projects.c.id == run.project_id)).first()
        else:
            assert get_run(conn, run.run_id).status == "cancelled"
            assert get_project(conn, run.project_id).status == "paused"


def test_pause_during_create_blocks_callback_and_cancels_remote(rig):
    owner = rig.owners[0]
    rig.client.on_create = lambda _: rig.coordinator.pause_project(owner.id)
    rig.coordinator.reconcile_project(owner.id)
    with rig.db.connection() as conn:
        run = list_runs(conn, owner.id)[0]
        assert get_project(conn, owner.id).status == "paused"
        assert run.status == "cancelled"
    assert rig.client.cancelled
    assert not rig.coordinator.results.receive(callback(run.spec)).accepted
    rig.coordinator.delete_project(owner.id)
    assert (run.run_id, "destroy") in rig.client.cancelled
    with rig.db.connection() as conn:
        assert not list_runs(conn, owner.id)


def test_remote_failure_releases_reservation_once(rig):
    run = first_run(rig)
    rig.client.runs[run.run_id] = rig.client.runs[run.run_id].model_copy(
        update={"status": RunStatus.FAILED}
    )
    rig.coordinator.sync_run(run.run_id)
    rig.coordinator.sync_run(run.run_id)
    assert rig.adapters[0].released == [run.run_id]


def test_callback_before_environment_poll_still_reclaims_handle(rig):
    run = first_run(rig)
    rig.coordinator.results.receive(callback(run.spec))
    rig.client.runs[run.run_id] = rig.client.runs[run.run_id].model_copy(
        update={
            "status": RunStatus.SUCCEEDED,
            "attempts": [
                RunAttempt(attempt=1, status="succeeded", environment_id="late-env")
            ],
        }
    )
    rig.client.environments["late-env"] = "active"
    rig.coordinator.delete_project(run.project_id)
    assert rig.client.environments["late-env"] == "destroyed"


def test_delete_batches_history_and_reclaims_late_environment(rig, monkeypatch):
    first = first_run(rig)
    owner = rig.owners[0]
    remote = rig.client.runs[first.run_id].model_copy(
        update={"status": RunStatus.SUCCEEDED}
    )
    run_ids = [first.run_id]
    with rig.db.transaction() as conn:
        for index in range(150):
            run_id = f"{owner.id}/history/{index}"
            run_ids.append(run_id)
            spec = first.spec.model_copy(update={"run_id": run_id})
            freeze_run(conn, owner, RunDraft(spec=spec))
            rig.client.runs[run_id] = remote.model_copy(
                update={"id": run_id, "spec_sha256": canonical_sha256(spec)}
            )
        conn.execute(
            update(project_runs)
            .where(project_runs.c.project_id == owner.id)
            .values(status="succeeded")
        )
    rig.client.runs.pop(run_ids[-1])  # Historical records can be absent remotely.
    rig.client.runs[first.run_id] = remote.model_copy(
        update={
            "attempts": [
                RunAttempt(attempt=1, status="succeeded", environment_id="late-env")
            ]
        }
    )
    rig.client.environments["late-env"] = "active"
    batch = Mock(wraps=rig.client.get_runs)
    monkeypatch.setattr(rig.client, "get_runs", batch)
    monkeypatch.setattr(
        rig.client, "get_run", Mock(side_effect=AssertionError("single Run lookup"))
    )

    rig.coordinator.delete_project(owner.id)

    assert [set(call.args[0]) for call in batch.call_args_list] == [set(run_ids)] * 2
    assert rig.client.environments["late-env"] == "destroyed"
    with rig.db.connection() as conn:
        assert not list_runs(conn, owner.id)
        assert not conn.scalar(select(projects.c.id).where(projects.c.id == owner.id))


def test_delete_rechecks_unacknowledged_dispatcher_callback(rig):
    run = first_run(rig)
    assert rig.coordinator.results.receive(callback(run.spec)).accepted
    with pytest.raises(RunConflict, match="callback acknowledgement"):
        rig.coordinator.delete_project(run.project_id)
    with rig.db.connection() as conn:
        assert get_run(conn, run.run_id).status == "succeeded"
        assert get_project(conn, run.project_id).status == "paused"
    rig.client.runs[run.run_id] = rig.client.runs[run.run_id].model_copy(
        update={"status": RunStatus.SUCCEEDED}
    )
    rig.coordinator.delete_project(run.project_id)


def test_event_proxy_is_project_scoped(rig):
    run = first_run(rig)
    assert rig.coordinator.events(run.project_id, run.run_id, since=5) == [
        {"seq": 5, "run_id": run.run_id}
    ]
    with pytest.raises(LookupError):
        rig.coordinator.events(rig.owners[1].id, run.run_id)
    with rig.db.connection() as conn:
        assert "agent_run_events" not in conn.execute(select(project_runs)).keys()
