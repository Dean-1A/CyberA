"""Normal HTTP tool writes -> scoped reads -> persisted DAST model input.

Disposable MySQL and an in-process fake Dispatcher; no task dispatch or target I/O.
"""

import json
from copy import deepcopy
from types import SimpleNamespace
from urllib.parse import quote

import pytest
from dispatcher_contracts import AgentRunSpecV1
from sqlalchemy import delete

from cyber_agent.core.projects.models import ProjectType, new_project_id
from cyber_agent.core.projects.repository import insert_project
from cyber_agent.core.runs.models import RunDraft
from cyber_agent.core.runs.repository import freeze_run, get_run
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.fgs import FGS_VERSION, graph
from cyber_agent.scenarios.investigation.fgs.context import (
    PROMPT_BYTES,
    encode,
    scoped,
)
from cyber_agent.scenarios.investigation.live_tools import tool_specs
from tests.binding_support import project_stub, unfenced
from tests.support import live_call


@pytest.fixture
def pipeline(investigation_app):
    rig = investigation_app
    scene = rig.coordinator.scenarios.get(ProjectType.DAST)
    projects = []

    def create():
        project = project_stub(id=new_project_id(), project_type="dast")
        projects.append(project)
        with rig.db.transaction() as conn:
            insert_project(conn, project)
            repo.create_project(conn, project, {"origin": "isolated pipeline fixture", "goal": "keep evidence conditions"})
        return project

    def worker(project, *, sources=None, assets=(), legacy=False):
        with rig.db.transaction() as conn:
            step = repo.create_intent(conn, project.id, sources or ["origin"], "read recorded controls", "fixture", target_asset_ids=assets)
            _, state = repo.scope(conn, project.id)
            working = scene._prompt_context(conn, project, state, "execute", step)
            prompt = scene._prompt(conn, project, state, "execute", step)
            assert unfenced(working["graph_yaml"]) in prompt
            assert len(working["graph_yaml"].encode()) <= PROMPT_BYTES
            tools = deepcopy(tool_specs("execute", scene.binding, browser_access="none"))
            if legacy:
                observation = next(tool for tool in tools if tool["name"] == "record_observations")["input_schema"]["$defs"]["ObservationInput"]["properties"]
                for key in ("actor", "account_slot", "object_owner", "normal_control", "context_ref"):
                    observation.pop(key)
            spec = AgentRunSpecV1.create(
                run_id=f"{project.id}/{step['goal_id']}/execute/{step['id']}",
                correlation={"project_id": project.id, "scenario": "dast", "task_kind": "execute", "work_item_id": step["id"]},
                worker_profile="fixture", runtime={"kind": "docker", "profile": "fixture", "environment_key": project.id},
                prompt=prompt, live_tools=tools,
                result_tools=[{"name": "done", "input_schema": {"type": "object"}}],
            )
            draft = RunDraft(spec=spec, work_ref=step["id"], context={"goal_id": step["goal_id"], "runtime_version": FGS_VERSION})
            run = freeze_run(conn, project, draft)
            scene.claim_draft(conn, project, draft)
        return run, json.loads(unfenced(working["graph_yaml"]))

    def call(run, tool, arguments, call_id):
        response = live_call(rig, run, tool, arguments, call_id)
        assert response.status_code == 200, response.text
        return response.json()

    def observe(run, call_id, **conditions):
        return call(run, "record_observations", {"observations": [{
            "client_ref": "endpoint", "kind": "endpoint", "method": "get",
            "target": "https://pipeline-fixture.test/api/object",
            "summary": "recorded HTTP normal control", "status_code": 200,
            **conditions,
        }]}, call_id)["items"][0]

    try:
        yield SimpleNamespace(rig=rig, scene=scene, create=create, worker=worker, call=call, observe=observe)
        assert rig.dispatcher.specs == []  # No real or fake task dispatch occurred.
    finally:
        with rig.db.transaction() as conn:
            for project in projects:
                repo.delete_project(conn, project.id)
                conn.execute(delete(t.project_runs).where(t.project_runs.c.project_id == project.id))
                conn.execute(delete(t.projects).where(t.projects.c.id == project.id))


def test_normal_conditions_round_trip_to_frozen_worker_and_legacy_contract(pipeline):
    p = pipeline
    project = p.create()
    writer, _ = p.worker(project)
    a = p.observe(writer, "a", actor="alice", account_slot="A", object_owner="alice", normal_control="own object returns 200")
    b = p.observe(writer, "b", actor="bob", account_slot="B", object_owner="alice", normal_control="cross-account request returns 403", status_code=403, context_ref=[a["observation_id"]])
    unknown = p.observe(writer, "unknown")
    assert a["asset_id"] == b["asset_id"] == unknown["asset_id"]
    page = p.call(writer, "get_asset_context", {"view": "history", "asset_id": a["asset_id"]}, "history")
    first, second, third = page["items"]
    assert first["conditions"] == {"actor": "alice", "account_slot": "A", "object_owner": "alice", "method": "GET", "normal_control": "own object returns 200", "context_ref": None}
    assert second["conditions"]["actor"] == "bob"
    assert second["conditions"]["context_ref"] == [a["observation_id"]]
    assert third["conditions"]["actor"] is None and third["conditions"]["method"] == "GET"
    assert first["conditions_source"] == {"kind": "agent_reported", "observation_id": a["observation_id"], "run_id": writer.run_id, "step_id": writer.work_ref}
    reader, view = p.worker(project, assets=[a["asset_id"]])
    observations = view["worker_asset_history"][0]["observations"]
    assert [item["result"]["status_code"] for item in observations] == [200, 403, 200]
    assert observations[1]["conditions"]["account_slot"] == "B"
    assert observations[0]["conditions"]["normal_control"] == "own object returns 200"
    assert observations[1]["conditions"]["context_ref"] == [a["observation_id"]]
    assert observations[0]["summary"] == first["summary"]
    assert observations[0]["source_goal_id"] == writer.context["goal_id"]
    assert observations[0]["conditions_source"] == first["conditions_source"]
    frozen = p.rig.client.get(f"/api/projects/{project.id}/runs/{quote(reader.run_id, safe='')}/input").json()
    assert frozen["prompt"]["text"] == reader.spec.prompt.text
    assert encode(view) in frozen["prompt"]["text"]
    legacy, _ = p.worker(project, legacy=True)
    bad = live_call(p.rig, legacy, "record_observations", {"observations": [{"client_ref": "r", "kind": "endpoint", "target": "https://pipeline-fixture.test/api/object", "method": "GET", "summary": "old contract", "actor": "alice"}]}, "old-contract-reject")
    assert bad.status_code == 422
    p.observe(legacy, "old-contract-accept")
    with p.rig.db.connection() as conn:
        assert get_run(conn, reader.run_id).spec_sha256 == reader.spec_sha256
        assert get_run(conn, legacy.run_id).spec_sha256 == legacy.spec_sha256


def test_foreign_condition_reference_is_rejected_atomically(pipeline):
    p = pipeline
    project, peer = p.create(), p.create()
    own_run, _ = p.worker(project)
    peer_run, _ = p.worker(peer)
    other = p.observe(peer_run, "peer", actor="private-peer")
    with p.rig.db.connection() as conn:
        before = repo.rows(conn, t.investigation_asset_observations, project.id)
    response = live_call(p.rig, own_run, "record_observations", {"observations": [{"client_ref": "r", "kind": "endpoint", "target": "https://pipeline-fixture.test/api/object", "method": "GET", "summary": "invalid foreign reference", "context_ref": [other["observation_id"]]}]}, "foreign-context")
    assert response.status_code == 409
    with p.rig.db.connection() as conn:
        assert repo.rows(conn, t.investigation_asset_observations, project.id) == before


def test_explicit_old_goal_observation_keeps_source_and_result_in_model_input(pipeline):
    p = pipeline
    project = p.create()
    writer, _ = p.worker(project)
    old = p.observe(writer, "old", actor="alice", normal_control="own object 200")
    p.observe(writer, "unreferenced", actor="private-old-goal", status_code=403)
    fact = p.call(writer, "record_fact", {"fact": {"claim": "bounded prior control", "observation_ids": [old["observation_id"]]}}, "fact")["fact"]
    with p.rig.db.transaction() as conn:
        repo.open_goal(conn, project.id, writer.context["goal_id"], "new investigation", [], "user")
    reader, view = p.worker(project, sources=[fact["id"]])
    history = view["worker_asset_history"][0]
    assert len(history["observations"]) == 1
    assert history["observations"][0]["source_goal_id"] == writer.context["goal_id"]
    assert reader.context["goal_id"] != writer.context["goal_id"]
    assert history["observations"][0]["result"]["status_code"] == 200
    assert "private-old-goal" not in reader.spec.prompt.text


def test_summary_basis_scope_and_real_withdrawal_invalidate_history(pipeline):
    p = pipeline
    project = p.create()
    writer, _ = p.worker(project)
    old = p.observe(writer, "one", actor="alice")
    p.observe(writer, "two", actor="bob")
    with p.rig.db.transaction() as conn:
        fact = repo.create_fact(conn, project.id, {"claim": "summary-only basis", "observation_ids": [old["observation_id"]]})
        sg = graph.add_subgoal(conn, project.id, writer.context["goal_id"], "prior controls")
        graph.update_subgoal(conn, project.id, sg["id"], "prior bounded result", [fact["id"]], run_id=writer.run_id)
    first = p.call(writer, "get_asset_context", {"view": "history", "asset_id": old["asset_id"], "limit": 1}, "first")
    with p.rig.db.transaction() as conn:
        before = repo.scope(conn, project.id)[1]["frontier_revision"]
        repo.withdraw_facts(conn, project.id, [fact["id"]], "measurement revoked")
        assert repo.scope(conn, project.id)[1]["frontier_revision"] == before
    changed = p.call(writer, "get_asset_context", {"view": "history", "asset_id": old["asset_id"], "cursor": first["next_cursor"], "view_version": first["view_version"]}, "changed")
    assert changed["view_changed"] and changed["next_cursor"] == 0
    with p.rig.db.transaction() as conn:
        new_goal = repo.open_goal(conn, project.id, writer.context["goal_id"], "isolated next Goal", [], "user")
        assert fact["id"] not in {f["id"] for f in scoped(repo.detail(conn, project.id), new_goal["id"])[3]}
    reader, view = p.worker(project, assets=[old["asset_id"]])
    assert not view["worker_asset_history"][0]["facts"]
    assert not view["worker_asset_history"][0]["observations"]
    denied = live_call(p.rig, reader, "get_asset_context", {"view": "history", "asset_id": old["asset_id"], "observation_id": old["observation_id"]}, "outside-goal")
    assert denied.status_code == 409
