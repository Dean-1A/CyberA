import json
from types import SimpleNamespace
from unittest.mock import Mock

import jsonschema
import pytest
from dispatcher_contracts import (
    AgentRunSpecV1,
    LiveToolInvocation,
    ResultCallback,
    ResultSubmission,
    Run,
    canonical_sha256,
)
from sqlalchemy import insert, update

from cyber_agent.api.routes import reports
from cyber_agent.core.projects.locks import ProjectLocks
from cyber_agent.core.projects.repository import get_project
from cyber_agent.core.runs.callbacks import ResultService
from cyber_agent.core.runs.models import RunDraft
from cyber_agent.core.runs.repository import RunConflict, freeze_run, get_run, list_runs
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.tables import project_runs, projects
from cyber_agent.reports import pi_report, storage
from cyber_agent.reports.profiles import load_profile
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation import traffic, traffic_evidence
from tests.unit.scenarios.test_dast_ledger import (  # noqa: F401
    PROJECT_A,
    PROJECT_B,
    store,
)
from tests.unit.scenarios.test_dast_traffic import eid, recorded  # noqa: F401

REPORT = "# 项目安全报告\n## 概述\n" + "依据原工作区材料说明验证范围与已知限制。" * 12 + "\n## 发现与验证\n现有证据尚不足以证明其他影响。\n## 修复与限制\n按证据修复并复核。\n"


@pytest.fixture
def report_rig(store, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setenv("CYBER_AGENT_DATA_DIR", str(tmp_path))
    db = SimpleNamespace(connection=store.connect, snapshot=store.connect, transaction=store.begin, namespace="default")
    spec = AgentRunSpecV1.create(
        run_id=PROJECT_A + "/execute/i001", correlation={"project_id": PROJECT_A, "scenario": "dast", "task_kind": "execute"},
        worker_profile="pi-browser", llm_model_id="old-model",
        runtime={"kind": "docker", "profile": "dast", "environment_key": "cyber-agent/" + PROJECT_A},
        prompt="original investigation", result_tools=[{"name": "finish", "input_schema": {"type": "object"}}],
    )
    with store.begin() as conn:
        freeze_run(conn, get_project(conn, PROJECT_A), RunDraft(spec=spec))
        conn.execute(update(project_runs).where(project_runs.c.run_id == spec.run_id).values(status="cancelled", environment_id="env_original"))
        conn.execute(update(projects).where(projects.c.id == PROJECT_A).values(status="completed"))
    client = Mock()
    client.get_environment.return_value = SimpleNamespace(id="env_original", external_id="a" * 64, state=SimpleNamespace(value="stopped"))
    client.capabilities.return_value = SimpleNamespace(runtime_profiles=["dast"], worker_profiles=["pi-browser"])
    def create(spec):
        return Run(id=spec.run_id, client_id="cyber-agent", status="queued", spec_sha256=canonical_sha256(spec), correlation=spec.correlation, created_at=utc_now(), updated_at=utc_now())
    client.create_run.side_effect = create
    scenarios = Mock()
    scenarios.get.return_value.config = SimpleNamespace(runtime_profile="dast-current", worker_profile="pi-current")
    coord = SimpleNamespace(database=db, client=client, locks=ProjectLocks(), scenarios=scenarios, _cleaned={PROJECT_A: "completed"})
    coord.results = ResultService(db, scenarios, coord.locks, run_kinds={"report": pi_report.ReportRunKind(db)})
    return SimpleNamespace(coordinator=coord, database=db)


def test_report_reuses_runtime_fresh_session_and_preserves_finished_project(report_rig):
    from tests.unit.test_report_profiles import example_src_profile

    coord = report_rig.coordinator
    run_id = pi_report.start_report(coord, PROJECT_A, "chosen-model", example_src_profile())
    with coord.database.connection() as conn:
        run = get_run(conn, run_id)
        assert get_project(conn, PROJECT_A).status.value == "completed"
        assert len(list_runs(conn, PROJECT_A)) == 1
        assert len(list_runs(conn, PROJECT_A, include_reports=True)) == 2
    assert run.spec.runtime == coord.client.create_run.call_args.args[0].runtime
    assert run.spec.correlation.labels["report_external_id"] == "a" * 64
    assert run.spec.resume_session_from is None
    assert run.spec.execution.browser_access == "none"
    assert run.spec.correlation.labels["report_reproduction"] == "allowed"
    assert '"allow_reproduction": true' in run.spec.prompt.text
    assert [t.name for t in run.spec.live_tools] == ["report_material", "report_trajectory", "save_report_draft", "get_report_draft", "save_report_artifact"]
    assert [t.name for t in run.spec.result_tools] == ["submit_report"]
    assert "@@READY" not in run.spec.prompt.text
    assert "asset_catalog" in run.spec.prompt.text and "https://chat.example.test" in run.spec.prompt.text
    with pytest.raises(RunConflict):
        pi_report.start_report(coord, PROJECT_A, "another-model")


@pytest.mark.parametrize("status", ["waiting", "initializing", "active", "verifying", "paused"])
def test_report_waits_for_the_project_to_finish(report_rig, status):
    coord = report_rig.coordinator
    with coord.database.transaction() as conn:
        conn.execute(update(projects).where(projects.c.id == PROJECT_A).values(status=status))
    with pytest.raises(RunConflict, match="项目结束"):
        pi_report.start_report(coord, PROJECT_A, "m")
    coord.client.get_environment.assert_not_called()
    coord.client.create_run.assert_not_called()
    # freeze_run holds the same line for any other caller.
    spec = AgentRunSpecV1.create(
        run_id=PROJECT_A + "/report/" + "0" * 32,
        correlation={"project_id": PROJECT_A, "scenario": "dast", "task_kind": "report"},
        worker_profile="pi-browser", llm_model_id="m",
        runtime={"kind": "docker", "profile": "dast", "environment_key": "cyber-agent/" + PROJECT_A},
        prompt="report", result_tools=[{"name": "submit_report", "input_schema": {"type": "object"}}],
    )
    with coord.database.transaction() as conn, pytest.raises(RunConflict, match="项目结束"):
        freeze_run(conn, get_project(conn, PROJECT_A), RunDraft(spec=spec))
    with coord.database.connection() as conn:
        assert len(list_runs(conn, PROJECT_A, include_reports=True)) == 1


@pytest.mark.parametrize("status", ["completed", "timed_out", "failed"])
def test_report_starts_in_every_final_state(report_rig, status):
    coord = report_rig.coordinator
    with coord.database.transaction() as conn:
        conn.execute(update(projects).where(projects.c.id == PROJECT_A).values(status=status))
    run_id = pi_report.start_report(coord, PROJECT_A, "m")
    with coord.database.connection() as conn:
        assert get_run(conn, run_id).task_kind == "report"
        assert get_project(conn, PROJECT_A).status.value == status


def test_deleted_workspace_admits_history_fallback(report_rig):
    report_rig.coordinator.client.get_environment.return_value.state.value = "destroyed"
    run_id = pi_report.start_report(report_rig.coordinator, PROJECT_A, "m")
    with report_rig.database.connection() as conn:
        run = get_run(conn, run_id)
    assert "prefer_original_else_history" in run.spec.prompt.text
    assert run.spec.correlation.labels["report_external_id"] == "a" * 64


def test_deleted_workspace_uses_current_profile_when_historical_profile_was_removed(report_rig):
    coord = report_rig.coordinator
    coord.client.get_environment.return_value.state.value = "destroyed"
    coord.client.capabilities.return_value.runtime_profiles = ["dast-current"]
    # The old Worker may still exist but cannot necessarily use the new runtime.
    coord.client.capabilities.return_value.worker_profiles = ["pi-browser", "pi-current"]
    run_id = pi_report.start_report(coord, PROJECT_A, "m")
    with coord.database.connection() as conn:
        run = get_run(conn, run_id)
        original = get_run(conn, PROJECT_A + "/execute/i001")
        assert get_project(conn, PROJECT_A).status.value == "completed"
    assert original.spec.runtime.profile == "dast"
    assert run.spec.runtime.profile == "dast-current"
    assert run.spec.runtime.workspace is None
    assert run.worker_profile == "pi-current"
    assert run.spec.runtime.environment_key == original.spec.runtime.environment_key
    assert run.spec.correlation.labels["report_environment_id"] == "env_original"
    assert '"source_runtime_profile": "dast"' in run.spec.prompt.text


@pytest.mark.parametrize("destroyed", [False, True])
def test_unavailable_profile_rejected_before_publishing_run_without_replacing_workspace(report_rig, destroyed):
    coord = report_rig.coordinator
    coord.client.get_environment.return_value.state.value = "destroyed" if destroyed else "stopped"
    coord.client.capabilities.return_value.runtime_profiles = []
    with pytest.raises(RunConflict, match="配置"):
        pi_report.start_report(coord, PROJECT_A, "m")
    coord.client.create_run.assert_not_called()
    with coord.database.connection() as conn:
        assert len(list_runs(conn, PROJECT_A, include_reports=True)) == 1


def test_report_events_wait_for_admission_but_do_not_hide_missing_running_runs(report_rig):
    import httpx

    from cyber_agent.core.runs.coordinator import RunCoordinator

    coord = report_rig.coordinator
    run_id = pi_report.start_report(coord, PROJECT_A, "m")
    request = httpx.Request("GET", "http://dispatcher.test/events")
    coord.client.get_events.side_effect = httpx.HTTPStatusError("missing", request=request, response=httpx.Response(404, request=request))
    # The report UI reads the generic Run events; a not-yet-admitted Run is empty.
    assert RunCoordinator.events(coord, PROJECT_A, run_id, since=17) == []
    with coord.database.transaction() as conn:
        conn.execute(update(project_runs).where(project_runs.c.run_id == run_id).values(status="running", environment_id="env_original"))
    with pytest.raises(httpx.HTTPStatusError):
        RunCoordinator.events(coord, PROJECT_A, run_id, since=17)


def test_reproduction_can_be_disabled_without_changing_historical_run(report_rig):
    coord = report_rig.coordinator
    run_id = pi_report.start_report(coord, PROJECT_A, "m", allow_reproduction=False)
    with coord.database.connection() as conn:
        run = get_run(conn, run_id)
        source = get_run(conn, PROJECT_A + "/execute/i001")
    assert run.spec.correlation.labels["report_reproduction"] == "disabled"
    assert "report_reproduction" not in source.spec.correlation.labels
    assert not reports.run_view(run)["allow_reproduction"]


def test_report_without_reproduction_capability_never_reproduces(report_rig, monkeypatch):
    from cyber_agent.core.projects.models import CAPABILITIES, ProjectType

    monkeypatch.setitem(CAPABILITIES, ProjectType.DAST, tuple(
        c for c in CAPABILITIES[ProjectType.DAST] if c != "report_reproduction"))
    run_id = pi_report.start_report(report_rig.coordinator, PROJECT_A, "m", allow_reproduction=True)
    with report_rig.coordinator.database.connection() as conn:
        run = get_run(conn, run_id)
    assert run.spec.correlation.labels["report_reproduction"] == "disabled"
    assert '"allow_reproduction": false' in run.spec.prompt.text


def test_report_request_defaults_to_reproduction_with_an_explicit_opt_out():
    assert reports.ReportRequest(model_id="m").allow_reproduction
    assert not reports.ReportRequest(model_id="m", allow_reproduction=False).allow_reproduction


def test_report_result_callback_is_durable_idempotent_and_does_not_resume_project(report_rig):
    coord = report_rig.coordinator
    run_id = pi_report.start_report(coord, PROJECT_A, "m")
    with coord.database.connection() as conn:
        run = get_run(conn, run_id)
    result = ResultSubmission(tool_name="submit_report", arguments={"markdown": REPORT})
    callback = ResultCallback(delivery_id="delivery-1", run_id=run_id, attempt=1, submission_id="report-1", correlation=run.spec.correlation, result=result, payload_sha256=canonical_sha256(result))
    results = coord.results
    assert results.receive(callback).accepted
    saved = storage.load_report(PROJECT_A)
    assert saved["markdown"] == REPORT
    assert saved["revision"] == run_id.rsplit("/", 1)[-1]
    assert results.receive(callback).accepted
    assert storage.load_report(PROJECT_A) == saved
    with coord.database.connection() as conn:
        assert get_project(conn, PROJECT_A).status.value == "completed"
        assert get_run(conn, run_id).status == "succeeded"
    coord.scenarios.get.return_value.accept_result.assert_not_called()


@pytest.mark.parametrize("redact", [False, True])
def test_report_reads_only_bound_traffic_after_recording_cleanup(report_rig, recorded, redact):  # noqa: F811
    coord = report_rig.coordinator
    with coord.database.transaction() as conn:
        for fid, project_id in ((1, PROJECT_A), (2, PROJECT_A), (3, PROJECT_B)):
            conn.execute(insert(t.security_findings).values(id=fid, project_id=project_id, title="test"))
        conn.execute(insert(t.investigation_finding_context).values(project_id=PROJECT_A, finding_id=1))
        traffic_evidence.bind(conn, PROJECT_A, 1, [traffic_evidence.TrafficRef(traffic_id=eid(1), role="baseline")], "run1")
        traffic_evidence.bind(conn, PROJECT_A, 2, [traffic_evidence.TrafficRef(traffic_id=eid(2))], "run2")
        traffic_evidence.bind(conn, PROJECT_B, 3, [traffic_evidence.TrafficRef(traffic_id=eid(7))], "run3")

    profile = load_profile("project-summary").model_copy(update={"redact_evidence": redact})
    run_id = pi_report.start_report(coord, PROJECT_A, "m", profile, allow_reproduction=False)
    with coord.database.transaction() as conn:
        run = get_run(conn, run_id)
        traffic_evidence.bind_existing(conn, get_project(conn, PROJECT_A), run, {
            "finding_id": 1, "traffic_refs": [{"traffic_id": eid(4), "role": "verification"}],
        })
    traffic.remove_project(PROJECT_A)
    coord.client.get_run.return_value = SimpleNamespace(
        status=SimpleNamespace(value="running"), attempts=[SimpleNamespace(attempt=1)],
    )

    def read(source, argument, **page):
        return pi_report.read_material(coord, LiveToolInvocation(
            run_id=run_id, correlation=run.spec.correlation, attempt=1, tool_call_id="archive",
            tool_name="report_material", arguments={"source": source, "argument": argument, **page},
        ))

    refs = json.loads(read("FINDING", "1")["content"])["traffic_evidence"]
    assert [(r["traffic_id"], r["role"]) for r in refs] == [(eid(1), "baseline"), (eid(4), "verification")]
    request = f"1/{eid(1)}/request"
    body = read("TRAFFIC", request)["content"]
    assert body.startswith("POST /login HTTP/1.1") and ("P@ssw0rd" in body) is (not redact)
    assert read("TRAFFIC", request, offset=body.index("password"), limit=20)["content"] == body[body.index("password"):][:20]
    response = f"1/{eid(4)}/response"
    first = read("TRAFFIC", response, limit=40)
    assert first["next_offset"] == 40
    tail = read("TRAFFIC", response, offset=first["total_chars"] - 11)
    assert tail["content"] == "tail-marker" and tail["next_offset"] is None
    for other in (f"1/{eid(2)}/response", f"3/{eid(7)}/response", f"{2**64 - 1}/{eid(1)}/response"):
        assert "未绑定" in read("TRAFFIC", other)["content"]
    with pytest.raises(jsonschema.ValidationError):
        read("TRAFFIC", f"1/{eid(1)}/../../path")

    with coord.database.connection() as conn:
        digest = traffic_evidence.rows(conn, PROJECT_A, 1)[0]["request_sha256"]
    (traffic_evidence.evidence_dir(PROJECT_A) / digest[:2] / digest).write_bytes(b"changed")
    with pytest.raises(repo.SolvingConflict, match="校验失败"):
        read("TRAFFIC", request)


def test_archived_traffic_material_is_only_offered_with_recorded_egress():
    args = {"source": "TRAFFIC", "argument": f"1/{eid(1)}/request"}
    for offered in (False, True):
        material = next(spec for spec in pi_report.tools(traffic=offered)[0] if spec["name"] == "report_material")
        validator = jsonschema.Draft202012Validator(material["input_schema"])
        assert validator.is_valid(args) is offered
        assert not validator.is_valid({"source": "TRAFFIC"})
        assert validator.is_valid({"source": "FINDING", "argument": "1"})


def test_report_material_pages_runs_and_rejects_wrong_attempt(report_rig):
    coord = report_rig.coordinator
    run_id = pi_report.start_report(coord, PROJECT_A, "m")
    with coord.database.connection() as conn:
        run = get_run(conn, run_id)
    coord.client.get_run.return_value = SimpleNamespace(status=SimpleNamespace(value="running"), attempts=[SimpleNamespace(attempt=1)])
    invocation = LiveToolInvocation(run_id=run_id, correlation=run.spec.correlation, attempt=1, tool_call_id="call-1", tool_name="report_material", arguments={"source": "RUNS", "limit": 40})
    first = pi_report.read_material(coord, invocation)
    assert len(first["content"]) == 40 and first["next_offset"] == 40
    invocation.arguments = {"source": "RUNS", "offset": 40}
    second = pi_report.read_material(coord, invocation)
    assert "execute/i001" in first["content"] + second["content"]
    assert PROJECT_B not in first["content"] + second["content"]
    invocation.attempt = 2
    with pytest.raises(RunConflict, match="attempt"):
        pi_report.read_material(coord, invocation)


def test_invalid_src_result_is_repairable_and_does_not_replace_saved_report(report_rig):
    coord = report_rig.coordinator
    run_id = pi_report.start_report(coord, PROJECT_A, "m", load_profile("src-generic"))
    with coord.database.connection() as conn:
        run = get_run(conn, run_id)
    result = ResultSubmission(tool_name="submit_report", arguments={"markdown": REPORT})
    callback = ResultCallback(delivery_id="delivery-1", run_id=run_id, attempt=1, submission_id="bad", correlation=run.spec.correlation, result=result, payload_sha256=canonical_sha256(result))
    ack = coord.results.receive(callback)
    assert not ack.accepted and ack.repairable
    assert storage.load_report(PROJECT_A) is None


def test_history_reader_paginates_without_cross_project_access(report_rig):
    coord = report_rig.coordinator
    run_id = pi_report.start_report(coord, PROJECT_A, "m", allow_reproduction=True)
    with coord.database.connection() as conn:
        run = get_run(conn, run_id)
    assert run.spec.correlation.labels["report_reproduction"] == "allowed"
    coord.client.get_run.return_value = SimpleNamespace(status=SimpleNamespace(value="running"), attempts=[SimpleNamespace(attempt=1)])
    coord.client.get_events.return_value = [{"id": 1000 + i, "seq": i + 1, "content": "saved script"} for i in range(20)]
    invocation = LiveToolInvocation(run_id=run_id, correlation=run.spec.correlation, attempt=1,
        tool_call_id="history-1", tool_name="report_trajectory",
        arguments={"run_id": PROJECT_A + "/execute/i001", "limit": 40})
    value = pi_report.read_material(coord, invocation)
    assert value["next_offset"] == 40 and value["next_after_seq"] == 1019
    invocation.arguments["run_id"] = PROJECT_B + "/execute/i001"
    with pytest.raises(LookupError):
        pi_report.read_material(coord, invocation)


def test_http_can_attach_to_report_started_elsewhere_and_scope_its_events(report_rig):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from cyber_agent.api.dependencies import services
    from cyber_agent.api.errors import install_errors
    from cyber_agent.api.routes import projects as project_routes
    from cyber_agent.core.runs.coordinator import RunCoordinator

    coord = report_rig.coordinator
    coord.events = lambda *args, **kwargs: RunCoordinator.events(coord, *args, **kwargs)
    run_id = pi_report.start_report(coord, PROJECT_A, "m", load_profile("src-generic"))
    raw = {"id": 9001, "seq": 3, "attempt": 2, "kind": "tool_use", "tool_name": "report_trajectory", "content": "source Run", "call_id": "actual", "recorded_at": "now"}
    coord.client.get_events.return_value = [raw]
    app = FastAPI()
    install_errors(app)
    app.include_router(reports.router)
    app.include_router(project_routes.router)
    app.dependency_overrides[services] = lambda: report_rig
    encoded = run_id.replace("/", "%2F")
    with TestClient(app) as client:
        latest = client.get(f"/api/projects/{PROJECT_A}/report/runs/latest")
        assert latest.status_code == 200
        assert latest.json()["run_id"] == run_id and latest.json()["profile_id"] == "src-generic"
        # The report UI reads the generic Run events: seq, attempt and call_id intact.
        events = client.get(f"/api/projects/{PROJECT_A}/runs/{encoded}/events?since=0&limit=200")
        assert events.json()["events"] == [raw]
        assert coord.client.get_events.call_args.kwargs == {"since": 0, "limit": 200}
        assert client.get(f"/api/projects/{PROJECT_B}/runs/{encoded}/events").status_code == 404
    coord.client.create_run.assert_called_once()  # Viewing never creates model work.


@pytest.mark.parametrize("environment_id,status,empty", [
    (None, "queued", True), (None, "cancelled", True), ("env", "queued", False), (None, "running", False),
])
def test_events_of_a_run_the_dispatcher_never_created_are_empty(report_rig, environment_id, status, empty):
    import httpx

    from cyber_agent.core.runs.coordinator import RunCoordinator

    coord = report_rig.coordinator
    run_id = pi_report.start_report(coord, PROJECT_A, "m")
    with coord.database.transaction() as conn:
        conn.execute(update(project_runs).where(project_runs.c.run_id == run_id).values(
            status=status, environment_id=environment_id))
    missing = httpx.Response(404, request=httpx.Request("GET", "http://dispatcher/events"))
    coord.client.get_events.side_effect = httpx.HTTPStatusError("missing", request=missing.request, response=missing)
    if empty:
        assert RunCoordinator.events(coord, PROJECT_A, run_id) == []
    else:
        with pytest.raises(httpx.HTTPStatusError):
            RunCoordinator.events(coord, PROJECT_A, run_id)


def test_draft_survives_interruption_and_finalizes_by_immutable_reference(report_rig):
    coord = report_rig.coordinator
    run_id = pi_report.start_report(coord, PROJECT_A, "m")
    with coord.database.connection() as conn:
        run = get_run(conn, run_id)
    coord.client.get_run.return_value = SimpleNamespace(status=SimpleNamespace(value="running"), attempts=[SimpleNamespace(attempt=1)])
    invocation = LiveToolInvocation(run_id=run_id, correlation=run.spec.correlation, attempt=1,
        tool_call_id="draft-1", tool_name="save_report_draft", arguments={"section": "report", "order": 1, "markdown": REPORT})
    receipt = pi_report.read_material(coord, invocation)
    assert receipt == pi_report.read_material(coord, invocation)
    assert storage.load_report(PROJECT_A) is None
    assert storage.load_report_draft(PROJECT_A, run_id)["markdown"] == REPORT.strip() + "\n"
    result = ResultSubmission(tool_name="submit_report", arguments={"draft_revision": receipt["draft_revision"]})
    callback = ResultCallback(delivery_id="draft-result", run_id=run_id, attempt=1, submission_id="draft-result", correlation=run.spec.correlation, result=result, payload_sha256=canonical_sha256(result))
    assert coord.results.receive(callback).accepted
    assert storage.load_report(PROJECT_A)["markdown"] == REPORT.strip() + "\n"


def test_successful_report_survives_deleted_drafts_and_callback_retries(report_rig, monkeypatch):
    coord = report_rig.coordinator
    run_id = pi_report.start_report(coord, PROJECT_A, "m", allow_reproduction=False)
    with coord.database.connection() as conn:
        run = get_run(conn, run_id)
    draft = storage.save_report_draft(
        PROJECT_A, run_id, "main", 0, REPORT, call_id="saved-1", attempt=1,
    )
    result = ResultSubmission(
        tool_name="submit_report", arguments={"draft_revision": draft["revision"]},
    )
    submitted = run.model_copy(update={"result": result, "status": "result_committing"})
    snapshot = Mock(wraps=coord.database.snapshot)
    monkeypatch.setattr(coord.database, "snapshot", snapshot)
    saved = pi_report.commit_report(coord.database, submitted)
    assert saved["submission_sha256"] == canonical_sha256(result)
    snapshot.assert_called_once_with()
    unexpected = Mock(side_effect=AssertionError("must use the original published version"))
    monkeypatch.setattr(storage, "load_report_draft", unexpected)
    monkeypatch.setattr(pi_report.artifacts, "list_artifacts", unexpected)
    monkeypatch.setattr(coord.database, "snapshot", unexpected)
    assert pi_report.commit_report(coord.database, submitted) == saved
    succeeded = submitted.model_copy(update={"status": "succeeded"})
    assert reports.run_view(succeeded)["markdown"] == saved["markdown"]
    different = ResultSubmission(
        tool_name="submit_report", arguments={"draft_revision": "f" * 32},
    )
    with pytest.raises(storage.CorruptReport, match="different submission"):
        pi_report.commit_report(coord.database, submitted.model_copy(update={"result": different}))
    assert storage.load_report(PROJECT_A) == saved
    unexpected.assert_not_called()


def test_draft_sections_replace_without_duplication_and_keep_old_revision(tmp_path):
    run_id = PROJECT_A + "/report/" + "c" * 32
    def save(section, order, text, call):
        return storage.save_report_draft(PROJECT_A, run_id, section, order, text, call_id=call, attempt=1, data_dir=tmp_path)
    old = save("intro", 0, "# Original", "one")
    save("finding", 10, "## Finding\nVerified evidence", "two")
    current = save("intro", 0, "# Revised", "three")
    assert current["markdown"] == "# Revised\n\n## Finding\nVerified evidence\n"
    assert storage.load_report_draft(PROJECT_A, run_id, revision=old["revision"], data_dir=tmp_path)["markdown"] == "# Original\n"
    with pytest.raises(ValueError, match="another payload"):
        save("intro", 0, "# Changed retry", "one")
    assert storage.load_report_draft(PROJECT_A, run_id, namespace="foreign", data_dir=tmp_path) is None


@pytest.mark.parametrize("profile_id", ["project-summary", "src-generic"])
def test_shared_prompt_renders_profile_once_without_expanding_project_data(report_rig, profile_id):
    coord = report_rig.coordinator
    with coord.database.transaction() as conn:
        conn.execute(update(projects).where(projects.c.id == PROJECT_A).values(title="Literal {{REPORT_PROFILE}}"))
    run_id = pi_report.start_report(coord, PROJECT_A, "m", load_profile(profile_id))
    with coord.database.connection() as conn:
        run = get_run(conn, run_id)
    prompt = run.spec.prompt.text
    assert "Literal {{REPORT_PROFILE}}" in prompt
    assert "{{PROJECT_CONTEXT}}" not in prompt
    assert f'"id": "{profile_id}"' in prompt
    assert "draft_revision" in prompt
    assert "markdown 参数" not in prompt


def test_cancel_during_remote_attempt_check_blocks_draft_write(report_rig):
    coord = report_rig.coordinator
    run_id = pi_report.start_report(coord, PROJECT_A, "m")
    with coord.database.connection() as conn:
        run = get_run(conn, run_id)
    def remote_check(_):
        with coord.database.transaction() as conn:
            conn.execute(update(project_runs).where(project_runs.c.run_id == run_id).values(context_json={**run.context, "cancel_requested": True}))
        return SimpleNamespace(status=SimpleNamespace(value="running"), attempts=[SimpleNamespace(attempt=1)])
    coord.client.get_run.side_effect = remote_check
    invocation = LiveToolInvocation(run_id=run_id, correlation=run.spec.correlation, attempt=1,
        tool_call_id="cancelled-draft", tool_name="save_report_draft", arguments={"section": "intro", "order": 0, "markdown": REPORT})
    with pytest.raises(RunConflict, match="no longer authorized"):
        pi_report.read_material(coord, invocation)
    assert storage.load_report_draft(PROJECT_A, run_id) is None


@pytest.mark.parametrize("existing", [False, True])
def test_draft_retry_recovers_interrupted_pointer_without_rolling_back(tmp_path, monkeypatch, existing):
    run_id = PROJECT_A + "/report/" + "d" * 32
    def save(text, call):
        return storage.save_report_draft(PROJECT_A, run_id, "intro", 0, text, call_id=call, attempt=1, data_dir=tmp_path)
    previous = save("# Before", "before") if existing else None
    replace = storage.os.replace
    monkeypatch.setattr(storage.os, "replace", Mock(side_effect=OSError("interrupted")))
    with pytest.raises(OSError):
        save("# Recovered", "recover")
    assert storage.load_report_draft(PROJECT_A, run_id, data_dir=tmp_path) == previous
    monkeypatch.setattr(storage.os, "replace", replace)
    recovered = save("# Recovered", "recover")
    assert storage.load_report_draft(PROJECT_A, run_id, data_dir=tmp_path) == recovered
    newer = save("# Newer", "newer")
    assert save("# Recovered", "recover") == recovered
    assert storage.load_report_draft(PROJECT_A, run_id, data_dir=tmp_path) == newer


def test_final_retry_recovers_interrupted_pointer_without_rolling_back(tmp_path, monkeypatch):
    kwargs = {"data_dir": tmp_path, "generation_id": "e" * 32}
    old = storage.save_report(PROJECT_A, "old", "m", data_dir=tmp_path)
    replace = storage.os.replace
    monkeypatch.setattr(storage.os, "replace", Mock(side_effect=OSError("interrupted")))
    with pytest.raises(OSError):
        storage.save_report(PROJECT_A, REPORT, "m", **kwargs)
    assert storage.load_report(PROJECT_A, data_dir=tmp_path) == old
    monkeypatch.setattr(storage.os, "replace", replace)
    recovered = storage.save_report(PROJECT_A, REPORT, "m", **kwargs)
    assert storage.load_report(PROJECT_A, data_dir=tmp_path) == recovered
    newer = storage.save_report(PROJECT_A, "newer", "m", data_dir=tmp_path)
    storage.save_report(PROJECT_A, REPORT, "m", **kwargs)
    assert storage.load_report(PROJECT_A, data_dir=tmp_path) == newer


def test_report_artifacts_are_archived_copied_and_downloaded_under_project_scope(report_rig):
    import io
    import zipfile

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from cyber_agent.api.dependencies import services
    from cyber_agent.reports import artifacts
    coord = report_rig.coordinator
    first_id = pi_report.start_report(coord, PROJECT_A, "m")
    with coord.database.connection() as conn:
        first = get_run(conn, first_id)
    coord.client.get_run.return_value = SimpleNamespace(status=SimpleNamespace(value="running"), attempts=[SimpleNamespace(attempt=1)])
    original = 'Authorization: original-token\nprint("original PoC")\n'
    call = LiveToolInvocation(run_id=first_id, correlation=first.spec.correlation, attempt=1, tool_call_id="artifact-1", tool_name="save_report_artifact", arguments={"name": "poc.py", "content": original, "source": "original source"})
    assert pi_report.read_material(coord, call)["bytes"] == len(original.encode())
    with coord.database.transaction() as conn:
        conn.execute(update(project_runs).where(project_runs.c.run_id == first_id).values(status="failed"))
    next_id = pi_report.start_report(coord, PROJECT_A, "m")
    with coord.database.connection() as conn:
        current = get_run(conn, next_id)
    assert "poc.py" not in current.spec.prompt.text
    assert "previous_reports" not in current.spec.prompt.text
    call = LiveToolInvocation(run_id=next_id, correlation=current.spec.correlation, attempt=1, tool_call_id="artifact-copy", tool_name="save_report_artifact", arguments={"name": "poc.py", "source_run_id": first_id})
    assert pi_report.read_material(coord, call)["saved"]
    assert artifacts.read_artifact(PROJECT_A, next_id, "poc.py")[1] == original.encode()
    storage.save_report(PROJECT_A, REPORT, "m", generation_id=next_id.rsplit("/", 1)[-1])
    app = FastAPI()
    app.include_router(reports.router)
    app.dependency_overrides[services] = lambda: report_rig
    with TestClient(app) as client:
        response = client.get(f"/api/projects/{PROJECT_A}/report/final/bundle")
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["content-type"] == "application/zip"
        with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
            assert archive.read("poc/poc.py") == original.replace("original-token", "[REDACTED]").encode()
            assert json.loads(archive.read("manifest.json"))["legacy"] is True
        assert client.get(f"/api/projects/{PROJECT_B}/report/final/bundle").status_code == 404
    with coord.database.transaction() as conn:
        conn.execute(update(project_runs).where(project_runs.c.run_id == next_id).values(context_json={**current.context, "cancel_requested": True}))
    with pytest.raises(RunConflict):
        pi_report.read_material(coord, call)


def test_terminal_report_discovers_fallback_workspace_before_project_deletion(report_rig):
    from cyber_agent.core.runs.coordinator import RunCoordinator
    coord = report_rig.coordinator
    run_id = pi_report.start_report(coord, PROJECT_A, "m")
    spec = coord.client.create_run.call_args.args[0]
    with coord.database.transaction() as conn:
        conn.execute(update(project_runs).where(project_runs.c.run_id == run_id).values(status="succeeded", environment_id=None))
    coord.client.get_run.return_value = Run(id=run_id, client_id="cyber-agent", status="succeeded", spec_sha256=canonical_sha256(spec), correlation=spec.correlation, created_at=utc_now(), updated_at=utc_now(), attempts=[{"attempt": 1, "status": "succeeded", "environment_id": "env_history"}])
    RunCoordinator.sync_run(coord, run_id, environment_action="destroy")
    with coord.database.connection() as conn:
        current = get_run(conn, run_id)
    assert current.status == "succeeded" and current.environment_id == "env_history"
    coord.client.cancel_run.assert_not_called()


def test_attachment_tool_bounds_fit_the_live_tool_transport():
    import jsonschema
    schema = next(t["input_schema"] for t in pi_report.tools()[0] if t["name"] == "save_report_artifact")
    jsonschema.validate({"name": "proof.txt", "content": "x" * 32768}, schema)
    jsonschema.validate({"name": "proof.bin", "encoding": "base64", "content": "a" * 131072}, schema)
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate({"name": "proof.txt", "content": "x" * 32769}, schema)
    jsonschema.validate({"name": "proof.bin", "path": "/workspace/artifacts/proof.bin", "submissions": [1, 2]}, schema)
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate({"name": "proof.bin", "path": "proof.bin", "content": "ambiguous"}, schema)


def test_src_callback_requires_each_ready_submission_to_have_an_archived_poc(report_rig):
    from cyber_agent.reports import artifacts
    from tests.unit.test_report_profiles import submission

    coord = report_rig.coordinator
    profile = load_profile("src-generic")
    run_id = pi_report.start_report(coord, PROJECT_A, "m", profile)
    with coord.database.connection() as conn:
        run = get_run(conn, run_id)
    coord.client.get_run.return_value = SimpleNamespace(status=SimpleNamespace(value="running"), attempts=[SimpleNamespace(attempt=1)])
    body = bytes(range(256)) * 1200
    coord.client.read_report_artifact.return_value = body
    call = LiveToolInvocation(run_id=run_id, correlation=run.spec.correlation, attempt=1,
        tool_call_id="poc-file", tool_name="save_report_artifact",
        arguments={"name": "proof.bin", "path": "/workspace/artifacts/proof.bin", "submissions": [1], "poc": True})
    assert pi_report.read_material(coord, call)["bytes"] == len(body)
    coord.client.read_report_artifact.assert_called_once_with(run_id, 1, "/workspace/artifacts/proof.bin")
    assert artifacts.read_artifact(PROJECT_A, run_id, "proof.bin")[1] == body
    markdown = "# SRC 漏洞提交材料\n" + submission(profile, 1) + submission(profile, 2)
    result = ResultSubmission(tool_name="submit_report", arguments={"markdown": markdown})
    callback = ResultCallback(delivery_id="poc-check", run_id=run_id, attempt=1, submission_id="poc-report",
        correlation=run.spec.correlation, result=result, payload_sha256=canonical_sha256(result))
    service = coord.results
    # A shared dependency is included in both bundles but cannot replace a PoC.
    artifacts.save_artifact(PROJECT_A, run_id, "helper.py", b"shared dependency", submissions=[1, 2])
    draft_call = LiveToolInvocation(run_id=run_id, correlation=run.spec.correlation, attempt=1,
        tool_call_id="draft-with-missing-poc", tool_name="save_report_draft",
        arguments={"section": "complete", "order": 0, "markdown": markdown})
    receipt = pi_report.read_material(coord, draft_call)
    assert receipt["saved"] and not receipt["ready"]
    assert "missing archived PoC files: 2" in receipt["validation_error"]
    ack = service.receive(callback)
    assert not ack.accepted and ack.repairable
    assert "missing archived PoC files: 2" in ack.message
    assert "submissions" in ack.message
    assert storage.load_report(PROJECT_A) is None
    # An incomplete candidate can be excluded without pretending its PoC exists.
    gaps = ResultSubmission(tool_name="submit_report", arguments={"markdown": "# SRC 漏洞提交材料\n" + submission(profile, 1) + "## 待补材料\n第二单缺少 PoC。\n"})
    assert pi_report.validate_result(run, gaps)
    artifacts.save_artifact(PROJECT_A, run_id, "second.http", b"GET /api HTTP/1.1\r\nHost: example.test\r\n\r\n", submissions=[2], poc=True)
    draft_call.tool_name = "get_report_draft"
    draft_call.arguments = {}
    assert pi_report.read_material(coord, draft_call)["ready"]
    assert service.receive(callback).accepted
    assert storage.load_report(PROJECT_A)["markdown"] == markdown


def test_http_creates_a_durable_run_with_the_selected_profile(report_rig):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from cyber_agent.api.dependencies import services

    app = FastAPI()
    app.include_router(reports.router)
    app.dependency_overrides[services] = lambda: report_rig
    with TestClient(app) as client:
        response = client.post(f"/api/projects/{PROJECT_A}/report/runs", json={"model_id": "m", "profile_id": "src-generic"})
        assert response.status_code == 200
        view = response.json()
        assert view["status"] == "queued" and view["allow_reproduction"]
        with report_rig.database.connection() as conn:
            run = get_run(conn, view["run_id"])
        assert run.context["report_profile"] == load_profile("src-generic").model_dump(mode="json")
        assert '"require_poc": true' in run.spec.prompt.text
        assert client.get(f"/api/projects/{PROJECT_A}/report/runs/latest").json()["run_id"] == run.run_id
        report_rig.coordinator.client.cancel_run.assert_not_called()


def test_http_rejects_a_report_before_the_project_finishes(report_rig):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from cyber_agent.api.dependencies import services

    with report_rig.database.transaction() as conn:
        conn.execute(update(projects).where(projects.c.id == PROJECT_A).values(status="active"))
    app = FastAPI()
    app.include_router(reports.router)
    app.dependency_overrides[services] = lambda: report_rig
    with TestClient(app) as client:
        response = client.post(f"/api/projects/{PROJECT_A}/report/runs", json={"model_id": "m"})
    assert response.status_code == 409
    assert "已完成、已超时或已失败" in response.json()["detail"]
    report_rig.coordinator.client.create_run.assert_not_called()


def test_dispatcher_file_transfer_preserves_binary_bytes():
    import httpx

    from cyber_agent.core.runs.client import DispatcherClient, DispatcherServerConfig

    body = bytes(range(256)) * 1200
    def handle(request):
        assert request.url.path == "/v1/runs/project/report/run/report-artifact"
        assert dict(request.url.params) == {"attempt": "2", "path": "artifacts/proof.bin"}
        return httpx.Response(200, content=body)

    config = DispatcherServerConfig(base_url="http://dispatcher.test", token="service", callback_token="callback")
    with httpx.Client(base_url=config.base_url, transport=httpx.MockTransport(handle)) as http:
        assert DispatcherClient(config, client=http).read_report_artifact("project/report/run", 2, "artifacts/proof.bin") == body


def test_historical_frozen_profile_does_not_gain_new_poc_requirements(report_rig):
    from tests.unit.test_report_profiles import submission

    coord = report_rig.coordinator
    profile = load_profile("src-generic").model_copy(update={"require_poc": False})
    run_id = pi_report.start_report(coord, PROJECT_A, "m", profile)
    with coord.database.connection() as conn:
        run = get_run(conn, run_id)
    del run.context["report_profile"]["require_poc"]
    result = ResultSubmission(tool_name="submit_report", arguments={"markdown": "# SRC 漏洞提交材料\n" + submission(profile)})
    assert pi_report.validate_result(run, result)


def test_commit_report_freezes_manifest_with_artifacts_traffic_and_outcome_version(report_rig, recorded):  # noqa: F811
    import io
    import zipfile

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from cyber_agent.api.dependencies import services
    from cyber_agent.reports import artifacts

    coord = report_rig.coordinator
    with coord.database.transaction() as conn:
        conn.execute(insert(t.security_findings).values(id=1, project_id=PROJECT_A, title="IDOR"))
        conn.execute(insert(t.investigation_finding_context).values(project_id=PROJECT_A, finding_id=1))
        traffic_evidence.bind(
            conn, PROJECT_A, 1, [traffic_evidence.TrafficRef(traffic_id=eid(1), role="proof")], "run1"
        )
        # Create SQLite-compatible investigation_project_outcomes table and seed outcome v2
        from sqlalchemy import text

        conn.execute(
            text(
                "CREATE TABLE IF NOT EXISTS investigation_project_outcomes ("
                "pk_id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "project_id TEXT NOT NULL, "
                "version INTEGER NOT NULL, "
                "run_status TEXT NOT NULL, "
                "goal_outcome TEXT NOT NULL, "
                "summary_json JSON NOT NULL, "
                "finding_reviews_json JSON NOT NULL, "
                "parent_version INTEGER, "
                "reason TEXT, "
                "created_by TEXT NOT NULL, "
                "created_at DATETIME NOT NULL)"
            )
        )
        conn.execute(
            insert(t.investigation_project_outcomes).values(
                project_id=PROJECT_A,
                version=2,
                run_status="completed",
                goal_outcome="converged",
                summary_json={"reported_count": 1},
                finding_reviews_json=[],
                parent_version=1,
                reason="completed",
                created_by="system",
                created_at=utc_now(),
            )
        )

    run_id = pi_report.start_report(coord, PROJECT_A, "m")
    with coord.database.connection() as conn:
        run = get_run(conn, run_id)
    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe\x00"
    artifacts.save_artifact(
        PROJECT_A,
        run_id,
        "repro.py",
        b"Authorization: Bearer secret-poc-token-123\nprint('repro')\n",
        source="workspace:/poc/repro.py",
        poc=True,
        submissions=[1],
    )
    artifacts.save_artifact(PROJECT_A, run_id, "proof.png", png_bytes, source="workspace:/poc/proof.png")

    report_md = (
        "# 项目安全报告\n"
        "## 概述\n"
        + "接口携带 Bearer 令牌但未校验权限，依据原工作区材料说明验证范围与已知限制。" * 8
        + "\n## 发现与验证\nCookie: HttpOnly 属性缺失\n"
        "## 修复与限制\n按证据修复并复核。\n"
    )
    result = ResultSubmission(tool_name="submit_report", arguments={"markdown": report_md})
    callback = ResultCallback(
        delivery_id="freeze-delivery-1",
        run_id=run_id,
        attempt=1,
        submission_id="freeze-report-1",
        correlation=run.spec.correlation,
        result=result,
        payload_sha256=canonical_sha256(result),
    )
    assert coord.results.receive(callback).accepted

    saved = storage.load_report(PROJECT_A)
    assert saved["outcome_version"] == 2
    assert saved["frozen_file_count"] == 4  # 2 artifacts + 2 traffic files (req + resp)
    assert len(saved["frozen_manifest_sha256"]) == 64
    assert storage.has_frozen_manifest(PROJECT_A, saved["revision"])

    # Export immediately from the frozen manifest (both direct and via HTTP routes!)
    ext_zip_bytes = artifacts.export_frozen_bundle(PROJECT_A, revision=saved["revision"])
    with zipfile.ZipFile(io.BytesIO(ext_zip_bytes)) as zf:
        manifest = json.loads(zf.read("manifest.json"))
        assert manifest["delivery_mode"] == "external_delivery"
        assert manifest["outcome_version"] == 2
        assert manifest["report_revision"] == saved["revision"]
        assert "poc/repro.py" in zf.namelist()
        assert "poc/proof.png" in zf.namelist()
        assert "evidence/1/1/request.http" in zf.namelist()
        assert "evidence/1/1/response.http" in zf.namelist()
        assert zf.read("poc/proof.png") == png_bytes
        assert b"secret-poc-token-123" not in zf.read("poc/repro.py")
        assert b"P@ssw0rd" not in zf.read("evidence/1/1/request.http")

    app = FastAPI()
    app.include_router(reports.router)
    app.dependency_overrides[services] = lambda: report_rig
    with TestClient(app) as client:
        # /report/final/bundle serves the frozen external_delivery bundle automatically
        final_resp = client.get(f"/api/projects/{PROJECT_A}/report/final/bundle")
        assert final_resp.status_code == 200
        with zipfile.ZipFile(io.BytesIO(final_resp.content)) as zf:
            assert json.loads(zf.read("manifest.json"))["delivery_mode"] == "external_delivery"
            assert b"secret-poc-token-123" not in zf.read("poc/repro.py")

        # /report/revisions/{revision}/bundle serves both external_delivery and internal_audit
        rev_ext = client.get(f"/api/projects/{PROJECT_A}/report/revisions/{saved['revision']}/bundle")
        assert rev_ext.status_code == 200
        assert rev_ext.content == ext_zip_bytes

        rev_int = client.get(
            f"/api/projects/{PROJECT_A}/report/revisions/{saved['revision']}/bundle?delivery_mode=internal_audit"
        )
        assert rev_int.status_code == 200
        with zipfile.ZipFile(io.BytesIO(rev_int.content)) as zf:
            assert b"secret-poc-token-123" in zf.read("poc/repro.py")


def test_report_material_file_handles_binary_and_missing_artifacts(report_rig):
    import base64

    from cyber_agent.reports import agent_report, artifacts

    coord = report_rig.coordinator
    run_id = pi_report.start_report(coord, PROJECT_A, "m")
    generation = run_id.rsplit("/", 1)[-1]
    binary_data = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe\x00\x01"
    artifacts.save_artifact(PROJECT_A, run_id, "shot.png", binary_data, source="workspace:/shot.png")

    with coord.database.connection() as conn:
        raw = agent_report.read_material(conn, PROJECT_A, "FILE", f"report/{generation}/shot.png")
        payload = json.loads(raw)
        assert payload["binary"] is True
        assert payload["name"] == "shot.png"
        assert payload["bytes"] == len(binary_data)
        assert payload["encoding"] == "base64"
        assert base64.b64decode(payload["base64_preview"]) == binary_data
        assert payload["truncated"] is False

        with pytest.raises(ValueError, match="不存在"):
            agent_report.read_material(conn, PROJECT_A, "FILE", f"report/{generation}/missing.txt")


def test_commit_report_retries_after_archive_failure_then_keeps_saved_summary(report_rig, monkeypatch):
    from cyber_agent.reports import artifacts

    coord = report_rig.coordinator
    run_id = pi_report.start_report(coord, PROJECT_A, "m", allow_reproduction=False)
    with coord.database.connection() as conn:
        run = get_run(conn, run_id)
    report = "# 月度交付报告\n## 概述\n" + "已归档本月校对及变更记录。" * 20 + "\n## 备注\n下一版补充。\n"
    result = ResultSubmission(tool_name="submit_report", arguments={"markdown": report})
    run = SimpleNamespace(run_id=run_id, project_id=PROJECT_A, spec=run.spec, context=run.context, result=result)
    prior = storage.save_report(PROJECT_A, REPORT, "previous", artifact_files=[])
    exporter = Mock(side_effect=OSError("temporary read failure"))
    monkeypatch.setattr(traffic_evidence, "export_files", exporter)
    with pytest.raises(OSError, match="temporary read failure"):
        pi_report.commit_report(coord.database, run)
    assert storage.load_report(PROJECT_A) == prior
    exporter.side_effect = None
    exporter.return_value = []
    saved = pi_report.commit_report(coord.database, run)
    assert saved["completion_summary"]["run_status"] == "completed"
    with coord.database.transaction() as conn:
        conn.execute(update(projects).where(projects.c.id == PROJECT_A).values(status="active"))
    exporter.side_effect = AssertionError("must not re-read project data on recovery")
    assert pi_report.commit_report(coord.database, run) == saved
    assert exporter.call_count == 2
    payload = json.loads(reports.saved_report(PROJECT_A, report_rig).body)
    assert payload["completion_summary_source"] == "report_snapshot"
    assert payload["completion_summary"] == saved["completion_summary"]
    assert artifacts.export_frozen_bundle(PROJECT_A) == reports.download_report_bundle(PROJECT_A, report_rig).body
