import io
import json
import tarfile
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from dispatcher_contracts import canonical_sha256
from fastapi.testclient import TestClient
from sqlalchemy import insert, select, update

from agent_dispatcher.api.app import create_app
from agent_dispatcher.persistence import agent_runs, environments, utcnow
from agent_dispatcher.runs.paths import RunPaths
from agent_dispatcher.runs.resume import MAX_SESSION_BYTES, check_many
from agent_dispatcher.runs.service import RunService
from agent_dispatcher.runtimes.docker.runtime import (
    LABEL_CLIENT,
    LABEL_DEPLOYMENT,
    LABEL_IDENTITY,
    LABEL_MANAGED,
    LABEL_NAMESPACE,
    LABEL_SPEC_HASH,
    DockerRuntime,
)
from agent_dispatcher.runtimes.router import RuntimeRouter


@pytest.fixture
def resume_fixture(database, config, run_spec):
    service = RunService(database, config)
    service.create(run_spec, client_id="cyber-agent")
    paths = RunPaths.for_attempt(run_spec.run_id, 1)
    ref = dict(id="session-test", initialized=True, environment_id="env-test",
               external_id="a" * 64, path=paths.home + "/.pi/agent/dispatcher/session.jsonl",
               home=paths.home, cwd=paths.work)
    now = utcnow()
    with database.transaction() as conn:
        conn.execute(update(agent_runs).where(agent_runs.c.id == run_spec.run_id).values(
            status="failed", llm_session_json=json.dumps(ref)))
        conn.execute(insert(environments).values(
            id=ref["environment_id"], namespace=config.namespace, client_id="cyber-agent",
            runtime_kind="docker", runtime_profile=run_spec.runtime.profile,
            environment_key_sha256=DockerRuntime.key_hash("cyber-agent", run_spec.runtime.environment_key),
            deployment_id=config.deployment_id, state="stopped", external_id=ref["external_id"],
            spec_sha256=canonical_sha256(run_spec.runtime), created_at=now, updated_at=now,
            last_used_at=now,
        ))
    client = Mock()
    client.api.timeout = 60
    runtime = DockerRuntime(database, config, client=client)
    identity = runtime.external_identity("cyber-agent", run_spec.runtime.environment_key)
    container = Mock()
    container.attrs = {
        "Id": ref["external_id"], "Name": "/" + identity,
        "Config": {"Labels": {
            LABEL_MANAGED: "true", LABEL_CLIENT: "cyber-agent", LABEL_NAMESPACE: config.namespace,
            LABEL_DEPLOYMENT: config.deployment_id, LABEL_SPEC_HASH: canonical_sha256(run_spec.runtime),
            LABEL_IDENTITY: identity,
        }},
        "State": {"Status": "exited", "Running": False, "Paused": False, "Restarting": False},
    }
    client.containers.get.return_value = container
    content = (json.dumps(dict(type="session", version=3, id=ref["id"], cwd=ref["cwd"])) + "\n"
               + json.dumps(dict(type="message", id="msg-1", message={"role": "user"})) + "\n").encode()

    def archive(data=content, kind=tarfile.REGTYPE, linkname=""):
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w") as tar:
            info = tarfile.TarInfo("session.jsonl")
            info.type, info.linkname = kind, linkname
            info.size = len(data) if kind == tarfile.REGTYPE else 0
            tar.addfile(info, io.BytesIO(data) if info.size else None)
        container.get_archive.side_effect = lambda path: (
            iter([output.getvalue()]), {"size": len(data), "mode": 0o100600, "linkTarget": ""},
        )

    archive()
    router = RuntimeRouter(database, runtime, namespace=config.namespace)
    daemon = SimpleNamespace(runtime=router, service=service, start=Mock(), close=Mock())
    api = TestClient(create_app(config, database=database, daemon=daemon))
    headers = {"Authorization": "Bearer client-secret", "X-Dispatcher-Namespace": config.namespace}
    return SimpleNamespace(service=service, config=config, spec=run_spec, ref=ref, runtime=router,
                           container=container, docker=client, archive=archive, content=content,
                           api=api, headers=headers, database=database)


def check(f):
    return check_many(f.service, f.runtime, [f.spec.run_id], "cyber-agent").checks[0]


def test_stopped_container_check_is_read_only_and_route_not_greedy(resume_fixture):
    f = resume_fixture
    def rows():
        with f.database.connection() as conn:
            return ([dict(row) for row in conn.execute(select(agent_runs)).mappings()],
                    [dict(row) for row in conn.execute(select(environments)).mappings()])
    before = rows()
    response = f.api.post("/v1/runs/resume-check", headers=f.headers, json={"run_ids": [f.spec.run_id]})
    assert response.status_code == 200, response.text
    assert response.json() == {"checks": [dict(run_id=f.spec.run_id, recoverable=True, reason=None,
           session_id=f.ref["id"], environment_id=f.ref["environment_id"], external_id=f.ref["external_id"])]}
    assert response.headers["cache-control"] == "no-store"
    assert rows() == before
    f.container.start.assert_not_called()
    f.container.exec_run.assert_not_called()
    f.container.put_archive.assert_not_called()
    f.docker.containers.create.assert_not_called()
    assert f.docker.api.timeout == 60


@pytest.mark.parametrize("status", ["succeeded", "yielded", "cancelled"])
def test_terminal_parent_sessions_supported(resume_fixture, status):
    f = resume_fixture
    with f.database.transaction() as conn:
        conn.execute(update(agent_runs).where(agent_runs.c.id == f.spec.run_id).values(status=status))
    assert check(f).recoverable


def test_retry_uses_original_session_reference(resume_fixture):
    f = resume_fixture
    retry = f.spec.model_copy(update={"run_id": f.spec.run_id + "/retry-1", "resume_session_from": f.spec.run_id})
    f.service.create(retry, client_id="cyber-agent")
    with f.database.transaction() as conn:
        conn.execute(update(agent_runs).where(agent_runs.c.id == retry.run_id).values(status="failed"))
    result = check_many(f.service, f.runtime, [retry.run_id], "cyber-agent").checks[0]
    assert result.recoverable and result.session_id == f.ref["id"]


@pytest.mark.parametrize("change,reason", [
    ({"initialized": False}, "session_not_initialized"),
    ({"external_id": "b" * 64}, "session_environment_mismatch"),
    ({"environment_id": "env-missing"}, "environment_missing"),
    ({"path": "/etc/passwd"}, "session_path_invalid"),
])
def test_reference_failures(resume_fixture, change, reason):
    f = resume_fixture
    with f.database.transaction() as conn:
        conn.execute(update(agent_runs).where(agent_runs.c.id == f.spec.run_id).values(
            llm_session_json=json.dumps({**f.ref, **change})))
    assert check(f).reason == reason
    f.container.get_archive.assert_not_called()


@pytest.mark.parametrize("state", ["destroyed", "creating", "error"])
def test_invalid_environment_states(resume_fixture, state):
    f = resume_fixture
    with f.database.transaction() as conn:
        conn.execute(update(environments).values(state=state))
    assert check(f).reason == "environment_not_resumable"


@pytest.mark.parametrize("label", [LABEL_CLIENT, LABEL_DEPLOYMENT, LABEL_NAMESPACE, LABEL_IDENTITY, LABEL_SPEC_HASH, LABEL_MANAGED])
def test_container_identity_mismatch(resume_fixture, label):
    f = resume_fixture
    f.container.attrs["Config"]["Labels"][label] = "wrong"
    assert check(f).reason == "container_identity_mismatch"
    f.container.get_archive.assert_not_called()


@pytest.mark.parametrize("content,reason", [
    (b"not json\n", "session_jsonl_invalid"),
    (b'{"type":"session","version":3,"id":"wrong"}\n', "session_header_mismatch"),
    (b"{}\n", "session_jsonl_invalid"),
    (b"\xff\n", "session_jsonl_invalid"),
    (b"", "session_file_invalid"),
])
def test_invalid_jsonl_cannot_pass_on_file_existence(resume_fixture, content, reason):
    f = resume_fixture
    f.archive(content)
    assert check(f).reason == reason


def test_symlink_rejected(resume_fixture):
    f = resume_fixture
    f.archive(b"x", kind=tarfile.SYMTYPE, linkname="/etc/passwd")
    assert check(f).reason == "session_file_invalid"


def test_oversized_file_rejected_before_reading(resume_fixture):
    f = resume_fixture
    stream = Mock()
    f.container.get_archive.side_effect = lambda _: (stream, {"size": MAX_SESSION_BYTES + 1})
    assert check(f).reason == "session_file_invalid"
    stream.close.assert_called_once()


def test_missing_container_is_structured(resume_fixture):
    from docker.errors import NotFound
    f = resume_fixture
    f.docker.containers.get.side_effect = NotFound("missing")
    assert check(f).reason == "container_missing"


def test_live_ready_container_supported_without_exec(resume_fixture):
    f = resume_fixture
    f.container.attrs["State"].update(Status="running", Running=True)
    assert check(f).recoverable
    f.container.exec_run.assert_not_called()


def test_batch_auth_and_namespace(resume_fixture):
    f = resume_fixture
    for headers, code in [({}, 401), ({**f.headers, "X-Dispatcher-Namespace": "foreign"}, 409)]:
        response = f.api.post("/v1/runs/resume-check", headers=headers, json={"run_ids": [f.spec.run_id]})
        assert response.status_code == code
    with f.database.transaction() as conn:
        conn.execute(update(agent_runs).values(client_id="foreign"))
    response = f.api.post("/v1/runs/resume-check", headers=f.headers, json={"run_ids": [f.spec.run_id]})
    assert response.status_code == 404
    f.container.get_archive.assert_not_called()


def test_unknown_batch_member_authorized_before_any_probe(resume_fixture):
    f = resume_fixture
    response = f.api.post("/v1/runs/resume-check", headers=f.headers,
                          json={"run_ids": [f.spec.run_id, "missing"]})
    assert response.status_code == 404
    f.container.get_archive.assert_not_called()


@pytest.mark.parametrize("change", [
    {"Status": "paused", "Paused": True},
    {"Status": "restarting", "Restarting": True},
    {"Status": "dead", "Dead": True},
    {"Status": "running", "Running": True, "Health": {"Status": "unhealthy"}},
])
def test_unsafe_container_states_rejected(resume_fixture, change):
    f = resume_fixture
    f.container.attrs["State"].update(change)
    assert check(f).reason == "container_not_resumable"
    f.container.get_archive.assert_not_called()


def test_stale_container_id_rejected(resume_fixture):
    f = resume_fixture
    f.container.attrs["Id"] = "b" * 64
    assert check(f).reason == "container_identity_mismatch"


def test_frozen_runtime_change_cannot_pass(resume_fixture):
    f = resume_fixture
    with f.database.transaction() as conn:
        conn.execute(update(environments).values(spec_sha256="0" * 64))
    assert check(f).reason == "runtime_spec_mismatch"
    f.container.get_archive.assert_not_called()


def test_cross_client_environment_ref_rejected(resume_fixture):
    f = resume_fixture
    with f.database.transaction() as conn:
        conn.execute(update(environments).values(client_id="foreign"))
    assert check(f).reason == "environment_missing"
    f.container.get_archive.assert_not_called()


def test_cross_namespace_run_is_not_found(resume_fixture):
    f = resume_fixture
    with f.database.transaction() as conn:
        conn.execute(update(agent_runs).values(namespace="foreign"))
    response = f.api.post("/v1/runs/resume-check", headers=f.headers, json={"run_ids": [f.spec.run_id]})
    assert response.status_code == 404
    f.container.get_archive.assert_not_called()


def test_archive_stream_is_bounded(resume_fixture):
    f = resume_fixture
    f.container.get_archive.side_effect = lambda _: (
        iter([b"x" * (MAX_SESSION_BYTES + 64 * 1024 + 1)]), {"size": 100, "mode": 0o100600},
    )
    assert check(f).reason == "session_file_size_invalid"


def test_session_change_during_inspection_rejected(resume_fixture):
    f = resume_fixture
    original = f.container.get_archive.side_effect
    def changed(path):
        with f.database.transaction() as conn:
            conn.execute(update(agent_runs).values(llm_session_json="{}"))
        return original(path)
    f.container.get_archive.side_effect = changed
    assert check(f).reason == "resume_state_changed"
