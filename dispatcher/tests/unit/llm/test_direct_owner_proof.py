from unittest.mock import Mock

import pytest
from docker.errors import NotFound
from requests.exceptions import Timeout

from agent_dispatcher.llm import leases


def owner():
    return {"backend_identity": {"kind": "docker", "daemon_id": "daemon-A"}, "owner_external_id": "a" * 64}


def test_deleted_exact_http_owner_releases_after_backend_recheck(monkeypatch):
    client = Mock()  # DockerClient has close(), but is not a context manager.
    client.info.return_value = {"ID": "daemon-A"}
    client.api.inspect_container.side_effect = NotFound("gone")
    monkeypatch.setattr("docker.from_env", lambda: client)
    assert leases.direct_owner_dead(owner())
    client.api.inspect_container.assert_called_once_with("a" * 64)
    assert client.info.call_count == 2
    client.close.assert_called_once()


@pytest.mark.parametrize("failure", [None, Timeout("offline")])
def test_existing_or_unreachable_http_owner_keeps_slot(monkeypatch, failure):
    client = Mock()
    client.info.return_value = {"ID": "daemon-A"}
    client.api.inspect_container.side_effect = failure
    monkeypatch.setattr("docker.from_env", lambda: client)
    assert not leases.direct_owner_dead(owner())
    client.close.assert_called_once()


def test_changed_backend_cannot_authorize_http_recovery(monkeypatch):
    client = Mock()
    client.info.side_effect = [{"ID": "daemon-A"}, {"ID": "daemon-B"}]
    client.api.inspect_container.side_effect = NotFound("gone")
    monkeypatch.setattr("docker.from_env", lambda: client)
    assert not leases.direct_owner_dead(owner())


def test_http_binding_records_full_container_and_process_identity(monkeypatch):
    client = Mock()
    host = "a" * 12
    client.api.inspect_container.return_value = {"Id": "a" * 64, "Config": {"Hostname": host}}
    client.info.return_value = {"ID": "daemon-A"}
    monkeypatch.setattr("docker.from_env", lambda: client)
    monkeypatch.setattr(leases.sys, "platform", "linux")
    monkeypatch.setattr(leases.socket, "gethostname", lambda: host)
    monkeypatch.setattr(leases, "direct_process_identity", lambda pid: {"starttime": "123", "boot_id": "boot"})
    result = leases.direct_owner_binding()
    assert result["owner_external_id"] == "a" * 64
    assert result["backend_identity"] == owner()["backend_identity"]
    assert result["process_identity"]["starttime"] == "123"
    client.close.assert_called_once()


@pytest.mark.parametrize("identity", ["malformed", {}, {"boot_id": "boot"}, {"starttime": "123", "boot_id": ""}])
def test_incomplete_process_identity_cannot_release_a_live_pid(monkeypatch, identity):
    monkeypatch.setattr(leases.socket, "gethostname", lambda: "host")
    monkeypatch.setattr(leases.uuid, "getnode", lambda: 123)
    monkeypatch.setattr(leases, "direct_pid_scope", lambda: "pid-scope")
    monkeypatch.setattr(leases.os, "kill", lambda *_: None)
    monkeypatch.setattr(leases, "direct_process_identity", lambda _: {"starttime": "456", "boot_id": "boot"})
    assert not leases.direct_owner_dead({"host": "host", "host_node": "123", "pid_scope": "pid-scope", "pid": 1, "process_identity": identity})


def test_reused_pid_is_proven_by_complete_recorded_identity(monkeypatch):
    monkeypatch.setattr(leases.socket, "gethostname", lambda: "host")
    monkeypatch.setattr(leases.uuid, "getnode", lambda: 123)
    monkeypatch.setattr(leases, "direct_pid_scope", lambda: "pid-scope")
    monkeypatch.setattr(leases.os, "kill", lambda *_: None)
    identity = {"starttime": "123", "boot_id": "boot"}
    monkeypatch.setattr(leases, "direct_process_identity", lambda _: identity)
    ref = {"host": "host", "host_node": "123", "pid_scope": "pid-scope", "pid": 1, "process_identity": identity}
    assert not leases.direct_owner_dead(ref)
    monkeypatch.setattr(leases, "direct_process_identity", lambda _: {**identity, "starttime": "456"})
    assert leases.direct_owner_dead(ref)
    monkeypatch.setattr(leases, "direct_process_identity", lambda _: {"starttime": "456", "boot_id": ""})
    assert not leases.direct_owner_dead(ref)
    ref["process_identity"] = {**identity, "additional_metadata": "ignored"}
    monkeypatch.setattr(leases, "direct_process_identity", lambda _: identity)
    assert not leases.direct_owner_dead(ref)
