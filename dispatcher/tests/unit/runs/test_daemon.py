from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from agent_dispatcher.api import create_app
from agent_dispatcher.runs.daemon import DispatcherDaemon


@pytest.fixture
def daemon(config, database):
    from agent_dispatcher.runs.service import RunService

    real = RunService(database, config)
    service = Mock(database=database, pool=real.pool, scope=real.scope)
    instance = DispatcherDaemon(service, config, Mock(), callbacks=Mock())
    yield instance
    instance.close()


def test_daemon_retries_after_database_disconnect(daemon, caplog):
    daemon.stop_event = Mock()
    daemon.stop_event.is_set.side_effect = [False, False, False, False, True]
    daemon.service.claim_next.side_effect = [
        OperationalError("SELECT private_payload", {}, Exception("private-secret")),
        None,
    ]
    daemon.run()
    assert daemon.service.claim_next.call_count == 2
    assert daemon.stop_event.wait.call_count == 2
    daemon.stop_event.wait.assert_called_with(daemon.config.poll_interval_seconds)
    assert "OperationalError" in caplog.text
    assert "private_payload" not in caplog.text
    assert "private-secret" not in caplog.text


@pytest.mark.parametrize("alive", [None, False, True])
def test_health_detects_missing_or_dead_daemon(daemon, config, database, alive):
    if alive is not None:
        daemon.thread = Mock()
        daemon.thread.is_alive.return_value = alive
    # Do not start the lifespan: model the daemon's actual liveness explicitly.
    app = create_app(config, database=database, daemon=daemon)
    response = TestClient(app).get("/health")
    if alive:
        assert response.status_code == 200
        assert response.json() == {"status": "ok"}
    else:
        assert response.status_code == 503
        assert response.json()["reason"] == "dispatcher_daemon_not_running"
