"""Owned startup resources unwind completely, including DAST and PoC scenarios."""

from types import SimpleNamespace

import pytest

from cyber_agent import app as module
from cyber_agent.core.projects.models import ProjectType
from cyber_agent.core.runs.client import DispatcherServerConfig

SCENES = [
    ("DastScenario", ProjectType.DAST, "dast"),
]


def rig(
    monkeypatch, *, fail=None, fail_close=None, owned_db=False, external_admin=False
):
    events = []
    resources = {}

    def resource(name, **fields):
        if fail == name:
            raise RuntimeError("construct-" + name)
        started = [False]

        def close():
            events.append(name)
            if fail_close == name:
                raise RuntimeError("closing-" + name)

        value = SimpleNamespace(
            close=close,
            start=lambda: started.__setitem__(0, True),
            thread=SimpleNamespace(is_alive=lambda: started[0]),
            **fields,
        )
        resources[name] = value
        return value

    for symbol, kind, name in SCENES:
        monkeypatch.setattr(
            module,
            symbol,
            lambda *a, _name=name, _kind=kind, **kw: resource(
                _name, project_type=_kind, read_only=False, recover_graphs=lambda: None
            ),
        )
    db = SimpleNamespace(
        namespace="fixture",
        verify_schema=lambda: None,
        dispose=lambda: events.append("database"),
    )
    monkeypatch.setattr(module, "Database", lambda *a, **kw: db)
    monkeypatch.setenv("CYBER_AGENT_DATABASE_URL", "mysql+pymysql://local-only/fixture")
    monkeypatch.setattr(
        "cyber_agent.api.history.register_read_endpoint", lambda *a: None
    )
    monkeypatch.setattr(module, "ModelAdminClient", lambda *a: resource("model-admin"))
    external = resource("external-admin") if external_admin else None
    monkeypatch.setattr(
        module,
        "RunCoordinator",
        lambda *a, **kw: resource(
            "coordinator", results=SimpleNamespace(recover_pending=lambda: None)
        ),
    )
    for symbol in [
        "ProjectService",
        "SecurityRepository",
        "ModelSettingsStore",
    ]:
        monkeypatch.setattr(module, symbol, lambda *a: SimpleNamespace())
    config = DispatcherServerConfig(
        base_url="http://fixture.invalid",
        token="client",
        callback_token="callback",
        admin_token="local-test-admin",
        namespace="fixture",
    )
    args = dict(
        database=None if owned_db else db,
        config=config,
        model_admin_client=external,
    )
    return SimpleNamespace(events=events, args=args, resources=resources, db=db)


@pytest.mark.parametrize("start", [False, True])
@pytest.mark.parametrize(
    "owned_db,external_admin", [(False, False), (True, False), (False, True)]
)
def test_shutdown_reverses_owned_construction_and_keeps_injected_resources(
    monkeypatch, start, owned_db, external_admin
):
    state = rig(monkeypatch, owned_db=owned_db, external_admin=external_admin)
    with module.build_services(**state.args, start_coordinator=start) as services:
        assert services.database is state.db
        assert not state.events
    expected = [
        "coordinator",
        "dast",
    ]
    if not external_admin:
        expected.append("model-admin")
    if owned_db:
        expected.append("database")
    assert state.events == expected


@pytest.mark.parametrize(
    "fail,expected",
    [
        ("dast", ["model-admin", "database"]),
        (
            "coordinator",
            [
                "dast",
                "model-admin",
                "database",
            ],
        ),
    ],
)
def test_partial_startup_failure_closes_every_acquired_resource(
    monkeypatch, fail, expected
):
    state = rig(monkeypatch, fail=fail, owned_db=True)
    with pytest.raises(RuntimeError, match="construct-" + fail):
        with module.build_services(**state.args):
            pytest.fail("startup should have failed")
    assert state.events == expected


def test_one_close_failure_does_not_leak_other_scenarios_or_database(monkeypatch):
    state = rig(monkeypatch, fail_close="dast", owned_db=True)
    with pytest.raises(RuntimeError, match="closing-dast"):
        with module.build_services(**state.args):
            pass
    assert state.events == [
        "coordinator",
        "dast",
        "model-admin",
        "database",
    ]
