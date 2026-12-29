"""Project reads are lock-free snapshots; the heat view is a cached, separate read."""

import threading
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event

from cyber_agent.api.errors import install_errors
from cyber_agent.api.routes.projects import router
from cyber_agent.core.errors import ResourceMissing
from cyber_agent.core.projects import service as service_module
from cyber_agent.core.projects.service import ProjectService
from cyber_agent.persistence.database import Database, is_read_only_snapshot
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.binding import HEAT_CACHE_PROJECTS
from cyber_agent.scenarios.investigation.dast import adapter
from cyber_agent.scenarios.investigation.fgs import fingerprint, heat

PID = "proj_" + "a" * 32


def service_with(scenario, calls):
    conn = object()

    @contextmanager
    def snapshot():
        calls.append("snapshot")
        yield conn

    def transaction():
        raise AssertionError("a read must not open a writer transaction")

    database = SimpleNamespace(snapshot=snapshot, transaction=transaction)
    return ProjectService(database, SimpleNamespace(get=lambda kind: scenario)), conn


def test_detail_does_not_wait_for_the_project_write_lock(monkeypatch):
    seen = {}

    def get_project(conn, project_id, **kwargs):
        seen["kwargs"] = kwargs
        return SimpleNamespace(id=project_id, project_type="dast")

    monkeypatch.setattr(service_module, "get_project", get_project)
    scenario = SimpleNamespace(project_detail=lambda conn, project: {"members": []})
    service, _ = service_with(scenario, [])
    result = {}
    with service.locks.for_project(PID):  # a writer holds the project lock
        reader = threading.Thread(target=lambda: result.update(service.detail(PID)))
        reader.start()
        reader.join(timeout=2)
        assert not reader.is_alive(), "detail blocked on the project lock"
    assert result["members"] == []
    assert not seen["kwargs"].get("lock")


def test_detail_reads_through_one_snapshot(monkeypatch):
    calls = []
    monkeypatch.setattr(service_module, "get_project", lambda conn, pid, **kw: SimpleNamespace(
        id=pid, project_type="dast"))
    scenario = SimpleNamespace(project_detail=lambda conn, project: {"conn": conn})
    service, conn = service_with(scenario, calls)
    assert service.detail(PID)["conn"] is conn
    assert calls == ["snapshot"]


def test_snapshot_is_repeatable_read_and_read_only_before_the_first_read():
    order = []
    inner = MagicMock()
    inner.info = {}
    inner.execution_options.side_effect = lambda **kw: order.append(("options", kw)) or inner
    inner.begin.side_effect = lambda: order.append("begin") or MagicMock()
    inner.exec_driver_sql.side_effect = lambda sql: order.append(sql)
    engine = MagicMock()
    engine.connect.return_value.__enter__.return_value = inner
    database = Database.__new__(Database)
    database._engine, database.namespace = engine, "default"
    with database.snapshot() as conn:
        assert conn is inner
        order.append("read")
    assert order == [
        ("options", {"isolation_level": "REPEATABLE READ", "cyber_agent_read_only": True}),
        "begin", "SET TRANSACTION READ ONLY", "read",
    ]


def test_snapshot_display_does_not_emit_events_or_mark_next_pool_checkout(monkeypatch):
    from cyber_agent.scenarios.investigation import primitives

    engine = create_engine("sqlite://")
    statements = []
    event.listen(engine, "before_cursor_execute", lambda *args: statements.append(args[2]))
    monkeypatch.setattr(
        primitives, "match_chains_for_project",
        lambda *args, **kwargs: pytest.fail("opening a read view must not invoke a writer"),
    )
    try:
        with engine.connect() as conn:
            conn.execution_options(cyber_agent_read_only=True)
            assert is_read_only_snapshot(conn)
            for preset in (None, [{"id": "already-present"}]):
                detail = {"primitives": [{"id": "stored"}], "hypotheses": []}
                if preset is not None:
                    detail["chain_opportunities"] = preset
                repo.enrich_detail_for_planning(
                    conn, PID, detail, flags={"primitive_graph": True, "chain_matcher": True}
                )
                assert detail["chain_opportunities"] == (preset or [])
            assert not statements
        with engine.connect() as next_conn:
            assert not is_read_only_snapshot(next_conn)
    finally:
        engine.dispose()


def test_project_detail_no_longer_carries_the_heat_projection(monkeypatch):
    monkeypatch.setattr(repo, "detail", lambda conn, pid: {"active_goal_id": "g", "goals": []})
    monkeypatch.setattr(heat, "heat_projection", lambda *a, **kw: pytest.fail("computed in detail"))
    binding = adapter.DastBinding(None)
    conn = SimpleNamespace(
        execute=lambda *a, **kw: SimpleNamespace(scalar_one_or_none=lambda: None),
        scalar=lambda *a, **kw: None,
    )
    detail = binding.project_detail(conn, SimpleNamespace(id=PID))
    assert "fgs_projection" not in detail


class HeatWorld:
    def __init__(self, monkeypatch):
        self.state = {
            "active_goal_id": "g", "frontier_revision": 1, "asset_revision": 1,
            "reason_checkpoint_revision": 0,
        }
        self.sources = [{"kind": "fact", "id": "f1"}]
        self.heat = Mock(side_effect=lambda detail, goal, wake_sources=(): {"n": self.heat.call_count})
        monkeypatch.setattr(repo, "scope", lambda conn, pid, **kw: (None, dict(self.state)))
        monkeypatch.setattr(repo, "pending_triggers", lambda *a, **kw: list(self.sources))
        monkeypatch.setattr(repo, "detail", lambda conn, pid: {"project_id": pid})
        self.fingerprint = {"facts": 1}
        monkeypatch.setattr(fingerprint, "source_fingerprint", lambda conn, pid: self.fingerprint)
        monkeypatch.setattr(heat, "heat_projection", self.heat)
        self.binding = adapter.DastBinding(None)
        self.project = SimpleNamespace(id=PID)

    def read(self, project=None):
        return self.binding.project_heat(None, project or self.project)


def test_heat_is_cached_by_revisions_and_wake_sources(monkeypatch):
    world = HeatWorld(monkeypatch)
    first = world.read()
    assert world.read() is first and world.heat.call_count == 1
    world.state["frontier_revision"] = 2
    assert world.read() is not first and world.heat.call_count == 2
    world.state["asset_revision"] = 2
    world.read()
    assert world.heat.call_count == 3
    world.sources = [{"kind": "fact", "id": "f2"}]
    world.read()
    assert world.heat.call_count == 4
    world.read()
    assert world.heat.call_count == 4
    world.fingerprint = {"facts": 2}
    world.read()
    assert world.heat.call_count == 5
    world.read(SimpleNamespace(id="proj_" + "b" * 32))
    assert world.heat.call_count == 6


def test_heat_without_an_active_goal_is_empty_and_uncached(monkeypatch):
    world = HeatWorld(monkeypatch)
    world.state["active_goal_id"] = None
    assert world.read() is None
    world.heat.assert_not_called()


def test_heat_cache_is_bounded(monkeypatch):
    world = HeatWorld(monkeypatch)
    for n in range(HEAT_CACHE_PROJECTS + 5):
        world.read(SimpleNamespace(id=f"proj_{n:032}"))
    assert len(world.binding._heat_cache) == HEAT_CACHE_PROJECTS


def test_heat_route_serves_the_projection_and_404s_for_types_without_one(monkeypatch):
    monkeypatch.setattr(service_module, "get_project", lambda conn, pid, **kw: SimpleNamespace(
        id=pid, project_type="dast" if pid == PID else "other"))
    card = {"branch_key": "step:i001", "summary": "saved", "version_id": "v1"}
    manifest = {"anchors": [{"id": "i000"}]}
    projection = {"cold_cards": [{**card, "source_manifest": manifest}], "hot_steps": ["i002"]}
    dast = SimpleNamespace(project_heat=lambda conn, project: projection)

    def missing(conn, project):
        raise ResourceMissing("no heat")

    other = SimpleNamespace(project_heat=missing)
    service, _ = service_with(None, [])
    service.scenarios = SimpleNamespace(get=lambda kind: dast if kind == "dast" else other)
    app = FastAPI()
    install_errors(app)
    app.include_router(router)
    app.state.services = SimpleNamespace(projects=service)
    client = TestClient(app)
    assert client.get(f"/api/projects/{PID}/heat").json() == {
        "cold_cards": [card], "hot_steps": ["i002"],
    }
    assert projection["cold_cards"][0]["source_manifest"] == manifest
    dast.project_heat = lambda conn, project: None
    assert client.get(f"/api/projects/{PID}/heat").json() is None
    assert client.get("/api/projects/proj_other/heat").status_code == 404


def test_every_scenario_has_a_heat_view_and_none_without_an_active_goal(monkeypatch):
    from cyber_agent.scenarios.investigation import repository as repo
    from cyber_agent.scenarios.investigation.dast.adapter import DastBinding

    monkeypatch.setattr(repo, "scope", lambda *a, **kw: (None, {"active_goal_id": None}))
    assert DastBinding().project_heat(None, SimpleNamespace(id=PID)) is None
