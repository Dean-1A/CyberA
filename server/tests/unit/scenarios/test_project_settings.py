"""Project settings follow capabilities: a project sees and accepts only the
settings its capabilities act through (investigation.settings)."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from pydantic import TypeAdapter
from sqlalchemy import (
    JSON,
    Column,
    Integer,
    MetaData,
    String,
    Table,
    create_engine,
    insert,
)

from cyber_agent.api.routes.projects import CreateProjectRequest
from cyber_agent.core.projects.models import (
    CAPABILITIES,
    ProjectCapabilityUnavailable,
    ProjectStatus,
    ProjectType,
)
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import scenario as scenario_module
from cyber_agent.scenarios.investigation import settings

# A project type without the recording gateway (every other capability as DAST).
EGRESSLESS = "egressless"


class FakeProject(SimpleNamespace):
    status = ProjectStatus.ACTIVE

    @property
    def capabilities(self):
        return CAPABILITIES[self.project_type]

    def require_capability(self, capability):
        if capability not in self.capabilities:
            raise ProjectCapabilityUnavailable(capability)


@pytest.fixture(autouse=True)
def egressless(monkeypatch):
    monkeypatch.setitem(CAPABILITIES, EGRESSLESS, tuple(
        c for c in CAPABILITIES[ProjectType.DAST] if c != "recorded_egress"
    ))


@pytest.fixture
def conn():
    engine = create_engine("sqlite://")
    metadata = MetaData()
    projects = Table(
        t.investigation_projects.name, metadata,
        Column("project_id", String, primary_key=True),
        Column("decide_quiet_mode", Integer),
        Column("egress_pacing", String),
        Column("operator_attended", Integer),
        Column("egress_headers_json", JSON),
    )
    metadata.create_all(engine)
    with engine.begin() as connection:
        connection.execute(insert(projects), [
            {"project_id": "dast", "decide_quiet_mode": 1, "egress_pacing": "off",
             "operator_attended": 0, "egress_headers_json": None},
            {"project_id": "other", "decide_quiet_mode": 1, "egress_pacing": "off",
             "operator_attended": 0, "egress_headers_json": None},
        ])
    with engine.begin() as connection:
        yield connection
    engine.dispose()


def test_every_investigation_scene_offers_quiet_mode_and_attended():
    for kind in ProjectType:
        assert {"quiet_decide", "operator_questions"} <= set(CAPABILITIES[kind])
    # Pacing stays with the recording gateway.
    assert [k for k in ProjectType if "recorded_egress" in CAPABILITIES[k]] == [ProjectType.DAST]


def test_load_offers_only_the_settings_a_project_has(conn, monkeypatch):
    dast = FakeProject(id="dast", project_type=ProjectType.DAST)
    assert settings.load(conn, dast) == {
        "decide_quiet_mode": 1, "egress_pacing": "off", "operator_attended": 0,
        "egress_headers": {"ua_mode": "default", "user_agent": None, "headers": {}, "hosts": []},
    }
    other = FakeProject(id="other", project_type=EGRESSLESS)
    # A project outside the recording gateway has nothing to pace.
    assert settings.load(conn, other) == {"decide_quiet_mode": 1, "operator_attended": 0}
    monkeypatch.setitem(CAPABILITIES, EGRESSLESS, ("fact_graph",))
    assert settings.load(conn, other) == {}


def test_save_refuses_a_setting_without_its_capability(conn):
    other = FakeProject(id="other", project_type=EGRESSLESS)
    with pytest.raises(ProjectCapabilityUnavailable, match="recorded_egress"):
        settings.save(conn, other, {"egress_pacing": "quiet"})
    saved = settings.save(conn, other, {"decide_quiet_mode": False, "operator_attended": True})
    assert saved == {"decide_quiet_mode": False, "operator_attended": True}
    dast = FakeProject(id="dast", project_type=ProjectType.DAST)
    saved = settings.save(conn, dast, {"operator_attended": True, "egress_pacing": "quiet"})
    assert saved["operator_attended"] and saved["egress_pacing"] == "quiet"


def test_detail_carries_settings_only_when_some_apply(conn, monkeypatch):
    scenario = SimpleNamespace(
        binding=SimpleNamespace(project_detail=lambda conn, project: {"id": project.id})
    )
    detail = scenario_module.InvestigationScenario.project_detail
    dast = FakeProject(id="dast", project_type=ProjectType.DAST)
    assert detail(scenario, conn, dast)["settings"]["egress_pacing"] == "off"
    other = FakeProject(id="other", project_type=EGRESSLESS)
    assert set(detail(scenario, conn, other)["settings"]) == {
        "decide_quiet_mode", "operator_attended",
    }
    monkeypatch.setitem(CAPABILITIES, EGRESSLESS, ("fact_graph",))
    assert "settings" not in detail(scenario, conn, other)


def test_every_scene_creates_with_both_switches_off_and_stores_them(monkeypatch):
    body = {"project_type": "dast", "entry_url": "https://app.test/"}
    request = TypeAdapter(CreateProjectRequest).validate_python(body)
    assert (request.decide_quiet_mode, request.operator_attended) == (False, False)
    turned_on = TypeAdapter(CreateProjectRequest).validate_python(
        {**body, "decide_quiet_mode": True, "operator_attended": True}
    )
    scenario = scenario_module.InvestigationScenario.__new__(scenario_module.InvestigationScenario)
    scenario.binding = SimpleNamespace(create_project=lambda *args: None)
    item = FakeProject(id="p1", project_type=ProjectType(body["project_type"]))
    saved = {}
    monkeypatch.setattr(
        scenario_module.settings, "save", lambda conn, project, chosen: saved.update(chosen)
    )
    scenario.create_project(Mock(), item, turned_on.model_dump(mode="json"))
    assert saved["decide_quiet_mode"] is True and saved["operator_attended"] is True
    assert "egress_pacing" in saved


def test_creation_republishes_pacing_only_for_recorded_egress(monkeypatch):
    calls = []
    monkeypatch.setattr(scenario_module.pacing, "republish", calls.append)
    scenario = SimpleNamespace(database="db")
    create = scenario_module.InvestigationScenario.after_create
    create(scenario, FakeProject(id="dast", project_type=ProjectType.DAST), {})
    create(scenario, FakeProject(id="other", project_type=EGRESSLESS), {})
    assert calls == ["db"]


def test_operator_attended_lives_on_the_project_row():
    assert "operator_attended" in t.investigation_projects.c
    assert "operator_attended" not in t.investigation_dast_entries.c
