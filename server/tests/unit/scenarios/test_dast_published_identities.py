"""Published identities are recorded as references and shown to Decide in one line."""

import json
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from sqlalchemy import Column, Integer, MetaData, Table, create_engine, insert, select

from cyber_agent.core.projects.models import ProjectType
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import scenario as module
from cyber_agent.scenarios.investigation.dast import identities
from cyber_agent.scenarios.investigation.fgs import context, pages
from tests.binding_support import binding_stub

P = "proj_" + "1" * 32


@pytest.fixture
def engine(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'identities.db'}")
    metadata = MetaData()
    for source in (t.investigation_projects, t.investigation_dast_identities):
        columns = []
        for column in source.c:
            kind = Integer() if column.name == "pk_id" else column.type.as_generic()
            if hasattr(kind, "collation"):
                kind.collation = None
            columns.append(Column(column.name, kind, primary_key=column.primary_key, nullable=True))
        Table(source.name, metadata, *columns)
    metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(insert(t.investigation_projects).values(
            project_id=P, account_a_state="expected", account_b_state="expected"))
    return engine


def test_publication_is_a_reference_and_the_latest_wins(engine, monkeypatch):
    site = "https://app.test"
    times = iter([datetime(2026, 11, 30, 8, 0), datetime(2026, 11, 30, 9, 30)])
    monkeypatch.setattr(identities, "utc_now", lambda: next(times))
    with engine.begin() as conn:
        assert identities.summary(conn, P) == "A 未发布；B 未发布"
        identities.record(conn, P, "A", site, {"version": "v-old", "http_portable": False, "browser_portable": True})
        identities.record(conn, P, "A", site, {"version": "v-new", "http_portable": True, "browser_portable": True,
                                               "baseline": {"expected": "alice"}})
        # A receipt without a version is not a publication.
        identities.record(conn, P, "B", site, {"error": "identity_unverified"})
        identities.record(conn, P, "B", site, None)
        rows = conn.execute(select(t.investigation_dast_identities)).mappings().all()
        assert [(r["account"], r["published_version"]) for r in rows] == [("A", "v-new")]
        assert "alice" not in json.dumps([dict(r) for r in rows], default=str)
        assert identities.summary(conn, P) == (
            "A https://app.test 2026-11-30 09:30 UTC 发布（可经网关注入）；B 未发布")


def test_multi_site_publications_coexist_per_account_and_site(engine, monkeypatch):
    times = iter([datetime(2026, 12, 7, 1, 0), datetime(2026, 12, 7, 1, 5)])
    monkeypatch.setattr(identities, "utc_now", lambda: next(times))
    with engine.begin() as conn:
        identities.record(conn, P, "A", "https://app.test", {"version": "v-app", "http_portable": True})
        identities.record(conn, P, "A", "https://auth.test", {"version": "v-auth", "browser_portable": True})
        assert identities.published_sites(conn, P, ["A"]) == ["https://app.test", "https://auth.test"]
        assert identities.published_sites(conn, P, ["B"]) == []
        assert identities.summary(conn, P) == (
            "A https://app.test 2026-12-07 01:00 UTC 发布（可经网关注入）、"
            "https://auth.test 2026-12-07 01:05 UTC 发布（仅隔离浏览器）；B 未发布"
        )


def test_portability_wording_and_projects_without_accounts(engine):
    with engine.begin() as conn:
        identities.record(conn, P, "B", "https://app.test", {"version": "v-b", "browser_portable": True})
        assert identities.summary(conn, P).endswith("（仅隔离浏览器）")
        identities.record(conn, P, "B", "https://app.test", {"version": "v-c"})
        assert identities.summary(conn, P).endswith("（仅原活页面）")
        conn.execute(t.investigation_projects.update().values(account_a_state="none", account_b_state="none"))
        assert identities.summary(conn, P) is None


@pytest.mark.parametrize("phase, shown", [("decide", True), ("execute", False)])
def test_decide_runtime_shows_published_identities(monkeypatch, phase, shown):
    monkeypatch.setenv("CYBER_AGENT_HEAT_VIEW", "0")
    monkeypatch.setattr(module.repo, "detail", Mock(return_value={
        "goals": [{"id": "g", "description": "goal"}], "intents": [], "facts": []}))
    monkeypatch.setattr(module.repo, "pending_triggers", Mock(return_value=[]))
    monkeypatch.setattr(context, "wake_view", Mock(return_value={}))
    monkeypatch.setattr(context, "products_slice", Mock(return_value={}))
    monkeypatch.setattr(pages, "prompt_context", Mock(return_value={}))
    monkeypatch.setattr(context, "encode", json.dumps)
    monkeypatch.setattr(identities, "summary", Mock(return_value="A 未发布"))
    scenario = module.InvestigationScenario.__new__(module.InvestigationScenario)
    from cyber_agent.scenarios.investigation.dast.adapter import DastBinding

    scenario.binding = binding_stub(prompts=lambda: {phase: "{runtime_context}"}, project_type=ProjectType.DAST,
                                    runtime_extras=lambda *args: DastBinding.runtime_extras(None, *args))
    scenario.project_type = ProjectType.DAST
    project = SimpleNamespace(id=P, capabilities=[])
    state = {"active_goal_id": "g", "origin_description": "o", "reason_checkpoint_revision": 0,
             "prompts_json": {phase: "{runtime_context}"}}
    rendered = json.loads(scenario._prompt(Mock(), project, state, phase, None))
    assert rendered.get("published_identities") == ("A 未发布" if shown else None)
