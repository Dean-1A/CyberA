"""Program-side DNS linkage (design §4.7, user decision)."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from sqlalchemy import Column, Integer, MetaData, Table, create_engine, insert, select

from cyber_agent.core.projects.models import ProjectType
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets import seed
from cyber_agent.scenarios.investigation.assets import service as asset_service
from cyber_agent.scenarios.investigation.dast import adapter

PROJECT = "proj_" + "a" * 32


@pytest.fixture
def store(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False})
    metadata = MetaData()
    for source in (
        t.investigation_projects,
        t.investigation_dast_entries,
        t.investigation_project_scopes,
    t.investigation_intercept_rules,
        t.investigation_assets,
        t.investigation_project_assets,
        t.investigation_asset_observations,
        t.investigation_asset_relations,
        t.investigation_intent_assets,
    ):
        columns = []
        for column in source.c:
            kind = Integer() if column.name == "pk_id" else column.type.as_generic()
            if hasattr(kind, "collation"):
                kind.collation = None
            columns.append(
                Column(column.name, kind, primary_key=column.primary_key, nullable=True)
            )
        Table(source.name, metadata, *columns)
    metadata.create_all(engine)
    stub = SimpleNamespace(require_type=lambda expected: None)
    monkeypatch.setattr(repo, "scope", lambda conn, pid, **kw: (stub, {}))
    with engine.begin() as conn:
        conn.execute(
            insert(t.investigation_projects).values(
                project_id=PROJECT,
                asset_realm="dast-shared",
                phase="solving",
                active_goal_id="g001",
                asset_revision=1,
            )
        )
        conn.execute(
            insert(t.investigation_dast_entries).values(
                project_id=PROJECT,
                entry_url="https://target.test/",
                entry_host="target.test",
            )
        )
    return engine


def project_stub(status):
    return SimpleNamespace(id=PROJECT, status=status, created_at=None)


def record_domain(store, monkeypatch):
    """Register the entry domain without any agent-reported resolved_ip."""
    project = SimpleNamespace(
        require_capability=lambda name: None,
        id=PROJECT,
        project_type=ProjectType.DAST,
    )
    run = SimpleNamespace(
        run_id="r1",
        work_ref="i1",
        task_kind="execute",
        context={"goal_id": "g001"},
        spec=SimpleNamespace(runtime=SimpleNamespace(environment_key=None)),
    )
    with store.begin() as conn:
        asset_service.record_observations(
            conn,
            project,
            run,
            1,
            {
                "observations": [
                    {
                        "client_ref": "host",
                        "kind": "domain",
                        "target": "target.test",
                        "summary": "entry",
                    }
                ]
            },
        )


def scenario_for(store):
    return SimpleNamespace(
        database=SimpleNamespace(transaction=store.begin, connection=store.connect)
    )


def test_auto_dns_creates_resolves_to_and_never_retries(store, monkeypatch):
    from cyber_agent.core.projects.models import ProjectStatus

    record_domain(store, monkeypatch)
    resolver = Mock(return_value=[(2, 1, 6, "", ("10.0.0.9", 0))])
    monkeypatch.setattr(seed.socket, "getaddrinfo", resolver)
    monkeypatch.setattr(
        repo, "scope", lambda conn, pid, **kw: (SimpleNamespace(status=ProjectStatus.ACTIVE), {})
    )
    binding = adapter.DastBinding(None)
    binding.advance_project(scenario_for(store), project_stub(ProjectStatus.ACTIVE))
    with store.begin() as conn:
        edges = conn.execute(
            select(t.investigation_asset_relations.c.kind, t.investigation_asset_relations.c.basis)
        ).all()
        probes = conn.execute(
            select(t.investigation_asset_observations.c.summary).where(
                t.investigation_asset_observations.c.summary.like("dns_probe%")
            )
        ).scalars()
    assert ("RESOLVES_TO", "dns_probe") in edges
    assert any("10.0.0.9" in summary for summary in probes)

    # Second tick: the probe marker suppresses a repeat resolution.
    binding.advance_project(scenario_for(store), project_stub(ProjectStatus.ACTIVE))
    assert resolver.call_count == 1


def test_auto_dns_failure_records_marker_without_edges(store, monkeypatch):
    from cyber_agent.core.projects.models import ProjectStatus

    record_domain(store, monkeypatch)
    monkeypatch.setattr(
        seed.socket, "getaddrinfo", Mock(side_effect=OSError("no dns"))
    )
    monkeypatch.setattr(
        repo, "scope", lambda conn, pid, **kw: (SimpleNamespace(status=ProjectStatus.ACTIVE), {})
    )
    binding = adapter.DastBinding(None)
    binding.advance_project(scenario_for(store), project_stub(ProjectStatus.ACTIVE))
    with store.begin() as conn:
        probes = list(
            conn.execute(
                select(t.investigation_asset_observations.c.summary).where(
                    t.investigation_asset_observations.c.summary.like("dns_probe%")
                )
            ).scalars()
        )
        edges = conn.execute(
            select(t.investigation_asset_relations.c.kind)
        ).scalars()
    assert probes and "no answer" in probes[0]
    assert "RESOLVES_TO" not in set(edges)


def test_auto_dns_disabled_via_env(store, monkeypatch):
    from cyber_agent.core.projects.models import ProjectStatus

    record_domain(store, monkeypatch)
    monkeypatch.setenv("CYBER_AGENT_DAST_AUTO_DNS", "false")
    resolver = Mock()
    monkeypatch.setattr(seed.socket, "getaddrinfo", resolver)
    monkeypatch.setattr(
        repo, "scope", lambda conn, pid, **kw: (SimpleNamespace(status=ProjectStatus.ACTIVE), {})
    )
    adapter.DastBinding(None).advance_project(
        scenario_for(store), project_stub(ProjectStatus.ACTIVE)
    )
    resolver.assert_not_called()
