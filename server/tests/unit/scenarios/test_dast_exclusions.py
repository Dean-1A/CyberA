"""Exclusions conclude coverage only after a real probe (design D3)."""

from contextlib import nullcontext
from datetime import datetime
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import (
    Column,
    Integer,
    MetaData,
    Table,
    create_engine,
    func,
    insert,
    select,
    update,
)

from cyber_agent.api.dependencies import services
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets import (
    coverage,
    queries,
    routes,
    service,
)
from cyber_agent.scenarios.investigation.dast.adapter import (
    DastBinding,
    untested_target_assets,
)

PROJECT = SimpleNamespace(
    id="p1", project_type="dast", require_capability=lambda name: None
)
RUN = SimpleNamespace(run_id="run-1", work_ref="i001")
EXCLUSION = {
    "asset_id": "a1",
    "reason_code": "recon_only",
    "rationale": "仅静态目录，无参数无鉴权面",
    "retest_when": "发现动态路由或参数时",
}


@pytest.fixture
def store(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False})
    metadata = MetaData()
    for source in (
        t.investigation_projects,
        t.investigation_assets,
        t.investigation_project_assets,
        t.investigation_asset_observations,
        t.investigation_facts,
        t.investigation_fact_assets,
        t.investigation_fact_observations,
        t.investigation_intents,
        t.investigation_intent_edges,
        t.investigation_finding_facts,
        t.investigation_finding_assets,
        t.security_findings,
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
    counter = iter(f"f{n:03d}" for n in range(1, 50))
    monkeypatch.setattr(repo, "next_id", lambda *args: next(counter))
    monkeypatch.setattr(repo, "advance_frontier", lambda *args, **kwargs: None)
    try:
        with engine.begin() as conn:
            conn.execute(
                insert(t.investigation_projects).values(
                    project_id="p1", phase="solving", active_goal_id="g001", asset_revision=0
                )
            )
            for asset_id in ("a1", "a2", "a3"):
                conn.execute(
                    insert(t.investigation_assets).values(
                        id=asset_id,
                        namespace="ns",
                        realm_id="r",
                        kind="endpoint",
                        identity_json="{}",
                        label=f"GET /{asset_id}",
                        created_at=datetime(2026, 1, 1),
                    )
                )
                conn.execute(
                    insert(t.investigation_project_assets).values(
                        project_id="p1",
                        asset_id=asset_id,
                        scope_status="in_scope",
                        role="observed",
                        first_seen_at=datetime(2026, 1, 1),
                        last_seen_at=datetime(2026, 1, 1),
                    )
                )
            yield SimpleNamespace(conn=conn)
    finally:
        engine.dispose()


def probe_observation(conn, asset_id, *, run_id="run-0", summary="基线探测 200"):
    conn.execute(
        insert(t.investigation_asset_observations).values(
            id=f"o-{asset_id}",
            project_id="p1",
            asset_id=asset_id,
            run_id=run_id,
            attempt=1,
            intent_id="i000",
            source_kind="agent_reported",
            summary=summary,
            attributes_json={"source_kind": "agent_reported"},
            created_at=datetime(2026, 1, 1),
        )
    )


def fact(conn, fact_id, asset_id, claim):
    conn.execute(
        insert(t.investigation_facts).values(
            project_id="p1", id=fact_id, claim=claim, created_at=datetime(2026, 1, 2)
        )
    )
    conn.execute(
        insert(t.investigation_fact_assets).values(
            project_id="p1", fact_id=fact_id, asset_id=asset_id
        )
    )


def test_exclusion_without_probe_is_rejected(store):
    with pytest.raises(repo.SolvingConflict, match="before excluding"):
        service.record_exclusions(store.conn, PROJECT, RUN, 1, {"exclusions": [EXCLUSION]})


@pytest.mark.parametrize("reason_code", ["dead_upstream", "waf_blocked"])
def test_dead_upstream_and_waf_blocked_exclusions_are_accepted(store, reason_code):
    probe_observation(store.conn, "a1", summary="502/405 探测基线")
    res = service.record_exclusions(
        store.conn,
        PROJECT,
        RUN,
        1,
        {"exclusions": [EXCLUSION | {"reason_code": reason_code}]},
    )
    assert len(res["exclusions"]) == 1
    assert res["exclusions"][0]["asset_id"] == "a1"


def test_asset_coverage_inventory_preserves_overlap_and_pending_history(store, monkeypatch):
    conn = store.conn
    monkeypatch.setattr(repo, "scope", lambda *args: (PROJECT, {}))
    for asset_id in ("a1", "a2"):
        probe_observation(conn, asset_id)
        service.record_exclusions(conn, PROJECT, RUN, 1, {"exclusions": [EXCLUSION | {"asset_id": asset_id}]})
    fact(conn, "f-live", "a1", "已复核目录条目")
    fact(conn, "f-withdrawn", "a2", "已撤回的记录")
    conn.execute(update(t.investigation_facts).where(t.investigation_facts.c.id == "f-withdrawn")
                 .values(withdrawn_at=datetime(2026, 1, 3)))
    # A cross-project observation cannot support this project's exclusion.
    conn.execute(update(t.investigation_asset_observations)
                 .where(t.investigation_asset_observations.c.id == "o-a2").values(project_id="p2"))

    def page(status="all", **kwargs):
        return queries.page(conn, "p1", coverage_status=status, with_summary=False, **kwargs)

    def ids(status):
        return [row["id"] for row in page(status)["items"]]

    rows = page()["items"]
    assert [(r["id"], r["has_verification_fact"], r["has_exclusion_record"], r["has_valid_exclusion"])
            for r in rows] == [("a1", True, True, True), ("a2", False, True, False), ("a3", False, False, False)]
    assert ids("verified") == ["a1"]
    assert ids("excluded") == ["a1", "a2"]
    assert ids("pending") == ["a2", "a3"]
    first = page(limit=1)
    second = page(limit=1, cursor=first["next_cursor"])
    last = page(limit=1, cursor=second["next_cursor"])
    assert first["total"] == last["total"] == 3 and last["next_cursor"] is None
    assert page(limit=1, cursor=last["previous_cursor"])["items"] == second["items"]
    assert second["previous_cursor"] == 0
    assert page("excluded", query="/a2")["total"] == 1
    # Assets outside the coverage denominator still appear in the inventory.
    conn.execute(update(t.investigation_project_assets)
                 .where(t.investigation_project_assets.c.asset_id == "a3").values(scope_status="unknown"))
    assert ids("all") == ["a1", "a2", "a3"]
    assert ids("pending") == ["a2"]


def test_ledger_rows_say_how_each_asset_is_covered(store, monkeypatch):
    conn = store.conn
    monkeypatch.setattr(repo, "scope", lambda *args: (PROJECT, {}))
    probe_observation(conn, "a2")
    service.record_exclusions(conn, PROJECT, RUN, 1, {"exclusions": [EXCLUSION | {"asset_id": "a2"}]})
    fact(conn, "f-old", "a1", "旧的验证记录")
    fact(conn, "f-new", "a1", "匿名 GET 返回 401，鉴权生效")
    conn.execute(insert(t.investigation_intent_edges).values(
        project_id="p1", intent_id="i007", fact_id="f-new", edge_role="product"))
    for finding_id, severity in ((1, "low"), (2, "high")):
        conn.execute(insert(t.security_findings).values(
            id=finding_id, project_id="p1", finding_key=f"k{finding_id}",
            title=f"{severity} issue", severity=severity))
        conn.execute(insert(t.investigation_finding_assets).values(
            project_id="p1", finding_id=finding_id, asset_id="a1"))

    rows = {row["id"]: row["coverage_basis"] for row in
            queries.page(conn, "p1", coverage_status="all", with_summary=False)["items"]}
    verified = rows["a1"]
    assert verified["facts"]["count"] == 2
    assert verified["facts"]["latest"]["claim"] == "匿名 GET 返回 401，鉴权生效"
    assert verified["facts"]["latest"]["intent_id"] == "i007"
    assert verified["findings"]["count"] == 2 and verified["findings"]["top"]["severity"] == "high"
    assert verified["exclusion"] is None
    excluded = rows["a2"]
    assert excluded["facts"] is None and excluded["findings"] is None
    assert excluded["exclusion"]["reason_code"] == "recon_only"
    assert excluded["exclusion"]["rationale"] == EXCLUSION["rationale"]
    assert rows["a3"] == {"facts": None, "exclusion": None, "findings": None}
    # The plain inventory page never pays for the basis.
    assert "coverage_basis" not in queries.page(conn, "p1", with_summary=False)["items"][0]


def test_coverage_asset_route_defaults_to_all_assets(store, monkeypatch):
    monkeypatch.setattr(repo, "scope", lambda *args: (PROJECT, {}))
    monkeypatch.setattr(routes, "get_project", lambda *args: PROJECT)
    app = FastAPI()
    app.include_router(routes.router)
    app.dependency_overrides[services] = lambda: SimpleNamespace(
        database=SimpleNamespace(connection=lambda: nullcontext(store.conn))
    )
    fact(store.conn, "f-live", "a1", "已复核目录条目")
    path = "/api/projects/p1/coverage-ledger/assets"
    with TestClient(app) as client:
        assert client.get(path).json()["total"] == 3
        pending = client.get(path, params={"query": "/a2", "status": "pending"}).json()
        assert [row["id"] for row in pending["items"]] == ["a2"]
        assert client.get(path, params={"status": "other"}).status_code == 422


def test_exclusion_writes_ledger_without_fact_and_closes_asset_coverage(store):
    probe_observation(store.conn, "a1")
    result = service.record_exclusions(
        store.conn, PROJECT, RUN, 1, {"exclusions": [EXCLUSION]}
    )
    entry = result["exclusions"][0]
    observation = (
        store.conn.execute(
            t.investigation_asset_observations.select().where(
                t.investigation_asset_observations.c.id == entry["observation_id"]
            )
        ).mappings().one()
    )
    assert observation["attributes_json"]["source_kind"] == "agent_exclusion"
    assert observation["attributes_json"]["reason_code"] == "recon_only"
    assert observation["run_id"] == "run-1"
    assert "fact_id" not in entry
    assert store.conn.execute(select(func.count()).select_from(t.investigation_facts)).scalar_one() == 0
    assert observation["intent_id"] == "i001"
    assert observation["attributes_json"]["probe_observation_id"] == "o-a1"
    assert observation["attributes_json"]["retest_when"] == EXCLUSION["retest_when"]
    assert result["asset_revision"] == 1
    assert not any("(a1)" in gap for gap in untested_target_assets(store.conn, "p1"))


def test_gate_needs_recorded_exclusions_not_exclusion_worded_facts(store):
    # a1/a2: a Fact worded like an exclusion never covers an asset, probe or not.
    fact(store.conn, "f001", "a1", "排除结论[recon_only] endpoint GET /a1：静态目录")
    fact(store.conn, "f002", "a2", "排除结论[recon_only] endpoint GET /a2：静态目录")
    probe_observation(store.conn, "a2")
    # a3: an ordinary Fact is verification, whatever its wording.
    fact(store.conn, "f003", "a3", "历史结论：排除该资产，纯 CDN 边缘")
    untested = untested_target_assets(store.conn, "p1")
    assert [item.split("(")[-1].rstrip(")") for item in untested] == ["a1", "a2"]
    # The tool path itself is the fix: probe, then record the exclusion.
    probe_observation(store.conn, "a1")
    service.record_exclusions(store.conn, PROJECT, RUN, 1, {"exclusions": [
        EXCLUSION | {"asset_id": "a1"}, EXCLUSION | {"asset_id": "a2"},
    ]})
    assert untested_target_assets(store.conn, "p1") == []


def test_seeding_observation_is_not_a_probe(store):
    fact(store.conn, "f001", "a1", "排除结论[recon_only] endpoint GET /a1：静态目录")
    probe_observation(store.conn, "a1", run_id="system:import", summary="情报导入：来自 proj_x")
    untested = {
        item.split("(")[-1].rstrip(")")
        for item in untested_target_assets(store.conn, "p1")
    }
    assert "a1" in untested  # seeding alone is not a probe
    with pytest.raises(repo.SolvingConflict, match="before excluding"):
        service.record_exclusions(store.conn, PROJECT, RUN, 1, {"exclusions": [EXCLUSION]})


def test_repeated_exclusions_keep_real_probe_and_append_paged_history(store, monkeypatch):
    probe_observation(store.conn, "a1")
    first = service.record_exclusions(store.conn, PROJECT, RUN, 1, {"exclusions": [EXCLUSION]})
    second = service.record_exclusions(store.conn, PROJECT, RUN, 2, {"exclusions": [EXCLUSION | {"rationale": "匿名静态资源复核"}]})
    monkeypatch.setattr(repo, "scope", lambda *args: (PROJECT, {}))
    page = coverage.ledger_page(store.conn, "p1", limit=1)
    assert page["total"] == 2
    assert page["items"][0]["observation_id"] == second["exclusions"][0]["observation_id"]
    assert page["items"][0]["valid"]
    assert page["items"][0]["probe_observation_id"] == "o-a1"
    older = coverage.ledger_page(store.conn, "p1", limit=1, cursor=page["next_cursor"])
    assert older["items"][0]["observation_id"] == first["exclusions"][0]["observation_id"]
    assert older["next_cursor"] is None
    assert coverage.ledger_page(store.conn, "p1", query="/a2")["total"] == 0
    assert coverage.ledger_page(store.conn, "p1", intent_id="foreign")["total"] == 0
    assert coverage.ledger_page(store.conn, "p2")["total"] == 0
    assert service.latest_probe(store.conn, "p1", "a1")["id"] == "o-a1"


def test_exclusion_previous_cursor_respects_asset_filter(store, monkeypatch):
    probe_observation(store.conn, "a1")
    probe_observation(store.conn, "a2")
    for attempt in range(1, 6):
        service.record_exclusions(store.conn, PROJECT, RUN, attempt, {"exclusions": [EXCLUSION]})
        service.record_exclusions(store.conn, PROJECT, RUN, attempt, {"exclusions": [EXCLUSION | {"asset_id": "a2"}]})
    monkeypatch.setattr(repo, "scope", lambda *args: (PROJECT, {}))

    def page(cursor=0):
        return coverage.ledger_page(store.conn, "p1", limit=2, asset_id="a1", cursor=cursor)

    first = page()
    second = page(first["next_cursor"])
    third = page(second["next_cursor"])
    assert first["previous_cursor"] is None
    assert second["previous_cursor"] == 0
    assert third["previous_cursor"] == first["next_cursor"]
    assert page(third["previous_cursor"])["items"] == second["items"]


@pytest.mark.parametrize("mutation", [
    {"probe_observation_id": "missing"}, {"rationale": " "}, {"retest_when": ""},
    {"reason_code": "unknown_reason"},
])
def test_invalid_ledger_evidence_stays_visible_but_does_not_cover(store, monkeypatch, mutation):
    probe_observation(store.conn, "a1")
    entry = service.record_exclusions(store.conn, PROJECT, RUN, 1, {"exclusions": [EXCLUSION]})["exclusions"][0]
    observation = store.conn.execute(select(t.investigation_asset_observations).where(
        t.investigation_asset_observations.c.id == entry["observation_id"])).mappings().one()
    store.conn.execute(update(t.investigation_asset_observations).where(
        t.investigation_asset_observations.c.id == entry["observation_id"]
    ).values(attributes_json=observation["attributes_json"] | mutation))
    monkeypatch.setattr(repo, "scope", lambda *args: (PROJECT, {}))
    assert coverage.ledger_page(store.conn, "p1")["items"][0]["valid"] is False
    assert any("(a1)" in gap for gap in untested_target_assets(store.conn, "p1"))
    assert coverage.intent_exclusions(store.conn, "p1", "i001") == []


@pytest.mark.parametrize("probe_change", [
    {"project_id": "p2"}, {"asset_id": "a2"}, {"run_id": "system:dns"},
    {"source_kind": "agent_exclusion"},
    {"source_kind": "agent_dimension_outcome"},
])
def test_exclusions_require_same_project_asset_and_real_probe(store, probe_change):
    probe_observation(store.conn, "a1")
    entry = service.record_exclusions(store.conn, PROJECT, RUN, 1, {"exclusions": [EXCLUSION]})
    assert coverage.intent_exclusions(store.conn, "p1", "i001")
    store.conn.execute(update(t.investigation_asset_observations).where(
        t.investigation_asset_observations.c.id == "o-a1").values(**probe_change))
    assert coverage.intent_exclusions(store.conn, "p1", "i001") == []
    assert entry["exclusions"][0]["observation_id"]  # retained for evidence review


def test_finish_ledger_only_step_persists_terminal_state_without_fact(store, monkeypatch):
    from cyber_agent.scenarios.investigation.scenario import InvestigationScenario

    probe_observation(store.conn, "a1")
    service.record_exclusions(store.conn, PROJECT, RUN, 1, {"exclusions": [EXCLUSION]})
    project = SimpleNamespace(id="p1", project_type="dast")
    monkeypatch.setattr(repo, "scope", lambda *args: (project, {}))
    monkeypatch.setattr(repo, "require_solving", lambda *args: (project, {}))
    monkeypatch.setattr(repo, "intent_view", lambda conn, project_id, row: repo.public_row(row))
    store.conn.execute(insert(t.investigation_intents).values(
        project_id="p1", id="i001", description="静态资源排除", worker="execute",
        created_at=datetime(2026, 1, 1)))
    scenario = object.__new__(InvestigationScenario)
    scenario.binding = DastBinding()
    # Both new empty citations and old frozen schemas with an invalid citation
    # can finish from this Step's actual ledger products without another Fact.
    assert scenario._finish_fact_ids(store.conn, project, RUN, []) == []
    assert scenario._finish_fact_ids(store.conn, project, RUN, ["f-old-schema"]) == []
    with pytest.raises(repo.SolvingConflict):
        scenario._finish_fact_ids(store.conn, project, SimpleNamespace(work_ref="i002"), [])
    result = repo.conclude(
        store.conn, "p1", "i001", "execute", None, fact_ids=[],
        ledger_evidence=coverage.intent_exclusions(store.conn, "p1", "i001"),
    )
    assert result["fact"] is None
    assert result["intent"]["concluded_at"]
    assert result["intent"].get("to") is None
    assert result["intent"]["execution"]["coverage"]["count"] == 1
    assert store.conn.execute(select(func.count()).select_from(t.investigation_facts)).scalar_one() == 0


def test_finish_without_facts_needs_ledger_evidence(store, monkeypatch):
    probe_observation(store.conn, "a1")
    service.record_exclusions(store.conn, PROJECT, RUN, 1, {"exclusions": [EXCLUSION]})
    monkeypatch.setattr(repo, "scope", lambda *args: (SimpleNamespace(project_type="dast"), {}))
    monkeypatch.setattr(repo, "require_solving", lambda *args: None)
    store.conn.execute(insert(t.investigation_intents).values(project_id="p1", id="i001", worker="execute"))
    with pytest.raises(repo.SolvingConflict, match="persisted Facts"):
        repo.conclude(store.conn, "p1", "i001", "execute", None, fact_ids=[])


def test_exclusion_only_step_reads_as_a_coverage_product_everywhere(store, monkeypatch):
    from cyber_agent.scenarios.investigation import export
    from cyber_agent.scenarios.investigation.fgs.context import scoped

    probe_observation(store.conn, "a1")
    entry = service.record_exclusions(store.conn, PROJECT, RUN, 1, {"exclusions": [EXCLUSION]})["exclusions"][0]
    project = SimpleNamespace(id="p1", project_type="dast")
    monkeypatch.setattr(repo, "scope", lambda *args: (project, {}))
    monkeypatch.setattr(repo, "require_solving", lambda *args: (project, {}))
    store.conn.execute(insert(t.investigation_intents).values(
        project_id="p1", id="i001", description="静态资源排除", worker="execute",
        created_at=datetime(2026, 1, 1)))
    real_intent_view = repo.intent_view
    monkeypatch.setattr(repo, "intent_view", lambda conn, project_id, row: repo.public_row(row))
    repo.conclude(
        store.conn, "p1", "i001", "execute", None, fact_ids=[],
        ledger_evidence=coverage.intent_exclusions(store.conn, "p1", "i001"),
    )
    monkeypatch.setattr(repo, "intent_view", real_intent_view)
    row = store.conn.execute(
        select(t.investigation_intents).where(t.investigation_intents.c.id == "i001")
    ).mappings().one()
    view = repo.intent_view(store.conn, "p1", dict(row), edge_rows=[], asset_rows=[])
    assert view["to"] is None
    assert view["product"] == {"kind": "coverage", "count": 1, "observation_ids": [entry["observation_id"]]}

    # Fact-producing and unfinished Steps carry no coverage product.
    assert "product" not in repo.intent_view(
        store.conn, "p1", {**dict(row), "to_fact_id": "f009", "execution_json": None}, edge_rows=[], asset_rows=[])

    detail = {
        "origin": {"id": "origin", "description": "start"}, "hints": [], "intents": [view],
        "goals": [{"id": "g001", "status": "active", "seed_facts": []}], "facts": [], "subgoals": [],
    }
    # The Step has no Goal binding yet; the FGS reference set must skip its empty `to`.
    view["goal_id"] = "g001"
    _, _, _, facts = scoped(detail, "g001")
    assert facts == []

    view.update(created_at="2026-01-02", concluded_at="2026-01-03", from_facts=[])
    monkeypatch.setattr(export, "project_document", lambda *a: {
        **detail, "project": {"created_at": "2026-01-01"}})
    text = export.export_timeline(store.conn, "p1")
    assert "produced: 覆盖台账（1 条）" in text
    assert "None" not in text
