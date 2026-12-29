"""Asset history preserves source/Goal boundaries without changing coverage."""
from types import SimpleNamespace

import pytest
from sqlalchemy import (
    Column,
    Integer,
    MetaData,
    Table,
    create_engine,
    delete,
    insert,
    select,
    update,
)

from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets import history, tools

TABLES = (
    t.investigation_projects, t.investigation_goals, t.investigation_subgoals,
    t.investigation_intents, t.investigation_intent_edges, t.investigation_facts,
    t.investigation_assets, t.investigation_project_assets,
    t.investigation_asset_observations, t.investigation_asset_relations,
    t.investigation_fact_assets, t.investigation_fact_observations,
)


@pytest.fixture
def store(monkeypatch):
    engine = create_engine("sqlite://")
    metadata = MetaData()
    for source in TABLES:
        columns = []
        for column in source.c:
            kind = Integer() if column.name == "pk_id" else column.type.as_generic()
            if hasattr(kind, "collation"):
                kind.collation = None
            columns.append(Column(column.name, kind,
                                  primary_key=column.primary_key, nullable=True))
        Table(source.name, metadata, *columns)
    metadata.create_all(engine)
    monkeypatch.setattr(repo, "scope", lambda *a, **kw: (None, {}))
    with engine.begin() as conn:
        conn.execute(insert(t.investigation_projects), [
            {"project_id": p, "asset_revision": 1, "frontier_revision": 1}
            for p in ("p", "peer")])
        conn.execute(insert(t.investigation_goals), [
            {"project_id": "p", "id": g, "seed_facts_json": []}
            for g in ("g1", "g2")])
        conn.execute(insert(t.investigation_project_assets), [
            {"project_id": "p", "asset_id": a} for a in ("direct", "dns", "indirect")])
        conn.execute(insert(t.investigation_intents), [
            {"project_id": "p", "id": "i1", "goal_id": "g1"},
            {"project_id": "p", "id": "i2", "goal_id": "g2"}])
        for oid, project, asset, step, attrs in (
            ("o1", "p", "direct", "i1", {"actor": "alice", "status_code": 200}),
            ("o2", "p", "direct", "i1", {"actor": "bob", "status_code": 403}),
            ("o3", "p", "direct", "i2", {"actor": "other-goal"}),
            ("o4", "peer", "direct", "i1", {"actor": "other-project"}),
            ("o5", "p", "dns", "system:dns", {"source_kind": "dns_probe"}),
        ):
            conn.execute(insert(t.investigation_asset_observations).values(
                id=oid, project_id=project, asset_id=asset, intent_id=step,
                summary=oid, attributes_json=attrs))
        conn.execute(insert(t.investigation_asset_relations).values(
            project_id="p", id="r1", src_asset_id="indirect", dst_asset_id="dns",
            kind="RESOLVES_TO", basis="dns_probe"))
        for fact, step in (("f1", "i1"), ("f2", "i2")):
            conn.execute(insert(t.investigation_facts).values(
                project_id="p", id=fact, claim=fact))
            conn.execute(insert(t.investigation_fact_assets).values(
                project_id="p", fact_id=fact, asset_id="direct"))
            conn.execute(insert(t.investigation_intent_edges).values(
                project_id="p", intent_id=step, fact_id=fact, edge_role="product"))
    return engine


def test_history_is_scoped_paginated_and_keeps_both_identities(store):
    with store.begin() as conn:
        first = history.history(conn, "p", "g1", "direct", limit=1)
        second = history.history(conn, "p", "g1", "direct", limit=1,
                                 cursor=first["next_cursor"],
                                 view_version=first["view_version"])
        assert [i["conditions"]["actor"] for page in (first, second)
                for i in page["items"]] == ["bob", "alice"]
        assert first["evidence_status"]["direct_step_observations"] == 2
        assert [f["id"] for f in first["facts"]] == ["f1"]
        assert second["next_cursor"] is None
        assert first["items"][0]["conditions"]["account_slot"] is None
        # Reading does not add coverage anchors.
        assert len(conn.execute(select(t.investigation_fact_assets)).all()) == 2


def test_old_observation_recovers_only_method_from_asset_identity(store):
    with store.begin() as conn:
        conn.execute(insert(t.investigation_assets).values(
            id="direct", identity_json={"method": "GET"}))
        page = history.history(conn, "p", "g1", "direct")
        assert page["items"][0]["conditions"]["method"] == "GET"
        assert page["items"][0]["method_source"] == "asset_identity"
        assert page["items"][0]["conditions_source"] is None
        assert page["items"][0]["conditions"]["account_slot"] is None


def test_dns_and_indirect_relation_never_become_direct_observations(store):
    with store.begin() as conn:
        dns = history.history(conn, "p", "g1", "dns")
        indirect = history.history(conn, "p", "g1", "indirect")
        assert dns["items"][0]["source_kind"] == "system_dns"
        assert dns["evidence_status"]["missing_direct_observation"]
        assert indirect["items"] == []
        assert indirect["evidence_status"]["missing_direct_observation"]
        assert indirect["relations"][0]["evidence_role"] == "indirect_relation"


def test_ev_i070_nine_asset_design_fixture_preserves_four_one_four_sources(store):
    """Synthetic design fixture; the archived snapshot predates actual i070."""
    assets = [f"ev-{number}" for number in range(9)]
    with store.begin() as conn:
        conn.execute(insert(t.investigation_project_assets), [
            {"project_id": "p", "asset_id": asset} for asset in assets
        ])
        conn.execute(insert(t.investigation_intents).values(project_id="p", id="i070", goal_id="g1"))
        for number, asset in enumerate(assets[:5]):
            conn.execute(insert(t.investigation_asset_observations).values(
                project_id="p", id=f"ev-o{number}", asset_id=asset,
                intent_id="i070" if number < 4 else "system:dns",
                summary="direct HTTP control" if number < 4 else "system DNS only",
                attributes_json={"actor": "anonymous"} if number < 4 else {"source_kind": "dns_probe"},
            ))
        for number, asset in enumerate(assets[5:7]):
            conn.execute(insert(t.investigation_asset_relations).values(
                project_id="p", id=f"ev-r{number}", src_asset_id=asset,
                dst_asset_id=assets[4], kind="RESOLVES_TO", basis="dns_probe",
            ))
        before = conn.execute(select(t.investigation_fact_assets)).all()
        pages = [history.history(conn, "p", "g1", asset) for asset in assets]
        direct = [page for page in pages if page["evidence_status"]["direct_step_observations"]]
        dns = [page for page in pages if page["evidence_status"]["system_dns_observations"]]
        missing = [page for page in pages if not page["items"]]
        assert (len(direct), len(dns), len(missing)) == (4, 1, 4)
        assert all(page["evidence_status"]["missing_direct_observation"] for page in [*dns, *missing])
        assert all(item["source_kind"] == "direct_step_observation" for page in direct for item in page["items"])
        assert dns[0]["items"][0]["source_kind"] == "system_dns"
        assert sum(bool(page["relations"]) for page in missing) == 2
        assert all(relation["evidence_role"] == "indirect_relation" for page in missing for relation in page["relations"])
        assert conn.execute(select(t.investigation_fact_assets)).all() == before


def test_history_detects_withdrawal_during_paging_and_supports_old_cursor(store):
    with store.begin() as conn:
        first = history.history(conn, "p", "g1", "direct", limit=1)
        repo.withdraw_facts(conn, "p", ["f1"], "control invalid")
        changed = history.history(conn, "p", "g1", "direct", limit=1,
                                  cursor=first["next_cursor"],
                                  view_version=first["view_version"])
        assert changed["view_changed"] and changed["next_cursor"] == 0
        assert changed["items"] == []
        refreshed = history.history(conn, "p", "g1", "direct")
        assert refreshed["facts"][0]["withdrawn_reason"] == "control invalid"
        legacy = history.history(conn, "p", "g1", "direct", cursor=first["next_cursor"])
        assert legacy["items"][0]["id"] == "o1"


def test_summary_only_basis_has_same_goal_visibility_as_fgs(store):
    from cyber_agent.scenarios.investigation.fgs.context import scoped

    with store.begin() as conn:
        conn.execute(delete(t.investigation_intent_edges).where(
            t.investigation_intent_edges.c.fact_id == "f1"))
        basis = {"fact_ids": ["f1"]}
        conn.execute(insert(t.investigation_subgoals).values(
            project_id="p", id="sg1", goal_id="g1", evidence_facts_json=[],
            summary_basis_json=basis))
        conn.execute(insert(t.investigation_fact_observations).values(
            project_id="p", fact_id="f1", observation_id="o1"))
        detail = {"goals": [{"id": "g1"}, {"id": "g2"}],
                  "subgoals": [{"goal_id": "g1", "summary_basis": basis}],
                  "intents": [{"goal_id": "g2", "produced": ["f2"]}],
                  "facts": [{"id": "f1"}, {"id": "f2"}]}
        for goal in ("g1", "g2"):
            page = history.history(conn, "p", goal, "direct")
            assert {f["id"] for f in page["facts"]} == {f["id"] for f in scoped(detail, goal)[3]}
        with pytest.raises(repo.SolvingNotFound):
            history.history(conn, "p", "g2", "direct", observation_id="o1")


def test_history_detects_reference_visibility_change_without_planner_wake(store):
    with store.begin() as conn:
        conn.execute(insert(t.investigation_fact_observations).values(
            project_id="p", fact_id="f2", observation_id="o3"))
        first = history.history(conn, "p", "g1", "direct", limit=1)
        conn.execute(insert(t.investigation_intent_edges).values(
            project_id="p", intent_id="i1", fact_id="f2", edge_role="source"))
        changed = history.history(conn, "p", "g1", "direct", cursor=first["next_cursor"],
                                  view_version=first["view_version"])
        assert changed["view_changed"] and changed["next_cursor"] == 0


def test_history_rejects_foreign_asset_goal_and_missing_asset_id(store):
    with store.begin() as conn:
        with pytest.raises(repo.SolvingConflict):
            history.history(conn, "p", "g1", "foreign")
        with pytest.raises(repo.SolvingNotFound):
            history.history(conn, "p", "foreign", "direct")
        with pytest.raises(repo.SolvingConflict, match="requires asset_id"):
            tools.execute(conn, SimpleNamespace(
                id="p", project_type="dast", require_capability=lambda n: None),
                SimpleNamespace(task_kind="execute", context={"goal_id": "g1"}),
                SimpleNamespace(tool_name="get_asset_context", arguments={"view": "history"}),
                SimpleNamespace())


def test_explicit_old_fact_reference_restores_original_observation(store):
    with store.begin() as conn:
        conn.execute(insert(t.investigation_fact_observations).values(
            project_id="p", fact_id="f2", observation_id="o3"))
        before = history.history(conn, "p", "g1", "direct")
        assert "o3" not in [o["id"] for o in before["items"]]
        conn.execute(insert(t.investigation_intent_edges).values(
            project_id="p", intent_id="i1", fact_id="f2", edge_role="source"))
        after = history.history(conn, "p", "g1", "direct")
        restored = next(o for o in after["items"] if o["id"] == "o3")
        assert restored["source_goal_id"] == "g2"
        assert restored["conditions"]["actor"] == "other-goal"
        assert next(f for f in after["facts"] if f["id"] == "f2")["observation_ids"] == ["o3"]


def test_exclusion_preserves_retest_condition_without_claiming_direct_probe(store):
    with store.begin() as conn:
        conn.execute(insert(t.investigation_asset_observations).values(
            project_id="p", id="exclude", asset_id="indirect", intent_id="i1",
            source_kind="agent_exclusion",
            summary="credentials unavailable", attributes_json={
                "source_kind": "agent_exclusion", "retest_when": "login restored"}))
        result = history.history(conn, "p", "g1", "indirect")
        assert result["evidence_status"]["missing_direct_observation"]
        assert result["evidence_status"]["exclusion_observations"] == 1
        assert result["items"][0]["source_kind"] == "exclusion"
        assert result["items"][0]["attributes"]["retest_when"] == "login restored"


def test_long_legacy_fact_uses_bounded_claim_and_original_node_reference(store):
    with store.begin() as conn:
        conn.execute(update(t.investigation_facts).where(
            t.investigation_facts.c.id == "f1").values(claim="x" * 10000))
        result = history.history(conn, "p", "g1", "direct")
        assert len(result["facts"][0]["claim"]) == 800
        assert result["facts"][0]["claim_truncated"]
        assert result["facts"][0]["read_more"] == {"kind": "fact", "id": "f1"}


def test_oversized_history_has_byte_budget_and_lossless_scoped_slices(store):
    import json

    with store.begin() as conn:
        oversized = "条件😀" * 40000
        conn.execute(update(t.investigation_asset_observations).where(
            t.investigation_asset_observations.c.id == "o2").values(
                attributes_json={"actor": oversized}))
        result = history.history(conn, "p", "g1", "direct")
        assert len(json.dumps(result, ensure_ascii=False, default=str).encode()) <= 64 * 1024
        assert result["truncated"]
        assert result["items"][0]["conditions_truncated"]
        assert result["items"][0]["read_more"]["observation_id"] == "o2"
        from cyber_agent.scenarios.investigation.scenario import InvestigationScenario

        worker = InvestigationScenario._worker_asset_history(
            conn, "p", "g1", {"intents": [{"id": "i1", "target_asset_ids": ["direct"]}], "facts": []}, {"id": "i1"}
        )["assets"][0]
        assert worker["truncated"]
        assert worker["observations"][0]["conditions_truncated"]
        assert worker["observations"][0]["source_goal_id"] == "g1"
        assert worker["observations"][0]["result_truncated"]
        parts, offset = [], 0
        while offset is not None:
            chunk = history.history(conn, "p", "g1", "direct",
                                    observation_id="o2", offset=offset, chars=12000)
            assert len(json.dumps(chunk, ensure_ascii=False).encode()) <= 64 * 1024
            parts.append(chunk["content"])
            offset = chunk["next_offset"]
        assert json.loads("".join(parts))["attributes"]["actor"] == oversized
        for observation_id in ("o3", "o4"):
            with pytest.raises(repo.SolvingNotFound):
                history.history(conn, "p", "g1", "direct", observation_id=observation_id)


def count_queries(engine):
    from sqlalchemy import event

    statements = []
    event.listen(engine, "before_cursor_execute",
                 lambda conn, cursor, statement, *a: statements.append(statement))
    return statements


def seed_many(conn, facts=3000, assets=12):
    ids = [f"m{n}" for n in range(assets)]
    conn.execute(insert(t.investigation_project_assets), [
        {"project_id": "p", "asset_id": a} for a in ids])
    conn.execute(insert(t.investigation_facts), [
        {"project_id": "p", "id": f"mf{n}", "claim": f"claim {n}"} for n in range(facts)])
    conn.execute(insert(t.investigation_fact_assets), [
        {"project_id": "p", "fact_id": f"mf{n}", "asset_id": ids[n % assets]} for n in range(facts)])
    conn.execute(insert(t.investigation_asset_observations), [
        {"project_id": "p", "id": f"mo{n}", "asset_id": ids[n % assets], "intent_id": "i1",
         "summary": f"obs {n}", "attributes_json": {}} for n in range(facts)])
    return ids


def test_history_many_matches_history_and_shares_one_visibility_pass(store):
    with store.begin() as conn:
        ids = seed_many(conn, facts=240, assets=6)
        statements = count_queries(store)
        many = history.history_many(conn, "p", "g1", ids, limit=5)
        many_queries = len(statements)
        statements.clear()
        singles = {a: history.history(conn, "p", "g1", a, limit=5) for a in ids}
        single_queries = len(statements)
    assert many == singles
    # Per-asset page reads remain; the visibility/version pass is paid once.
    assert many_queries <= 8 + 7 * len(ids)
    assert many_queries < single_queries * 0.6


def test_history_cost_does_not_grow_with_the_number_of_assets_or_facts(store):
    import time

    with store.begin() as conn:
        ids = seed_many(conn, facts=4000, assets=12)
        statements = count_queries(store)
        started = time.perf_counter()
        history.history_many(conn, "p", "g1", ids[:8], limit=5)
        elapsed = time.perf_counter() - started
        # The shared scope (goals, subgoals, three aggregates) is fixed; the rest
        # is a handful of bounded per-asset page reads.
        assert len(statements) <= 8 * 7 + 12
        assert elapsed < 5
        statements.clear()
        history.history(conn, "p", "g1", ids[0], limit=5)
        # The version no longer loads every visible Fact/observation/link row.
        assert not any("count(" not in s.lower() and "investigation_facts.claim" in s.lower()
                       and "limit" not in s.lower() for s in statements)


def test_view_version_moves_on_new_evidence_withdrawal_and_new_links_only(store):
    with store.begin() as conn:
        base = history.history(conn, "p", "g1", "direct")["view_version"]
        assert history.history(conn, "p", "g1", "direct")["view_version"] == base
        # A different asset's page shares the project-wide evidence state only.
        conn.execute(insert(t.investigation_asset_observations).values(
            project_id="p", id="o9", asset_id="direct", intent_id="i1", summary="o9",
            attributes_json={}))
        with_obs = history.history(conn, "p", "g1", "direct")["view_version"]
        assert with_obs != base
        conn.execute(insert(t.investigation_facts).values(project_id="p", id="f9", claim="new"))
        with_fact = history.history(conn, "p", "g1", "direct")["view_version"]
        assert with_fact != with_obs
        conn.execute(insert(t.investigation_fact_observations).values(
            project_id="p", fact_id="f9", observation_id="o9"))
        with_link = history.history(conn, "p", "g1", "direct")["view_version"]
        assert with_link != with_fact
        repo.withdraw_facts(conn, "p", ["f1"], "invalid")
        assert history.history(conn, "p", "g1", "direct")["view_version"] != with_link


def test_worker_history_is_capped_with_targets_first_and_reports_the_rest(store):
    from cyber_agent.scenarios.investigation.scenario import InvestigationScenario
    from cyber_agent.scenarios.investigation.scenario_prompts import (
        WORKER_HISTORY_ASSETS,
    )

    with store.begin() as conn:
        ids = seed_many(conn, facts=60, assets=12)
        detail = {
            "intents": [{"id": "i1", "target_asset_ids": ids[10:], "from_facts": ["mf0", "mf1"]}],
            "facts": [{"id": "mf0", "asset_ids": ids[:6]}, {"id": "mf1", "asset_ids": ids[6:9]}],
        }
        result = InvestigationScenario._worker_asset_history(conn, "p", "g1", detail, {"id": "i1"})
    shown = [entry["asset_id"] for entry in result["assets"]]
    assert len(shown) == WORKER_HISTORY_ASSETS == 8
    assert shown[:2] == ids[10:]  # targets before Fact anchors
    more = result["more"]
    assert more["omitted_asset_count"] == len({*ids[10:], *ids[:9]}) - 8
    assert more["read_more"] == {"view": "history", "asset_id": more["asset_ids"][0]}
    assert set(shown).isdisjoint(more["asset_ids"])


def test_worker_history_without_overflow_has_no_omission_notice(store):
    from cyber_agent.scenarios.investigation.scenario import InvestigationScenario

    with store.begin() as conn:
        result = InvestigationScenario._worker_asset_history(
            conn, "p", "g1", {"intents": [{"id": "i1", "target_asset_ids": ["direct"]}], "facts": []},
            {"id": "i1"})
    assert result["more"] is None and [e["asset_id"] for e in result["assets"]] == ["direct"]


def test_shared_worker_budget_is_not_floored_and_still_terminates(store):
    from cyber_agent.scenarios.investigation.fgs.context import PROMPT_BYTES
    from cyber_agent.scenarios.investigation.scenario import InvestigationScenario

    with store.begin() as conn:
        ids = seed_many(conn, facts=40, assets=8)
        conn.execute(update(t.investigation_asset_observations).values(
            attributes_json={"actor": "条件😀" * 4000}))
        detail = {"intents": [{"id": "i1", "target_asset_ids": ids}], "facts": []}
        result = InvestigationScenario._worker_asset_history(conn, "p", "g1", detail, {"id": "i1"})
    assert len(result["assets"]) == 8
    assert all(entry["next_cursor"] is not None or len(entry["observations"]) <= 5 for entry in result["assets"])
    pages = history.history_many(store.connect(), "p", "g1", ids, limit=5, budget_bytes=PROMPT_BYTES // 8)
    import json

    total = sum(len(json.dumps(p, ensure_ascii=False, default=str).encode()) for p in pages.values())
    assert total <= PROMPT_BYTES


def test_migrated_rows_are_system_rows_without_a_step_link(store):
    with store.begin() as conn:
        conn.execute(insert(t.investigation_asset_observations).values(
            id="o6", project_id="p", asset_id="dns", intent_id="system:migration",
            summary="carried over", attributes_json={"source_kind": "agent_dimension_outcome"}))
        page = history.history(conn, "p", "g1", "dns")
        migrated = next(item for item in page["items"] if item["id"] == "o6")
        assert migrated["read_more"] is None  # Not a Step anyone can open.
        assert migrated["source_kind"] == "risk_coverage"
        assert page["evidence_status"]["direct_step_observations"] == 0
