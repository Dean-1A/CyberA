"""Causal heat, bounded role input and version-bound live paging."""

from copy import deepcopy

from cyber_agent.scenarios.investigation.fgs.context import (
    PROMPT_BYTES,
    correction_reason,
    encode,
    source_signature,
    summary_basis_status,
)
from cyber_agent.scenarios.investigation.fgs.heat import heat_projection
from cyber_agent.scenarios.investigation.fgs.pages import (
    add_worker_history,
    graph_page,
    prompt_context,
)


def graph():
    return {
        "project_id": "p1",
        "origin": {"id": "origin"},
        "goals": [{"id": "g1", "status": "active", "description": "access control"}],
        "subgoals": [
            {
                "id": "sg1",
                "goal_id": "g1",
                "status": "open",
                "description": "training",
                "success_criteria": "same identity and actual HTTP method",
            }
        ],
        "intents": [
            {
                "id": "i065",
                "goal_id": "g1",
                "sub_goal_id": "sg1",
                "description": "anonymous controls",
                "from_facts": [],
                "produced": ["f294"],
                "concluded_at": "done",
                "execution": {
                    "checkpoint": "87/87 valid anonymous controls: same soft 401"
                },
            },
            {
                "id": "i066",
                "goal_id": "g1",
                "description": "other batch",
                "from_facts": [],
                "produced": ["f299"],
                "concluded_at": "done",
                "execution": {
                    "checkpoint": "0/138 valid measurements; measurement failed"
                },
            },
            {
                "id": "i067",
                "goal_id": "g1",
                "description": "new anonymous test",
                "from_facts": ["f294"],
                "produced": [],
                "concluded_at": None,
                "execution": {},
            },
        ],
        "facts": [
            {
                "id": "f294",
                "claim": "87/87 anonymous same soft 401",
                "evidence": "method-specific observations",
                "asset_ids": ["a1"],
            },
            {
                "id": "f299",
                "claim": "0/138 valid; measurement failed",
                "evidence": "failed before HTTP",
                "asset_ids": ["a1"],
            },
        ],
        "hints": [],
    }


def test_old_fact_reference_reheats_causal_producer_not_same_asset_batch():
    view = heat_projection(graph(), "g1")
    assert view["hot_steps"] == ["i065", "i067"]
    assert view["hot_facts"] == ["f294"]
    assert "被 Step i067 引用" in view["heat_reasons"]["f294"][0]
    (card,) = view["cold_cards"]
    assert card["member_step_ids"] == ["i066"]  # historical root retained
    assert "0/138" in card["summary"] and "measurement failed" in card["summary"]
    assert card["source_refs"] == [
        {"kind": "step", "id": "i066"},
        {"kind": "fact", "id": "f299"},
    ]


def test_hot_chain_traverses_dependencies_and_covers_never_affects_heat():
    detail = graph()
    detail["intents"][-1]["depends_on"] = ["i066"]
    detail["covers"] = [{"from": "digest", "to": "unrelated"}]
    view = heat_projection(detail, "g1")
    assert set(view["hot_steps"]) == {"i065", "i066", "i067"}
    assert "unrelated" not in view["hot_steps"]
    assert view["cold_cards"] == []


def test_open_subgoal_has_independent_cold_step_and_no_mixed_measurement_claim():
    detail = graph()
    detail["intents"][-1]["from_facts"] = []
    view = prompt_context(detail, "g1", structured=True, overview=True)
    cards = [row for row in view["items"] if row["kind"] == "digest"]
    assert len(cards) == 2
    assert all(
        not ("87/87" in card["summary"] and "0/138" in card["summary"])
        for card in cards
    )
    assert [card["id"] for card in cards] == ["step:i066", "step:i065"]
    assert cards[1]["conditions"] == ["same identity and actual HTTP method"]
    assert view["projection"]["schema_version"] == 1
    fallback = prompt_context(
        detail, "g1", structured=True, overview=True, heat_enabled=False
    )
    assert "projection" not in fallback
    assert not any(row["kind"] == "digest" for row in fallback["items"])


def test_retraction_changes_versions_and_keeps_original_claim_with_warning():
    detail = graph()
    detail["intents"][-1]["from_facts"] = []
    before = heat_projection(detail, "g1")
    detail["facts"][1].update(withdrawn_at="now", withdrawn_reason="failed measuring")
    after = heat_projection(detail, "g1")
    old, new = before["cold_cards"][1], after["cold_cards"][1]
    assert old["version_id"] != new["version_id"]
    assert new["status"] == "stale"
    # f299 is i066's own product, not a basis it read.
    assert new["invalid_reasons"] == ["产出 f299 已撤回"]
    assert new["observations"][0]["withdrawn"] is True


def test_only_facts_a_step_read_or_produced_decide_its_card():
    detail = graph()
    # i066 left a process record f299 beside its result f300; i067 read f300.
    detail["intents"][1]["produced"] = ["f299", "f300"]
    detail["facts"].append(
        {"id": "f300", "claim": "0/139 valid; measurement failed", "evidence": "log"}
    )
    detail["intents"][-1].update(concluded_at="done", from_facts=["f300"])
    detail["facts"][1].update(withdrawn_at="now", withdrawn_reason="process record")
    cards = {c["branch_key"]: c for c in heat_projection(detail, "g1")["cold_cards"]}
    assert cards["step:i066"]["invalid_reasons"] == ["产出 f299 已撤回"]
    assert cards["step:i067"]["status"] == "valid"
    assert cards["step:i067"]["member_fact_ids"] == ["f300"]

    # A Step that read the withdrawn Fact is invalidated.
    detail["intents"][-1]["from_facts"] = ["f299", "f300"]
    cards = {c["branch_key"]: c for c in heat_projection(detail, "g1")["cold_cards"]}
    assert cards["step:i067"]["status"] == "stale"
    assert cards["step:i067"]["invalid_reasons"] == ["依据 f299 已撤回"]


def test_a_steps_own_correction_keeps_it_and_its_dependants_valid():
    detail = graph()
    detail["intents"][1]["produced"] = ["f299", "f300"]
    detail["facts"][1].update(
        withdrawn_at="now", withdrawn_reason=correction_reason("f300")
    )
    detail["facts"].append(
        {"id": "f300", "claim": "0/139 valid; measurement failed", "evidence": "log"}
    )
    # i067 builds on i066's corrected result, so i066 is its anchor.
    detail["intents"][-1].update(concluded_at="done", from_facts=["f300"])
    cards = {c["branch_key"]: c for c in heat_projection(detail, "g1")["cold_cards"]}
    for key in ("step:i066", "step:i067"):
        assert cards[key]["status"] == "valid", cards[key]["invalid_reasons"]
        assert "f299" not in cards[key]["member_fact_ids"]
    assert [o["fact_id"] for o in cards["step:i066"]["observations"]] == ["f300"]

    # A Step that cited the old version is invalidated and says what replaced it.
    detail["intents"][-1]["from_facts"] = ["f299"]
    cards = {c["branch_key"]: c for c in heat_projection(detail, "g1")["cold_cards"]}
    assert cards["step:i067"]["status"] == "stale"
    assert cards["step:i067"]["invalid_reasons"] == ["依据 f299 已被 f300 更正"]


def test_basis_checks_actual_source_content_not_subgoal_updated_timestamp():
    detail = graph()
    fact = detail["facts"][0]
    sg = {"summary_basis": {"fact_signatures": {"f294": source_signature(fact)}}}
    assert summary_basis_status(sg, {"f294": fact})["status"] == "valid"
    assert (
        summary_basis_status(sg, {"f294": {**fact, "evidence": "changed"}})["status"]
        == "stale"
    )
    assert summary_basis_status({}, {})["status"] == "unknown"
    assert summary_basis_status(sg, {})["status"] == "stale"


def test_reopened_summary_is_invalid_and_reheats_original_branch():
    detail = graph()
    detail["subgoals"][0]["summary_basis"] = {"invalid_reasons": ["分支重开"]}
    detail["intents"][-1]["from_facts"] = []
    view = heat_projection(detail, "g1")
    assert "i065" in view["hot_steps"]
    assert "分支重开" in view["heat_reasons"]["i065"]


def test_versions_are_project_goal_scoped_and_live_paging_detects_changes():
    detail = graph()
    detail["intents"][-1]["from_facts"] = []
    before = heat_projection(detail, "g1")
    other = deepcopy(detail)
    other["project_id"] = "p2"
    assert (
        before["cold_cards"][0]["version_id"]
        != heat_projection(other, "g1")["cold_cards"][0]["version_id"]
    )
    first = graph_page(detail, "g1", limit=1)
    assert first["next_cursor"].startswith("v1|")
    detail["facts"][0]["withdrawn_at"] = "now"
    changed = graph_page(detail, "g1", cursor=first["next_cursor"], limit=1)
    assert changed["view_changed"] is True
    legacy = graph_page(detail, "g1", cursor="0:sg1", limit=1)
    assert "view_changed" not in legacy


def test_same_asset_history_is_fair_bounded_and_does_not_change_direct_facts():
    base = {"facts": [{"id": "f294", "evidence": "direct"}], "step": {"id": "i067"}}
    histories = [
        {
            "asset_id": asset,
            "read_more": {"view": "history", "asset_id": asset},
            "facts": [{"id": "old", "claim": "history" * 700}],
            "observations": [],
        }
        for asset in ("a1", "a2")
    ]
    view = add_worker_history(base, histories)
    assert len(encode(view).encode()) <= PROMPT_BYTES
    assert len(view["worker_asset_history"]) == 2
    assert all(
        item["facts"] and item["omitted_items"] == 0
        for item in view["worker_asset_history"]
    )
    assert view["facts"] == [{"id": "f294", "evidence": "direct"}]


def test_missing_goal_evidence_never_reads_other_goals_history():
    detail = graph()
    detail["goals"].append({"id": "g2", "status": "closed", "description": "other"})
    detail["intents"].append(
        {
            "id": "i999",
            "goal_id": "g2",
            "description": "secret",
            "from_facts": [],
            "produced": ["f999"],
            "concluded_at": "done",
        }
    )
    detail["facts"].append({"id": "f999", "claim": "other identity secret"})
    assert "secret" not in encode(heat_projection(detail, "g1"))


def test_history_entrypoint_survives_exactly_full_direct_evidence():
    view = {"step": {"id": "i1"}, "facts": [{"id": "f1", "evidence": ""}]}
    view["facts"][0]["evidence"] = "x" * (PROMPT_BYTES - len(encode(view).encode()))
    assert len(encode(view).encode()) == PROMPT_BYTES
    result = add_worker_history(
        view,
        [
            {
                "asset_id": "a1",
                "read_more": {"view": "history", "asset_id": "a1"},
                "facts": [{"id": "old"}],
            }
        ],
    )
    assert result["worker_asset_history"][0]["asset_id"] == "a1"
    assert result["facts"][0] == {"id": "f1", "evidence_ref": "get_node"}
    assert len(encode(result).encode()) <= PROMPT_BYTES


def test_external_predecessor_source_change_invalidates_only_dependent_card():
    detail = graph()
    detail["intents"][-1]["concluded_at"] = "done"
    detail["intents"][-1]["from_facts"] = []
    detail["intents"][-1]["depends_on"] = ["i065"]
    before = {c["branch_key"]: c for c in heat_projection(detail, "g1")["cold_cards"]}
    detail["intents"][0]["execution"]["checkpoint"] = "corrected source condition"
    after = {c["branch_key"]: c for c in heat_projection(detail, "g1")["cold_cards"]}
    assert before["step:i067"]["version_id"] != after["step:i067"]["version_id"]
    assert before["step:i066"]["version_id"] == after["step:i066"]["version_id"]


def test_legacy_to_only_fact_is_a_cold_member_and_retrievable_in_planner():
    detail = graph()
    detail["intents"][-1]["from_facts"] = []
    detail["intents"][0].update(produced=[], to="f294")
    view = heat_projection(detail, "g1")
    card = next(c for c in view["cold_cards"] if c["branch_key"] == "step:i065")
    assert card["member_fact_ids"] == ["f294"]
    assert {"kind": "fact", "id": "f294"} in card["source_refs"]
    assert card["source_manifest"]["edges"]["produced"] == ["f294"]
    planner = prompt_context(detail, "g1", structured=True, overview=True)
    cold = next(c for c in planner["items"] if c["kind"] == "digest" and c["id"] == "step:i065")
    assert cold["observations"][0]["fact_id"] == "f294"
    current = detail["intents"][-1]
    current["depends_on"] = ["i065"]
    worker = prompt_context(detail, "g1", intent_id=current["id"], structured=True)
    assert "f294" in {f["id"] for f in worker["facts"]}


def test_graph_page_detects_new_hint_between_pages():
    detail = graph()
    first = graph_page(detail, "g1", limit=1)
    detail["hints"] = [{"id": "h1", "content": "new identity constraint"}]
    changed = graph_page(detail, "g1", cursor=first["next_cursor"], limit=50)
    assert changed["view_changed"]
    assert any(item["id"] == "h1" for item in changed["items"])


def test_history_fallback_keeps_long_legacy_claim_within_budget():
    detail = graph()
    detail["subgoals"] = []
    detail["intents"] = detail["intents"][-1:]
    detail["facts"] = detail["facts"][:1]
    detail["facts"][0].update(claim="a" * 64715, evidence="b" * 100000)
    before = prompt_context(detail, "g1", intent_id="i067", structured=True)
    assert len(encode(before).encode()) <= PROMPT_BYTES
    detail["worker_asset_history"] = [{"asset_id": "a1", "read_more": {"view": "history", "asset_id": "a1"}}]
    after = prompt_context(detail, "g1", intent_id="i067", structured=True)
    assert len(encode(after).encode()) <= PROMPT_BYTES
    assert after["facts"][0]["id"] == "f294"
    assert "worker_asset_history" in after or after["worker_asset_history_ref"]


def test_active_primitives_stay_pinned_hot_and_reheat_source_fact_across_closed_steps():
    detail = graph()
    # Close every step and drop direct fact references so without primitives all fold cold.
    for step in detail["intents"]:
        step["concluded_at"] = "done"
        step["from_facts"] = []
    baseline = heat_projection(detail, "g1")
    assert baseline["hot_facts"] == []
    assert baseline["hot_steps"] == []
    assert baseline["pinned_primitives"] == []
    assert len(baseline["cold_cards"]) == 3

    # Add one active primitive citing f294 (produced by closed i065) and one invalidated primitive citing f299.
    detail["primitives"] = [
        {
            "id": "p001",
            "kind": "capability_gadget",
            "subtype": "ssrf_sink",
            "summary": "SSRF on /api/fetch",
            "source_fact_id": "f294",
            "status": "active",
        },
        {
            "id": "p002",
            "kind": "credential_or_secret",
            "subtype": "expired_token",
            "summary": "Expired token",
            "source_fact_id": "f299",
            "status": "invalidated",
        },
    ]
    view = heat_projection(detail, "g1")
    assert [p["id"] for p in view["pinned_primitives"]] == ["p001"]
    assert view["hot_facts"] == ["f294"]
    assert "活跃攻击原语 p001" in view["heat_reasons"]["f294"][0]
    assert "i065" in view["hot_steps"]
    # Unrelated concluded Steps (i066, i067) still fold into cold cards.
    cold_keys = {c["branch_key"] for c in view["cold_cards"]}
    assert cold_keys == {"step:i066", "step:i067"}
    assert view["view_version"] != baseline["view_version"]


def test_chain_opportunity_wake_keeps_cross_stage_ancestor_facts_hot():
    detail = graph()
    for step in detail["intents"]:
        step["concluded_at"] = "done"
        step["from_facts"] = []
    detail["chain_opportunities"] = [
        {
            "opportunity_key": "ssrf_to_internal_service:p001:10.0.0.5:8080",
            "rule": "ssrf_to_internal_service",
            "title": "SSRF -> internal 10.0.0.5:8080",
            "source_fact_ids": ["f294", "f299"],
        }
    ]
    view = heat_projection(
        detail,
        "g1",
        wake_sources=[
            {
                "kind": "chain_opportunity",
                "id": "ssrf_to_internal_service:p001:10.0.0.5:8080",
            }
        ],
    )
    assert set(view["hot_facts"]) == {"f294", "f299"}
    assert set(view["hot_steps"]) == {"i065", "i066"}
    assert any("攻击链机会" in r for r in view["heat_reasons"]["f294"])
    assert any("攻击链机会" in r for r in view["heat_reasons"]["f299"])
    # Unrelated concluded Step i067 still folds into a cold card.
    assert [c["branch_key"] for c in view["cold_cards"]] == ["step:i067"]

    # Decide planner view exposes pinned_primitives and keeps hot facts inline.
    planner = prompt_context(
        detail,
        "g1",
        structured=True,
        overview=True,
        wake_sources=[
            {
                "kind": "chain_opportunity",
                "id": "ssrf_to_internal_service:p001:10.0.0.5:8080",
            }
        ],
    )
    hot_fact_ids = {item["id"] for item in planner["items"] if item["kind"] == "fact"}
    assert hot_fact_ids == {"f294", "f299"}
    assert "pinned_primitives" in planner["projection"]


def test_enrich_detail_for_planning_feeds_primitives_chains_and_hypotheses_into_heat():
    from datetime import UTC, datetime
    from types import SimpleNamespace

    from sqlalchemy import (
        JSON,
        Boolean,
        Column,
        DateTime,
        Integer,
        MetaData,
        String,
        Table,
        Text,
        create_engine,
        insert,
    )

    from cyber_agent.core.projects.models import CAPABILITIES, ProjectType
    from cyber_agent.persistence import tables as t
    from cyber_agent.scenarios.investigation import hypotheses, primitives
    from cyber_agent.scenarios.investigation import repository as repo

    engine = create_engine("sqlite://")
    meta = MetaData()
    for src in (
        t.investigation_projects,
        t.investigation_primitives,
        t.investigation_hypotheses,
        t.investigation_planning_events,
        t.investigation_assets,
        t.investigation_project_assets,
        t.investigation_fact_assets,
        t.investigation_dast_identities,
    ):
        cols = []
        for col in src.columns:
            tname = type(col.type).__name__.upper()
            if col.primary_key and col.name == "pk_id":
                col_type = Integer()
            elif "JSON" in tname:
                col_type = JSON()
            elif "BOOL" in tname:
                col_type = Boolean()
            elif "DATETIME" in tname:
                col_type = DateTime()
            elif "INT" in tname:
                col_type = Integer()
            elif "TEXT" in tname:
                col_type = Text()
            else:
                col_type = String()
            cols.append(
                Column(
                    col.name,
                    col_type,
                    primary_key=col.primary_key,
                    nullable=True,
                    autoincrement=col.autoincrement if col.primary_key and col.name == "pk_id" else "auto",
                )
            )
        Table(src.name, meta, *cols)
    meta.create_all(engine)

    pid = "proj_" + "e" * 32
    project = SimpleNamespace(id=pid, capabilities=CAPABILITIES[ProjectType.DAST])
    with engine.begin() as conn:
        conn.execute(
            insert(t.investigation_projects).values(
                project_id=pid,
                phase="solving",
                active_goal_id="g1",
                origin_description="origin",
                frontier_revision=1,
            )
        )
        primitives.record_primitive(
            conn,
            pid,
            kind="capability_gadget",
            subtype="ssrf_sink",
            summary="SSRF on /api/fetch",
            source_fact_id="f294",
            project=project,
        )
        primitives.record_primitive(
            conn,
            pid,
            kind="domain_object_pool",
            subtype="internal_service",
            summary="Internal admin on 10.0.0.5:8080",
            attributes={"host_port": "10.0.0.5:8080"},
            source_fact_id="f299",
            project=project,
        )
        hypotheses.create_hypothesis(
            conn,
            pid,
            "g1",
            title="SSRF pivot to internal admin",
            statement="Use SSRF sink to reach 10.0.0.5:8080",
            primitive_ids=["p001", "p002"],
        )

        detail = graph()
        detail["project_id"] = pid
        detail["active_goal_id"] = "g1"
        for step in detail["intents"]:
            step["concluded_at"] = "done"
            step["from_facts"] = []

        repo.enrich_detail_for_planning(conn, pid, detail, project=project)
        assert len(detail["primitives"]) == 2
        assert len(detail["hypotheses"]) == 1
        assert len(detail["chain_opportunities"]) >= 1

        view = heat_projection(detail, "g1")
        assert set(view["hot_facts"]) == {"f294", "f299"}
        assert set(view["hot_steps"]) == {"i065", "i066"}

        # Rollback via capability_flags disables enrichment immediately.
        rolled_back = graph()
        rolled_back["project_id"] = pid
        rolled_back["active_goal_id"] = "g1"
        repo.enrich_detail_for_planning(
            conn,
            pid,
            rolled_back,
            project=project,
            flags={
                "primitive_graph": False,
                "chain_matcher": False,
                "hypothesis_tree": False,
            },
        )
        assert rolled_back["primitives"] == []
        assert rolled_back["hypotheses"] == []
        assert rolled_back["chain_opportunities"] == []
        _ = datetime.now(UTC)
    engine.dispose()
