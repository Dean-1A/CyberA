import json

import pytest

from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.fgs.context import (
    DECIDE_PROMPT_BYTES,
    PROMPT_BYTES,
    READ_BYTES,
    encode,
    wake_view,
)
from cyber_agent.scenarios.investigation.fgs.pages import (
    graph_page,
    node_slice,
    prompt_context,
)


def fixture_graph(count=100):
    detail = {
        "origin": {"id": "origin", "description": "start"},
        "goals": [
            {
                "id": "g001",
                "status": "active",
                "description": "prove result",
                "seed_facts": [],
            }
        ],
        "subgoals": [],
        "intents": [],
        "facts": [],
        "hints": [],
    }
    for n in range(count):
        sg, sid, fid = f"sg{n:04}", f"i{n:04}", f"f{n:04}"
        detail["subgoals"].append(
            {
                "id": sg,
                "goal_id": "g001",
                "status": "abandoned",
                "description": "direction",
                "summary": "bounded negative result",
                "evidence_facts": [fid],
            }
        )
        detail["intents"].append(
            {
                "id": sid,
                "goal_id": "g001",
                "sub_goal_id": sg,
                "description": "test",
                "concluded_at": "done",
                "from_facts": ["origin"],
                "produced": [fid],
                "execution": {"checkpoint": "huge checkpoint" * 10000},
            }
        )
        detail["facts"].append(
            {"id": fid, "claim": f"observed {n}", "evidence": '中文🧪\\"\n' * 20000}
        )
    return detail


def test_archives_do_not_expand_default_prompt_and_every_subgoal_is_pageable():
    detail = fixture_graph(160)
    projection = prompt_context(detail, "g001")
    assert len(encode(projection).encode()) <= DECIDE_PROMPT_BYTES
    assert "huge checkpoint" not in encode(projection)
    assert "中文" not in encode(projection)
    seen, cursor = [], None
    while True:
        page = graph_page(detail, "g001", cursor=cursor)
        assert len(encode(page).encode()) <= READ_BYTES
        seen.extend(i["id"] for i in page["items"])
        if not page["has_more"]:
            break
        assert page["next_cursor"] != cursor
        cursor = page["next_cursor"]
    assert seen == [s["id"] for s in detail["subgoals"]]


def test_active_work_and_latest_hint_are_not_starved_by_archives():
    detail = fixture_graph(160)
    detail["subgoals"][-1]["status"] = "open"
    detail["intents"][-1]["concluded_at"] = None
    detail["hints"] = [{"id": "h001", "content": "new counterexample"}]
    view = prompt_context(detail, "g001")
    assert view["items"][0]["id"] == "sg0159"
    assert view["items"][0]["active_step_ids"] == ["i0159"]
    assert view["hints"][0]["content"] == "new counterexample"


def test_node_slices_reconstruct_evidence_and_do_not_skip_unicode():
    detail = fixture_graph(1)
    offset, chunks = 0, []
    while True:
        result = node_slice(detail, "g001", "fact", "f0000", offset=offset, limit=12000)
        assert len(encode(result).encode()) <= READ_BYTES
        chunks.append(result["content"])
        if result["next_offset"] is None:
            break
        assert result["next_offset"] > offset
        offset = result["next_offset"]
    assert json.loads("".join(chunks)) == detail["facts"][0]


def test_active_step_only_sees_direct_evidence_and_own_checkpoint():
    detail = fixture_graph(60)
    current = detail["intents"][-1]
    current["from_facts"] = ["f0000"]
    current["concluded_at"] = None
    current["execution"] = {"checkpoint": "continue current work"}
    detail["subgoals"][-1]["status"] = "open"
    projection = prompt_context(detail, "g001", intent_id=current["id"])
    assert len(encode(projection).encode()) <= PROMPT_BYTES
    assert {f["id"] for f in projection["facts"]} == {"f0000", "f0059"}
    assert "huge checkpoint" not in encode(projection)
    assert projection["checkpoint"] == "continue current work"
    # A shared fact from an archived branch stays readable by the active branch.
    assert node_slice(detail, "g001", "fact", "f0000")["id"] == "f0000"


def test_large_active_subgoal_and_root_history_still_paginate():
    detail = fixture_graph(100)
    for sg in detail["subgoals"]:
        sg["status"] = "open"
    for step in detail["intents"]:
        step["sub_goal_id"] = "sg0000"
        step["concluded_at"] = None
    assert (
        len(encode(graph_page(detail, "g001", subgoal_id="sg0000")).encode())
        <= READ_BYTES
    )
    for step in detail["intents"]:
        step["sub_goal_id"] = None
    view = prompt_context(detail, "g001")
    assert len(encode(view).encode()) <= DECIDE_PROMPT_BYTES
    assert view["has_more"]


def test_cross_goal_evidence_is_not_exposed_without_current_reference():
    detail = fixture_graph(1)
    detail["goals"].append(
        {"id": "g002", "description": "next", "status": "active", "seed_facts": []}
    )
    with pytest.raises(repo.SolvingNotFound, match="outside"):
        node_slice(detail, "g002", "fact", "f0000")
    with pytest.raises(repo.SolvingNotFound, match="outside"):
        graph_page(detail, "g002", subgoal_id="sg0000")
    detail["goals"][-1]["seed_facts"] = ["f0000"]
    assert node_slice(detail, "g002", "fact", "f0000")["id"] == "f0000"


def test_large_metadata_cannot_stall_pagination_or_overflow_prompt():
    detail = fixture_graph(1)
    detail["goals"][0]["description"] = "🧪" * 100000
    detail["subgoals"][0].update(
        description="🧪" * 100000, summary="🧪" * 4000, success_criteria="🧪" * 4000
    )
    detail["intents"][0]["description"] = "🧪" * 100000
    detail["hints"] = [{"id": f"h{n}", "content": "🧪" * 100000} for n in range(5)]
    for value, bound in [
        (graph_page(detail, "g001", subgoal_id="sg0000"), READ_BYTES),
        (prompt_context(detail, "g001", intent_id="i0000"), PROMPT_BYTES),
    ]:
        assert len(encode(value).encode()) <= bound
    assert graph_page(detail, "g001", subgoal_id="sg0000")["items"]


def test_decide_overview_omits_closed_fact_bodies():
    detail = fixture_graph(2)
    view = prompt_context(detail, "g001")
    assert all(item["kind"] != "fact" for item in view["items"])
    sg = next(item for item in view["items"] if item["id"] == "sg0001")
    assert "recent_facts" not in sg
    assert "observed 1" not in encode(sg)
    assert "中文" not in encode(sg)


def test_decide_overview_inlines_live_step_claims():
    detail = fixture_graph(2)
    detail["intents"][-1]["concluded_at"] = None
    detail["intents"][-1]["from_facts"] = ["f0000"]
    view = prompt_context(detail, "g001")
    live = [item for item in view["items"] if item["kind"] == "fact"]
    assert {item["id"] for item in live} == {"f0000", "f0001"}
    assert all("evidence" not in item for item in live)
    assert all(item["claim"].startswith("observed ") for item in live)
    assert "中文" not in encode(view)


def test_ready_successor_sees_predecessor_facts_without_blocked_by():
    detail = fixture_graph(2)
    earlier, later = detail["intents"]
    earlier["produced"] = ["f0000"]
    later.update(
        concluded_at=None,
        from_facts=["origin"],
        produced=[],
        depends_on=["i0000"],
        execution={},
    )
    detail["subgoals"][-1]["status"] = "open"
    projection = prompt_context(detail, "g001", intent_id=later["id"])
    assert "blocked_by" not in projection["step"]
    assert projection["step"]["depends_on"] == ["i0000"]
    assert {item["id"] for item in projection["facts"]} == {"f0000"}
    page = prompt_context(detail, "g001")
    subgoal = next(item for item in page["items"] if item["id"] == later["sub_goal_id"])
    assert subgoal["depends_on"] == [{"step_id": later["id"], "depends_on": ["i0000"]}]
    assert "blocked_by" not in subgoal


def test_abandoned_predecessor_is_named_and_truncated_ids_are_kept():
    detail = fixture_graph(1)
    earlier = detail["intents"][0]
    produced = []
    for index in range(80):
        fact_id = f"p{index:04d}"
        produced.append(fact_id)
        detail["facts"].append({"id": fact_id, "claim": "c" * 800, "evidence": "e"})
    earlier.update(concluded_at=None, produced=produced, execution={"abandoned": True})
    detail["intents"].append(
        {
            "id": "i0001",
            "goal_id": "g001",
            "sub_goal_id": "sg0000",
            "description": "follow the map",
            "concluded_at": None,
            "from_facts": ["origin"],
            "produced": [],
            "depends_on": ["i0000"],
            "execution": {},
        }
    )
    detail["subgoals"][0]["status"] = "open"
    projection = prompt_context(detail, "g001", intent_id="i0001")
    assert len(encode(projection).encode()) <= PROMPT_BYTES
    assert projection["step"]["blocked_by"] == [{"id": "i0000", "state": "abandoned"}]
    included = {item["id"] for item in projection["facts"]}
    omitted = projection.get("omitted_fact_ids") or []
    assert omitted
    assert included.isdisjoint(omitted)
    assert set(produced) <= included | set(omitted)
    page = prompt_context(detail, "g001")
    subgoal = next(item for item in page["items"] if item["id"] == "sg0000")
    assert subgoal["blocked_by"][0] == {
        "step_id": "i0001",
        "id": "i0000",
        "state": "abandoned",
    }


def test_wake_carries_fact_claims_into_decide_prompt():
    detail = fixture_graph(1)
    wake = [{"kind": "fact", "id": "f0000"}, {"kind": "origin", "id": "origin"}]
    rendered = wake_view(detail, wake)
    assert rendered[0]["claim"] == "observed 0"
    assert "evidence" not in rendered[0]
    page = prompt_context(detail, "g001", preface={"wake": rendered}, overview=True)
    assert page["wake"][0]["id"] == "f0000"


@pytest.mark.parametrize(
    "capabilities,read_more,has_asset_tool",
    [
        # A scene reporting findings without an asset inventory reads them via get_node.
        (("fact_graph", "findings"), "get_node(kind=finding)", False),
        (("asset_inventory", "findings"), "get_asset_context(view=findings)", True),
    ],
)
def test_findings_summary_and_wake_follow_findings_capability(
    monkeypatch, capabilities, read_more, has_asset_tool
):
    from cyber_agent.scenarios.investigation import findings
    from cyber_agent.scenarios.investigation.assets import queries
    from cyber_agent.scenarios.investigation.fgs.context import products_slice

    monkeypatch.setattr(
        queries, "page", lambda *args, **kwargs: {"total": 0, "items": []}
    )
    monkeypatch.setattr(
        findings,
        "summaries",
        lambda *args, **kwargs: {
            "total": 1,
            "items": [
                {
                    "id": "finding-1",
                    "title": "SQL injection",
                    "severity": "high",
                }
            ],
        },
    )
    products = products_slice(None, "project", "g001", capabilities)
    assert products["findings"]["total"] == 1
    assert products["findings"].get("read_more") == read_more
    note = wake_view(
        fixture_graph(1), [{"kind": "finding", "id": "finding-1"}], capabilities
    )[0]["note"]
    assert ("get_asset_context" in note) is has_asset_tool
    assert "get_node(kind=finding)" in note


def investigation_lines(subgoals=4, steps=12, facts_per_step=2, open_steps=3):
    detail = fixture_graph(0)
    n = 0
    for s in range(subgoals):
        sg = f"sg{s:03}"
        detail["subgoals"].append(
            {
                "id": sg,
                "goal_id": "g001",
                "status": "open",
                "description": "调查方向" * 50,
                "success_criteria": "收口标准" * 40,
                "summary": "当前进展" * 80,
                "evidence_facts": [],
                "updated_at": 50,
            }
        )
        for i in range(steps):
            produced = []
            for _ in range(facts_per_step):
                n += 1
                detail["facts"].append(
                    {
                        "id": f"f{n:03}",
                        "claim": f"claim {n}",
                        "evidence": "e" * 800,
                        "created_at": n,
                    }
                )
                produced.append(f"f{n:03}")
            detail["intents"].append(
                {
                    "id": f"i{s}{i:02}",
                    "goal_id": "g001",
                    "sub_goal_id": sg,
                    "description": "任务" * 120,
                    "from_facts": ["origin"],
                    "produced": produced,
                    "concluded_at": None if i >= steps - open_steps else "done",
                    "execution": {"checkpoint": "检查点" * 100},
                }
            )
    return detail


def test_decide_prompt_is_byte_bounded_not_item_capped():
    detail = investigation_lines()
    view = prompt_context(detail, "g001", overview=True)
    assert len(encode(view).encode()) <= DECIDE_PROMPT_BYTES
    cards = [item for item in view["items"] if item["kind"] == "subgoal"]
    assert len(cards) == 4
    assert all(len(card["open_steps"]) == 3 for card in cards)
    assert all("summary" in step for card in cards for step in card["open_steps"])
    assert all("priority" in step for card in cards for step in card["open_steps"])
    facts = [item for item in view["items"] if item["kind"] == "fact"]
    assert len(facts) > 20 - len(cards)
    # Newest live evidence first, attributed to its line.
    assert facts[0]["id"] == detail["facts"][-1]["id"]
    assert facts[0]["subgoal_id"] == "sg003" and facts[0]["step_id"] == "i311"


def test_open_card_counts_branch_facts_newer_than_summary():
    detail = investigation_lines(subgoals=1, steps=4, facts_per_step=20)
    card = prompt_context(detail, "g001", overview=True)["items"][0]
    assert card["new_facts_since_summary"] == 30
    detail["facts"][-1]["withdrawn_at"] = "now"
    card = prompt_context(detail, "g001", overview=True)["items"][0]
    assert card["new_facts_since_summary"] == 29


def test_open_card_keeps_task_text_whole_and_bounds_step_rows():
    detail = investigation_lines(subgoals=1, steps=20, open_steps=20)
    detail["subgoals"][0]["success_criteria"] = "收口" * 2000
    detail["intents"][0]["description"] = "任务" * 1000
    card = prompt_context(detail, "g001", overview=True)["items"][0]
    assert card["description"] == detail["subgoals"][0]["description"]
    assert card["success_criteria"] == "收口" * 2000
    assert len(card["open_steps"]) == 16 and card["open_steps_omitted"] == 4
    assert any(step["description"] == "任务" * 1000 for step in card["open_steps"])


def test_oversized_open_card_degrades_whole_not_mid_field():
    detail = investigation_lines(subgoals=1, steps=2, open_steps=2)
    detail["subgoals"][0]["description"] = "范围" * 60000
    item = prompt_context(detail, "g001", overview=True)["items"][0]
    # Too large even as a compact card: an explicit pointer, never a cut field.
    assert item == {"kind": "subgoal", "id": "sg000", "details": "get_node"}
    detail["subgoals"][0]["description"] = "范围" * 4000
    detail["intents"][0]["description"] = "任务" * 20000
    card = prompt_context(detail, "g001", overview=True)["items"][0]
    assert card["description"] == "范围" * 4000
    assert "open_step_ids" in card and "open_steps" not in card
    assert card["success_criteria"] == detail["subgoals"][0]["success_criteria"]


def test_execute_view_keeps_checkpoint_and_longer_evidence():
    detail = investigation_lines(subgoals=1, steps=2, open_steps=1)
    step = detail["intents"][-1]
    step["execution"] = {"checkpoint": "进度" * 5000}
    step["from_facts"] = ["f001"]
    detail["facts"][0]["evidence"] = "证" * 3000
    view = prompt_context(detail, "g001", intent_id=step["id"])
    assert view["checkpoint"] == "进度" * 5000
    excerpt = next(f for f in view["facts"] if f["id"] == "f001")["evidence_excerpt"]
    assert excerpt.startswith("证" * 1600) and len(excerpt) < 1700
    assert len(encode(view).encode()) <= PROMPT_BYTES
    # The template carries the Step text; the view does not repeat it.
    assert "description" not in view["step"] and "summary" not in view["step"]


def test_branch_view_drops_withdrawn_facts():
    detail = investigation_lines(subgoals=1, steps=1, open_steps=1)
    detail["facts"][0]["withdrawn_at"] = "now"
    page = graph_page(detail, "g001", subgoal_id="sg000")
    ids = {item["id"] for item in page["items"] if item["kind"] == "fact"}
    assert ids == {"f002"}


def test_wake_names_the_line_of_each_change():
    detail = investigation_lines(subgoals=2, steps=2, open_steps=1)
    wake = wake_view(
        detail, [{"kind": "fact", "id": "f008"}, {"kind": "step", "id": "i101"}]
    )
    assert wake[0]["subgoal_id"] == "sg001" and wake[0]["step_id"] == "i101"
    assert wake[1] == {
        "kind": "step",
        "id": "i101",
        "state": "open",
        "subgoal_id": "sg001",
    }
    view = prompt_context(
        detail, "g001", preface={"wake": wake, "wake_total": 40}, overview=True
    )
    assert view["wake_total"] == 40
    assert len(encode(view).encode()) <= DECIDE_PROMPT_BYTES


def test_previous_decision_is_part_of_the_decide_budget():
    detail = investigation_lines()
    previous = {"finished_at": "t", "summary": "派发 i311，等待登录态"}
    view = prompt_context(
        detail, "g001", preface={"previous_decision": previous}, overview=True
    )
    assert view["previous_decision"] == previous
    assert len(encode(view).encode()) <= DECIDE_PROMPT_BYTES
    assert "previous_decision" not in graph_page(detail, "g001", subgoal_id="sg000")


def test_every_open_line_stays_visible_when_cards_exceed_the_budget():
    detail = investigation_lines(subgoals=10, steps=8, open_steps=8)
    for sg in detail["subgoals"]:
        sg.update(description="方向" * 400, summary="进展" * 800)
    view = prompt_context(detail, "g001", overview=True)
    assert len(encode(view).encode()) <= DECIDE_PROMPT_BYTES
    cards = [item for item in view["items"] if item["kind"] == "subgoal"]
    assert [card["id"] for card in cards] == [f"sg{n:03}" for n in range(10)]
    compact = [card for card in cards if "open_step_ids" in card]
    assert compact and all(card["details"].startswith("get_graph") for card in compact)


def test_default_goal_view_keeps_the_get_graph_shape():
    # get_graph pages use this view.
    detail = investigation_lines()
    view = prompt_context(detail, "g001")
    assert len(encode(view).encode()) <= PROMPT_BYTES
    assert len(view["items"]) <= 20
    card = view["items"][0]
    assert "open_steps" not in card and card["active_step_ids"]
    assert card["description"] == detail["subgoals"][0]["description"]


def test_closed_steps_are_whole_and_newest_first():
    detail = investigation_lines(subgoals=0, steps=0)
    for n in range(3):
        detail["intents"].append(
            {
                "id": f"i{n:03}",
                "goal_id": "g001",
                "description": "完成" * 600,
                "concluded_at": "done",
                "from_facts": ["origin"],
                "produced": [],
                "execution": {"checkpoint": "结论" * 1500},
            }
        )
    view = prompt_context(detail, "g001", overview=True)
    steps = [item for item in view["items"] if item["kind"] == "step"]
    assert [s["id"] for s in steps] == ["i002", "i001", "i000"]
    assert all(s["description"] == "完成" * 600 for s in steps)
    assert all(s["summary"] == "结论" * 1500 for s in steps)
    # get_graph pages follow the same rules.
    paged = [i for i in graph_page(detail, "g001")["items"] if i["kind"] == "step"]
    assert [s["id"] for s in paged] == ["i002", "i001", "i000"]
    assert paged[0]["description"] == "完成" * 600


def test_decide_prompt_suppresses_repeated_directions_when_hypothesis_tree_active_and_surfaces_telemetry(
    monkeypatch,
):
    from types import SimpleNamespace
    from unittest.mock import Mock

    from cyber_agent.core.projects.models import CAPABILITIES, ProjectType
    from cyber_agent.scenarios.investigation import scenario as scenario_module
    from cyber_agent.scenarios.investigation.fgs import context as fgs_context
    from tests.binding_support import binding_stub

    detail = fixture_graph(0)
    detail["project_id"] = "proj_" + "c" * 32
    detail["active_goal_id"] = "g001"
    for idx in range(3):
        detail["intents"].append(
            {
                "id": f"i{idx:03}",
                "goal_id": "g001",
                "title": f"Probe order {idx}",
                "description": f"Check order {idx}",
                "concluded_at": "done",
                "from_facts": ["origin"],
                "produced": [],
                "execution": {"outcome": "completed", "checkpoint": "checked"},
            }
        )
    detail["primitives"] = [
        {
            "id": "p001",
            "kind": "capability_gadget",
            "subtype": "ssrf_sink",
            "summary": "SSRF on /api/fetch",
            "status": "active",
        }
    ]
    detail["hypotheses"] = [
        {
            "id": "hyp001",
            "goal_id": "g001",
            "title": "Order IDOR across accounts",
            "statement": "Test B reading A's orders",
            "status": "open",
            "confidence": 70,
            "asset_ids": [],
            "primitive_ids": ["p001"],
            "preconditions": [],
            "disproofs": [],
            "linked_step_ids": ["i000"],
        }
    ]
    detail["chain_opportunities"] = [
        {
            "opportunity_key": "ssrf:p001:10.0.0.1:8080",
            "rule": "ssrf_to_internal_service",
            "title": "SSRF to internal service",
            "summary": "Pivot via SSRF",
            "primitive_ids": ["p001"],
            "asset_ids": [],
            "source_fact_ids": [],
            "recommended_action": "Probe internal service",
            "priority": 9,
        }
    ]
    monkeypatch.setenv("CYBER_AGENT_HEAT_VIEW", "0")
    monkeypatch.setattr(scenario_module.repo, "detail", Mock(return_value=detail))
    monkeypatch.setattr(scenario_module.repo, "pending_triggers", Mock(return_value=[]))
    monkeypatch.setattr(fgs_context, "products_slice", Mock(return_value=None))

    scenario = scenario_module.InvestigationScenario.__new__(
        scenario_module.InvestigationScenario
    )
    scenario.project_type = ProjectType.DAST
    scenario.binding = binding_stub(prompts=lambda: {"decide": "{graph_yaml}"})

    project = SimpleNamespace(
        id=detail["project_id"],
        capabilities=CAPABILITIES[ProjectType.DAST],
        elapsed_execution_seconds=lambda now: 12.0,
    )
    state = {
        "active_goal_id": "g001",
        "origin_description": "origin",
        "reason_checkpoint_revision": 0,
        "capability_flags_json": {
            "primitive_graph": True,
            "chain_matcher": True,
            "hypothesis_tree": True,
        },
        "token_budget_limit": 500_000,
    }
    runs = [
        SimpleNamespace(
            run_id="r1",
            task_kind="execute",
            work_ref="i001",
            status="succeeded",
            context={"goal_id": "g001", "usage": {"input_tokens": 420_000, "output_tokens": 5_000}},
            result=None,
            event_count=8,
        )
    ]

    ctx = scenario._prompt_context(None, project, state, "decide", None, runs=runs)
    graph_json = json.loads(ctx["graph_yaml"].splitlines()[1])
    assert "repeated_directions" not in graph_json
    assert graph_json["primitives"]["total"] == 1
    assert graph_json["hypotheses"]["counts"]["total"] == 1
    assert graph_json["chain_opportunities"]["total"] == 1

    runtime = json.loads(ctx["runtime_context"])
    assert runtime["runtime_telemetry"]["budget"]["state"] == "warning"
    assert runtime["runtime_telemetry"]["budget"]["total_tokens"] == 425_000


def test_execute_prompt_wires_specialist_role_context_and_addon_within_budget(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import Mock

    from cyber_agent.core.projects.models import CAPABILITIES, ProjectType
    from cyber_agent.scenarios.investigation import scenario as scenario_module
    from tests.binding_support import binding_stub

    detail = fixture_graph(1)
    detail["project_id"] = "proj_" + "d" * 32
    detail["active_goal_id"] = "g001"
    step = detail["intents"][0]
    step.update(
        concluded_at=None,
        title="Skeptic verify IDOR finding",
        description="Independently reproduce finding and falsify soft-deny false positives.",
        executor_role="skeptic_verifier",
        browser_mode="isolated_context",
        execution={},
    )
    detail["primitives"] = [
        {"id": "p001", "kind": "capability_gadget", "subtype": "ssrf_sink", "status": "active", "summary": "should stay isolated"}
    ]
    monkeypatch.setenv("CYBER_AGENT_HEAT_VIEW", "0")
    monkeypatch.setattr(scenario_module.repo, "detail", Mock(return_value=detail))

    scenario = scenario_module.InvestigationScenario.__new__(
        scenario_module.InvestigationScenario
    )
    scenario.project_type = ProjectType.DAST
    scenario.binding = binding_stub(
        prompts=lambda: {
            "execute": "<runtime>{runtime_context}</runtime>\n<step>{intent_description}</step>"
        }
    )
    project = SimpleNamespace(
        id=detail["project_id"],
        capabilities=CAPABILITIES[ProjectType.DAST],
    )
    state = {
        "active_goal_id": "g001",
        "origin_description": "origin",
        "reason_checkpoint_revision": 0,
        "capability_flags_json": {"isolated_browser_contexts": True},
    }

    ctx = scenario._prompt_context(None, project, state, "execute", step, runs=())
    runtime = json.loads(ctx["runtime_context"])
    assert runtime["executor_role"] == "skeptic_verifier"
    assert runtime["browser_mode"] == "isolated_context"
    assert runtime["browser_access"] == "none"
    assert runtime["role_context"]["isolated_history"] is True
    assert "primitives" not in runtime["role_context"]
    assert "[Specialist Role: Skeptic Verifier" in ctx["intent_description"]
    graph_json = json.loads(ctx["graph_yaml"].splitlines()[1])
    assert len(encode(graph_json).encode()) <= PROMPT_BYTES
