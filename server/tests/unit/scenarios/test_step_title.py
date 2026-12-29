"""A Step's one-line direction (title) and the repeated-direction signal."""

import json
from types import SimpleNamespace
from unittest.mock import Mock

import jsonschema
import pytest
from pydantic import ValidationError

from cyber_agent.core.projects.models import ProjectType
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.dast.adapter import DastBinding
from cyber_agent.scenarios.investigation.fgs import context, pages
from cyber_agent.scenarios.investigation.fgs import results as fgs_results
from cyber_agent.scenarios.investigation.fgs import tools as fgs_tools
from cyber_agent.scenarios.investigation.fgs.tools import StepDraft
from cyber_agent.scenarios.investigation.models import (
    CLAIM_CHARS,
    STEP_TITLE_CHARS,
    FactInput,
)
from tests.binding_support import binding_stub
from tests.unit.scenarios.test_fgs_context import fixture_graph


def spec(kind, binding, name):
    return next(s for s in fgs_tools.specs(kind, binding) if s["name"] == name)


def test_title_is_one_line_and_optional_for_frozen_runs():
    assert StepDraft(from_facts=["origin"], description="d").title is None
    assert StepDraft(from_facts=["origin"], title="  探测 /api  ", description="d").title == "探测 /api"
    for bad in ("", "   ", "a\nb", "x" * 81):
        with pytest.raises(ValidationError):
            StepDraft(from_facts=["origin"], title=bad, description="d")


def test_every_schema_requires_title_and_followup_needs_findings():
    dast = spec("decide", DastBinding(), "add_steps")["input_schema"]
    step = dast["$defs"]["StepDraft"]
    assert "title" in step["required"]
    assert "followup_finding_id" in step["properties"]
    draft = {"from_facts": ["origin"], "description": "d", "requires_browser": False}
    validator = jsonschema.Draft202012Validator(dast)
    with pytest.raises(jsonschema.ValidationError):
        validator.validate({"steps": [draft]})
    with pytest.raises(jsonschema.ValidationError):
        validator.validate({"steps": [{**draft, "title": "a\nb"}]})
    validator.validate({"steps": [{**draft, "title": "OPTIONS 语义验证"}]})
    other = spec("decide", binding_stub(), "add_steps")["input_schema"]
    other_step = other["$defs"]["StepDraft"]
    assert "title" in other_step["required"]
    # A scene without the findings capability has no Finding to follow up.
    assert "followup_finding_id" not in other_step["properties"]


def test_claim_is_capped_only_in_model_facing_schemas():
    for binding in (DastBinding(),):
        claim = spec("execute", binding, "record_fact")["input_schema"][
            "properties"]["fact"]["properties"]["claim"]
        assert claim["maxLength"] == CLAIM_CHARS
    capped = {
        s["name"]: s["input_schema"]
        for s in fgs_results.tool_specs("execute_conclude")
    }
    assert capped["conclude_intent"]["$defs"]["FactInput"]["properties"]["claim"][
        "maxLength"] == CLAIM_CHARS
    # Stored Facts keep the general limit.
    assert FactInput(claim="x" * 1000).claim


def test_add_steps_stores_the_title(monkeypatch):
    monkeypatch.setattr(repo, "require_solving", lambda *args, **kwargs: (None, None))
    monkeypatch.setattr(
        repo, "scope", lambda *args, **kwargs: (None, {"active_goal_id": "g001"})
    )
    monkeypatch.setattr(repo, "rows", lambda *args, **kwargs: [])
    seen = {}

    def create(*args, **kwargs):
        seen["title"] = kwargs["title"]
        return {"id": "i001"}

    monkeypatch.setattr(repo, "create_intent", create)
    from cyber_agent.scenarios.investigation.fgs import graph

    graph.add_steps(
        None, "p", "decide",
        [{"from_facts": ["origin"], "title": "方向", "description": "d"}],
        created_by_run_id="run",
    )
    assert seen["title"] == "方向"


def test_legacy_title_falls_back_to_the_first_sentence():
    assert context.step_title({"title": "stored", "description": "x"}) == "stored"
    legacy = {"description": "HTTP 方法矩阵收尾。依据：f045\n方法：..."}
    assert context.step_title(legacy) == "HTTP 方法矩阵收尾"
    assert len(context.step_title({"description": "x" * 500})) == STEP_TITLE_CHARS


def closed(sid, title, **extra):
    return {
        "id": sid, "goal_id": "g001", "title": title, "description": "d",
        "concluded_at": "done", "from_facts": ["origin"],
        "execution": {"outcome": "completed"}, **extra,
    }


def test_repeated_directions_canonical_fingerprint():
    steps = [
        closed("i001", "Enumerate endpoints on /api/v2"),
        closed("i002", "enumerate  endpoints on /api/v3"),
        closed("i003", "Enumerate endpoints on /api/v9"),
        closed("i004", "Review token replay"),
    ]
    (hit,) = context.repeated_directions(steps, set())
    assert hit == {
        "title": "Enumerate endpoints on /api/v2",
        "step_ids": ["i001", "i002", "i003"],
        "attempts": 3,
    }
    # A Finding from any attempt clears the direction.
    assert context.repeated_directions(steps, {"i002"}) == []
    # Abandoned or unfinished Steps are not attempts.
    steps[2]["execution"] = {"abandoned": True}
    assert context.repeated_directions(steps, set()) == []
    steps[2] = {**closed("i003", "Enumerate endpoints on /api/v9"), "concluded_at": None}
    assert context.repeated_directions(steps, set()) == []


def test_open_subgoal_card_lists_closed_directions_newest_first():
    detail = fixture_graph(0)
    detail["subgoals"] = [
        {"id": "sg1", "goal_id": "g001", "status": "open", "description": "line",
         "success_criteria": "c", "evidence_facts": []}
    ]
    detail["intents"] = [
        {**closed("i001", "older", sub_goal_id="sg1"), "concluded_at": "2026-11-01"},
        {**closed("i002", None, sub_goal_id="sg1"), "concluded_at": "2026-11-02",
         "description": "legacy direction。details", "execution": {"abandoned": True}},
        {**closed("i003", "open one", sub_goal_id="sg1"), "concluded_at": None},
    ]
    view = pages.prompt_context(detail, "g001", overview=True, structured=True)
    (card,) = [i for i in view["items"] if i["kind"] == "subgoal"]
    assert card["closed_steps"] == [
        {"id": "i002", "title": "legacy direction", "outcome": "abandoned"},
        {"id": "i001", "title": "older", "outcome": "completed"},
    ]
    assert card["open_steps"][0]["title"] == "open one"


def test_fact_only_steps_surfaces_proved_unregistered_leads():
    steps = [
        {**closed("i001", "SSRF probe"), "concluded_at": "2026-11-01", "produced": ["f1", "f2"]},
        {**closed("i002", "IDOR check"), "concluded_at": "2026-11-02", "produced": ["f3"]},
        {**closed("i003", "Withdrawn lead"), "concluded_at": "2026-11-03", "produced": ["f4"]},
        {**closed("i004", "Abandoned"), "concluded_at": "2026-11-04", "produced": ["f5"], "execution": {"abandoned": True}},
        {**closed("i005", "Open"), "concluded_at": None, "produced": ["f6"]},
        {**closed("i006", "No facts"), "concluded_at": "2026-11-05", "produced": []},
    ]
    hits = context.fact_only_steps(steps, {"i001"}, withdrawn_fact_ids={"f4"})
    assert hits == [
        {"step_id": "i002", "title": "IDOR check", "fact_ids": ["f3"], "fact_count": 1}
    ]
    # Without finding attribution, newest concluded appears first
    all_hits = context.fact_only_steps(steps, set(), withdrawn_fact_ids={"f4"})
    assert [h["step_id"] for h in all_hits] == ["i002", "i001"]
    assert all_hits[1]["fact_count"] == 2


@pytest.mark.parametrize("capabilities,listed", [(["findings"], True), ([], False)])
def test_decide_lists_fact_only_steps_only_where_findings_are_reported(
    monkeypatch, capabilities, listed
):
    from cyber_agent.scenarios.investigation import findings
    from cyber_agent.scenarios.investigation import scenario as module

    steps = [{**closed("i001", "IDOR check"), "concluded_at": "2026-11-01", "produced": ["f1"]}]
    detail = {"goals": [{"id": "g", "description": "goal"}], "intents": [], "facts": []}
    monkeypatch.setenv("CYBER_AGENT_HEAT_VIEW", "0")
    monkeypatch.setattr(module.repo, "detail", Mock(return_value=detail))
    monkeypatch.setattr(module.repo, "pending_triggers", Mock(return_value=[]))
    monkeypatch.setattr(context, "scoped", Mock(return_value=(None, None, steps, [])))
    monkeypatch.setattr(context, "wake_view", Mock(return_value={}))
    monkeypatch.setattr(context, "products_slice", Mock(return_value={}))
    monkeypatch.setattr(context, "encode", json.dumps)
    attributed = Mock(return_value=set())
    monkeypatch.setattr(findings, "finding_step_ids", attributed)
    built = Mock(return_value={})
    monkeypatch.setattr(pages, "prompt_context", built)
    scenario = module.InvestigationScenario.__new__(module.InvestigationScenario)
    scenario.binding = binding_stub()
    scenario.project_type = ProjectType.DAST
    project = SimpleNamespace(id="p", capabilities=capabilities)
    state = {"active_goal_id": "g", "origin_description": "o", "reason_checkpoint_revision": 0}
    scenario._prompt_context(object(), project, state, "decide", None)
    preface = built.call_args.kwargs["preface"]
    assert ("fact_only_steps" in preface) is listed
    # Finding attribution is read only where Findings exist.
    assert attributed.called is listed
