"""Conclusion references must be rejected before a submission becomes durable."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from dispatcher_contracts import ResultSubmission, canonical_sha256

from cyber_agent.core.runs.callbacks import ResultRejected
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets import service as assets
from cyber_agent.scenarios.investigation.scenario import InvestigationScenario
from tests.binding_support import binding_stub


@pytest.fixture
def preflight(monkeypatch):
    scenario = object.__new__(InvestigationScenario)
    scenario.binding = binding_stub()
    scenario.run_is_active = Mock(return_value=True)
    monkeypatch.setattr(repo, "require_solving", Mock())
    monkeypatch.setattr(repo, "record", Mock(return_value={"claimed_run_id": "run"}))
    run = SimpleNamespace(run_id="run", work_ref="i007", task_kind="execute_conclude")
    return scenario, SimpleNamespace(id="project"), run


@pytest.mark.parametrize(
    "refs,message",
    [
        ({"asset_ids": ["/home/user/target/out/mruby_proto_fuzzer"]}, "asset belongs"),
        ({"asset_ids": ["foreign-asset"]}, "asset belongs"),
        ({"asset_ids": ["a1", "a1"]}, "asset references must be unique"),
        ({"observation_ids": ["foreign-observation"]}, "observation belongs"),
        ({"observation_ids": ["o1", "o1"]}, "observation references must be unique"),
    ],
)
def test_invalid_conclusion_refs_are_repairable_without_writes(preflight, refs, message):
    scenario, project, run = preflight
    conn = Mock()
    conn.execute.return_value.scalars.return_value = []
    conn.execute.return_value.mappings.return_value = []
    result = ResultSubmission(
        tool_name="conclude_intent",
        arguments={"fact": {"claim": "Investigation checkpoint", **refs}},
    )
    original, digest = result.model_dump(mode="json"), canonical_sha256(result)

    with pytest.raises(ResultRejected, match=message):
        scenario.validate_result(conn, project, run, result)

    assert all(call.args[0].is_select for call in conn.execute.call_args_list)
    assert result.model_dump(mode="json") == original
    assert canonical_sha256(result) == digest


@pytest.mark.parametrize("with_refs", [False, True])
def test_valid_conclusion_refs_are_read_only_and_preserve_payload(preflight, with_refs):
    scenario, project, run = preflight
    conn = Mock()
    conn.execute.return_value.scalars.return_value = ["a1"]
    conn.execute.return_value.mappings.return_value = [{"id": "o1", "asset_id": "a1"}]
    refs = {"asset_ids": ["a1"], "observation_ids": ["o1"]} if with_refs else {}
    result = ResultSubmission(
        tool_name="conclude_intent",
        arguments={"fact": {"claim": "Investigation checkpoint", **refs}},
    )
    original, digest = result.model_dump(mode="json"), canonical_sha256(result)

    scenario.validate_result(conn, project, run, result)

    assert all(call.args[0].is_select for call in conn.execute.call_args_list)
    assert result.model_dump(mode="json") == original
    assert canonical_sha256(result) == digest


def test_fact_linking_uses_the_same_reference_validation(monkeypatch):
    check = Mock(side_effect=repo.SolvingConflict("invalid references"))
    link, changed = Mock(), Mock()
    monkeypatch.setattr(assets, "validate_fact_refs", check)
    monkeypatch.setattr(assets, "ensure_link", link)
    monkeypatch.setattr(assets, "changed", changed)

    with pytest.raises(repo.SolvingConflict, match="invalid references"):
        assets.link_fact(None, "project", "fact", ["bad"], [])

    check.assert_called_once_with(None, "project", ["bad"], [])
    link.assert_not_called()
    changed.assert_not_called()
