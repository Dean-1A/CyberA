import pytest
from pydantic import ValidationError

from cyber_agent.scenarios.investigation.fgs.tools import ReopenSubgoalArguments


def test_reopen_requires_new_evidence():
    with pytest.raises(ValidationError):
        ReopenSubgoalArguments(subgoal_id="sg001", reason="retry", evidence_fact_ids=[])
    value = ReopenSubgoalArguments(
        subgoal_id="sg001", reason="new LFI path", evidence_fact_ids=["f012"]
    )
    assert value.evidence_fact_ids == ["f012"]
