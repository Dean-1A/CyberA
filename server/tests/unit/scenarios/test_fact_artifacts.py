"""Fact artifacts：工件路径随图跨会话可读。"""

from cyber_agent.scenarios.investigation.fgs.context import fact_summary
from cyber_agent.scenarios.investigation.models import FactInput


def test_fact_input_accepts_artifact_paths():
    fact = FactInput(
        claim="LFI 可读任意文件", evidence="curl ...", artifacts=["/tmp/ca/x/w.php"]
    )
    assert fact.artifacts == ["/tmp/ca/x/w.php"]
    assert FactInput(claim="c").artifacts == []


def test_fact_summary_surfaces_artifacts_for_later_sessions():
    item = fact_summary(
        {"id": "f010", "claim": "c", "artifacts": ["/tmp/a.py", "/tmp/b.txt"]}
    )
    assert item["artifacts"] == ["/tmp/a.py", "/tmp/b.txt"]
    plain = fact_summary({"id": "f011", "claim": "c", "artifacts": None})
    assert "artifacts" not in plain
