"""The same published tool hint covers the argument errors seen in live DAST."""

from cyber_agent.scenarios.investigation.assets.tools import specs
from cyber_agent.scenarios.investigation.fgs.kinds import EXECUTE
from cyber_agent.scenarios.investigation.findings import ReportFinding


def test_asset_registration_explains_kind_specific_arguments():
    tool = next(item for item in specs(EXECUTE, report_model=ReportFinding) if item["name"] == "record_observations")
    hint = tool["description"]
    assert "endpoint" in hint and "必须传 method" in hint
    assert "web_origin" in hint and "不带路径" in hint
    assert "service" in hint and "另传 port、transport" in hint
    assert "除 endpoint 外不传 method" in hint
