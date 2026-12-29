"""Report evidence boundaries, validation and durable Run request errors."""

from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest
from fastapi import HTTPException

from cyber_agent.api.routes import reports
from cyber_agent.reports import agent_report as ar

REPORT = "# Security report\n## Findings\n" + (
    "Finding #14 confirms an exposed endpoint from the archived request and response; "
    "the evidence is limited to the tested host and does not establish other hosts are affected.\n"
    "## Remediation\nRequire authorization on the endpoint, repeat the original request as a negative control, "
    "and review access logs; unread findings are outside this report's verified coverage.\n"
)


@pytest.mark.parametrize("text", ["", " ", "# report", "I will write the report shortly.", "@@READY"])
def test_invalid_final_output_is_rejected(text):
    with pytest.raises(ValueError):
        ar.validate_markdown(text)


@pytest.mark.parametrize("status", [400, 403, 404, 409, 422, 429, 503, 504, 500])
def test_route_exposes_safe_model_failure(monkeypatch, status):
    @contextmanager
    def connection():
        yield object()
    error = httpx.HTTPStatusError("secret", request=httpx.Request("POST", "http://dispatcher/v1/llm/generate"), response=httpx.Response(status, text="upstream-secret"))
    monkeypatch.setattr(reports, "authorize", lambda *_, **__: "default")
    monkeypatch.setattr(reports.pi_report, "start_report", Mock(side_effect=error))
    container = SimpleNamespace(database=SimpleNamespace(connection=connection), coordinator=SimpleNamespace(client=object()))
    with pytest.raises(HTTPException) as exc:
        reports.create_report_run("p", reports.ReportRequest(model_id="m"), container)
    assert exc.value.status_code == (502 if status == 500 else status)
    assert "secret" not in exc.value.detail


def test_model_required_and_credentials_not_accepted():
    from pydantic import ValidationError
    with pytest.raises(ValidationError):
        reports.ReportRequest()
    with pytest.raises(ValidationError):
        reports.ReportRequest(model_id="m", api_key="secret")


def test_missing_dispatcher_is_explicit(monkeypatch):
    monkeypatch.setattr(reports, "authorize", lambda *_, **__: "default")
    with pytest.raises(HTTPException) as exc:
        reports.create_report_run("p", reports.ReportRequest(model_id="m"), SimpleNamespace(coordinator=None))
    assert exc.value.status_code == 503


def test_diff_evidence_is_valid_report_content():
    markdown = REPORT + "\n```diff\n@@ -1 +1 @@\n-old\n+new\n```\n"
    assert ar.validate_markdown(markdown) == markdown
