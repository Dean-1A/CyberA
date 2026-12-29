"""Finding schema v2: proof ladder, verbatim quotes and report layout."""

import pytest
from pydantic import ValidationError

from cyber_agent.scenarios.investigation import finding_verification, findings
from cyber_agent.security.models import FindingSummary
from tests.unit.scenarios.test_dast_ledger import PROJECT_A


def report(**extra):
    return {
        "report_ref": "idor",
        "title": "Other users' orders are readable",
        "threat_class": "authorization",
        "severity": "high",
        "location": "/api/orders/{id}",
        "target_revision": "fixture",
        "mechanism": "order lookup ignores the owner",
        "preconditions": "any account",
        "poe_level": 3,
        "verification_status": "verified",
        "evidence_quotes": [{"source": "fact", "ref": "f001", "quote": "owner A"}],
        "reproduction_steps": ["GET /api/orders/7"],
        "fact_ids": ["f001"],
        **extra,
    }


def test_retired_fields_are_rejected_and_quotes_stay_in_the_report():
    for retired in ("confidence", "impact", "root_cause", "remediation", "summary"):
        with pytest.raises(ValidationError):
            findings.ReportFinding.model_validate(report(**{retired: "x"}))
    with pytest.raises(ValidationError, match="not cited"):
        findings.ReportFinding.model_validate(
            report(evidence_quotes=[{"source": "fact", "ref": "f999", "quote": "x"}])
        )
    with pytest.raises(ValidationError, match="not cited"):
        # Traffic quotes only exist where the report can cite traffic.
        findings.ReportFinding.model_validate(
            report(evidence_quotes=[{"source": "traffic", "ref": "1700000001-00000001", "quote": "x"}])
        )
    with pytest.raises(ValidationError, match="verification_note"):
        findings.ReportFinding.model_validate(report(verification_status="blocked"))
    with pytest.raises(ValidationError):
        findings.ReportFinding.model_validate(report(title="x" * 161))
    # High severity with unverified proof is legal (not every finding reaches L3).
    findings.ReportFinding.model_validate(
        report(poe_level=1, verification_status="unverified", verification_note="crash only")
    )


def test_verified_needs_l3_and_all_verbatim_quotes_with_min_length():
    facts = {"f001": {"evidence": 'HTTP/1.1 200\n{"owner":   "alice_victim"}\nowner\nalice'}}
    quotes = finding_verification.check_quotes(
        "p",
        [
            {"source": "fact", "ref": "f001", "quote": '{"owner": "alice_victim"}'},
            {"source": "fact", "ref": "f001", "quote": "admin token leaked"},
        ],
        facts,
        {},
    )
    assert [q["matched"] for q in quotes] == [True, False]
    good = {"verification_status": "verified", "poe_level": 3, "evidence_quotes": quotes[:1]}
    assert finding_verification.downgrade_reason(good) is None
    # One hallucinated quote alongside a matched quote now downgrades to unverified.
    assert "全部" in finding_verification.downgrade_reason({**good, "evidence_quotes": quotes})
    assert "poe_level" in finding_verification.downgrade_reason({**good, "poe_level": 2})
    assert "逐字" in finding_verification.downgrade_reason({**good, "evidence_quotes": []})
    short_quote = [{"source": "fact", "ref": "f001", "quote": "200", "matched": True}]
    assert "8" in finding_verification.downgrade_reason({**good, "evidence_quotes": short_quote})
    assert finding_verification.downgrade_reason({**good, "verification_status": "unverified"}) is None


def test_non_vuln_operational_notes_are_rejected_as_findings():
    for bad_title in (
        "i048 运行备注：浏览器通道与 live 工具服务中断（非漏洞）",
        "服务不可达（非漏洞）",
        "Tool outage note (not a vulnerability)",
    ):
        with pytest.raises(ValidationError, match="非漏洞"):
            findings.ReportFinding.model_validate(report(title=bad_title))


def test_s1_decodes_gzip_deflate_and_checks_traffic_role():
    import gzip
    import zlib

    from cyber_agent.scenarios.investigation.traffic_evidence import TrafficRef

    gz_body = gzip.compress(b'{"secret_user":"alice@corp.test"}')
    df_body = zlib.compress(b"X-Leak-Token: secret-998877")
    exchanges = {
        "1700000001-00000001": {
            "host": "api.app.test",
            "resp_head": "HTTP/1.1 200 OK\nContent-Encoding: gzip\nX-Debug: trace-12345\n",
            "resp_body": gz_body,
        },
        "1700000002-00000002": {
            "host": "other.evil.test",
            "resp_head": "HTTP/1.1 200 OK\nContent-Encoding: deflate\n",
            "resp_body": df_body,
        },
        "1700000003-00000003": {
            "host": "api.app.test",
            "resp_head": "HTTP/1.1 200 OK\nContent-Encoding: br\n",
            "resp_body": b"\x80\xff\x00\xfecompressed-brotli",
        },
    }
    checked = finding_verification.check_quotes(
        "p",
        [
            {"source": "traffic", "ref": "1700000001-00000001", "quote": '"secret_user":"alice@corp.test"'},
            {"source": "traffic", "ref": "1700000001-00000001", "quote": "X-Debug: trace-12345"},
            {"source": "traffic", "ref": "1700000002-00000002", "quote": "X-Leak-Token: secret-998877"},
            {"source": "traffic", "ref": "1700000003-00000003", "quote": "compressed-brotli"},
        ],
        {},
        exchanges,
    )
    assert [q["matched"] for q in checked] == [True, True, True, False]
    assert checked[3]["decode_error"] == "unsupported_encoding:br"

    base = {"verification_status": "verified", "poe_level": 3, "evidence_quotes": checked[:2]}
    baseline_only = [TrafficRef(traffic_id="1700000001-00000001", role="baseline")]
    assert "proof 或 verification" in finding_verification.downgrade_reason(
        base, traffic_refs=baseline_only
    )
    proof_ref = [TrafficRef(traffic_id="1700000001-00000001", role="proof")]
    assert (
        finding_verification.downgrade_reason(
            base, traffic_refs=proof_ref
        )
        is None
    )


def test_report_markdown_follows_the_v2_layout():
    data = {
        **findings.ReportFinding.model_validate(report(cwe_ids=["CWE-639"])).model_dump(),
        "verification_status": "unverified",
        "verification_downgrade": "verified 需要 poe_level ≥ 3，本报告为 L2",
        "evidence_quotes": [{"source": "fact", "ref": "f001", "quote": "owner A", "matched": False}],
    }
    text = findings.report_markdown(
        data,
        [{"id": "f001", "claim": "B reads A", "evidence": "Authorization: Bearer raw"}],
        [{"traffic_id": "1700000002-00000002", "role": "proof", "note": "B 读到 A"}],
    )
    assert text.startswith("# [HIGH] Other users' orders are readable\n\n> Agent 上报 · 未验证 · poe L3。")
    headings = [line for line in text.splitlines() if line.startswith("## ")]
    assert headings == ["## 机理", "## 前提", "## 实证与边界", "## 复现步骤", "## 证据 f001", "## 相关流量"]
    assert "CWE-639" in text and "平台已降级为未验证" in text and "未逐字命中" in text
    assert "Bearer raw" in text  # verbatim, no redaction
    assert "置信度" not in text and "修复建议" not in text


def test_shared_finding_rows_default_the_proof_columns():
    row = {
        "id": 1, "project_id": PROJECT_A, "finding_key": "k", "title": "t",
        "threat_class": "c", "severity": "low",
        "cwe_ids": [], "created_at": "2026-11-13T00:00:00", "updated_at": "2026-11-13T00:00:00",
    }
    summary = FindingSummary(**row)
    assert (summary.poe_level, summary.verification_status) == (0, "not_assessed")
    with pytest.raises(ValidationError):
        FindingSummary(**row, confidence="high")


def test_verified_reports_omit_the_note_and_blank_notes_are_rejected():
    parsed = findings.ReportFinding.model_validate(report())
    assert parsed.verification_note is None
    with pytest.raises(ValidationError, match="blank"):
        findings.ReportFinding.model_validate(report(verification_note=" "))
    text = findings.report_markdown(
        {**parsed.model_dump(), "evidence_quotes": []}, [], []
    )
    assert "## 实证与边界\n实证阶梯 L3：取出真实数据。\n\n## 复现步骤" in text


def test_dast_findings_require_a_root_cwe():
    with pytest.raises(ValidationError, match="cwe_ids"):
        findings.DastReportFinding.model_validate(report())
    with pytest.raises(ValidationError, match="cwe_ids"):
        findings.DastReportFinding.model_validate(report(cwe_ids=[]))
    assert findings.DastReportFinding.model_validate(report(cwe_ids=["CWE-639"])).cwe_ids == ["CWE-639"]
    assert findings.TrafficReportFinding.requires_traffic_proof is True


def test_recorded_dast_verified_needs_a_quoted_proof_exchange():
    from cyber_agent.scenarios.investigation.traffic_evidence import TrafficRef

    fact_quote = {"source": "fact", "ref": "f001", "quote": "账号 B 读到账号 A 的订单", "matched": True}
    traffic_quote = {"source": "traffic", "ref": "1700000001-00000001",
                     "quote": '"owner":"alice_victim"', "matched": True}
    proof = [TrafficRef(traffic_id="1700000001-00000001", role="proof")]
    baseline = [TrafficRef(traffic_id="1700000001-00000001", role="baseline")]
    reason = finding_verification.downgrade_reason
    facts_only = {"verification_status": "verified", "poe_level": 3, "evidence_quotes": [fact_quote]}
    # Without recording, the Agent's own Fact text still suffices.
    assert reason(facts_only, traffic_refs=proof) is None
    # With recording, a proof/verification response must be quoted verbatim.
    assert "录制流量" in reason(facts_only, traffic_refs=proof, require_traffic_proof=True)
    both = {**facts_only, "evidence_quotes": [fact_quote, traffic_quote]}
    assert "录制流量" in reason(both, traffic_refs=baseline, require_traffic_proof=True)
    assert reason(both, traffic_refs=proof, require_traffic_proof=True) is None
