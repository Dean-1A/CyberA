"""Finding dedup by root-cause fingerprint (every scene with findings), through findings.record."""

import json
from types import SimpleNamespace

import pytest
from sqlalchemy import insert, select, update

from cyber_agent.core.projects.models import CAPABILITIES, ProjectType
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import findings
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.dast.adapter import DastBinding
from tests.finding_support import (
    PROJECT_A,
    _add_fact,
    _add_step,
    _run,
)
from tests.finding_support import (
    store as store,
)


def dast_project(conn):
    conn.execute(update(t.projects).where(t.projects.c.id == PROJECT_A).values(project_type="dast"))
    conn.execute(
        update(t.investigation_projects)
        .where(t.investigation_projects.c.project_id == PROJECT_A)
        .values(origin_description=json.dumps({"description": "app"}), active_goal_id="g001")
    )
    conn.execute(insert(t.investigation_goals).values(
        id="g001", project_id=PROJECT_A, description="goal", status="active",
        seed_facts_json=["origin"], proposed_by="user", created_at=utc_now(),
    ))
    caps = CAPABILITIES[ProjectType.DAST]
    return SimpleNamespace(
        id=PROJECT_A, project_type="dast", capabilities=caps,
        require_capability=lambda cap: None,
    )


def report(fact, *, ref="r1", location="GET /api/orders/1002/export", mechanism=None, **extra):
    return {
        "report_ref": ref,
        "title": "订单导出接口越权读取",
        "threat_class": "IDOR",
        "severity": "high",
        "cwe_ids": ["CWE-639"],
        "location": location,
        "target_revision": "live",
        "asset_ids": [],
        "mechanism": mechanism or "服务端未校验订单归属",
        "preconditions": "持有任一普通账号",
        "poe_level": 3,
        "verification_status": "verified",
        "evidence_quotes": [{"source": "fact", "ref": fact, "quote": "账号 B 读到账号 A 的订单"}],
        "reproduction_steps": ["用账号 B 请求账号 A 的订单导出"],
        "fact_ids": [fact],
        **extra,
    }


def setup(conn):
    project = dast_project(conn)
    for step, fact in (("i001", "f001"), ("i002", "f002"), ("i003", "f003")):
        _add_step(conn, PROJECT_A, step, concluded=False)
        _add_fact(conn, PROJECT_A, fact, step, evidence="账号 B 读到账号 A 的订单 ORD-1002")
    return project


def test_reworded_report_on_the_same_surface_is_refused(store):
    with store.begin() as conn:
        project = setup(conn)
        first = findings.record(conn, project, _run("execute", "i001"), 1, report("f001"), binding=DastBinding())
        assert first["new_finding"] is True
        with pytest.raises(repo.SolvingConflict, match=f"duplicate_of Finding #{first['finding_id']}"):
            findings.record(
                conn, project, _run("execute", "i002", run_id="run-2"), 1,
                report("f002", location="get  /API/orders/1003/export",
                       mechanism="另一种说法：缺少租户校验"), binding=DastBinding(),
            )


def test_distinct_root_cause_allows_a_new_finding(store):
    with store.begin() as conn:
        project = setup(conn)
        first = findings.record(conn, project, _run("execute", "i001"), 1, report("f001"), binding=DastBinding())
        second = findings.record(
            conn, project, _run("execute", "i002", run_id="run-2"), 1,
            report("f002", location="GET /api/orders/7/export?batch=1",
                   distinct_root_cause="导出走独立的批量服务，归属校验缺失在另一处"), binding=DastBinding(),
        )
        assert second["new_finding"] is True and second["finding_id"] != first["finding_id"]


def test_followup_merges_by_fingerprint_not_identical_wording(store):
    with store.begin() as conn:
        project = setup(conn)
        first = findings.record(
            conn, project, _run("execute", "i001"), 1,
            report("f001", verification_status="unverified", verification_note="只看到 200"), binding=DastBinding(),
        )
        conn.execute(
            update(t.investigation_intents)
            .where(t.investigation_intents.c.id == "i002")
            .values(followup_finding_id=first["finding_id"])
        )
        merged = findings.record(
            conn, project, _run("execute", "i002", run_id="run-2"), 1,
            report("f002", location="GET /api/orders/2001/export", mechanism="补证：确认未校验归属"), binding=DastBinding(),
        )
        assert merged["finding_id"] == first["finding_id"] and merged["new_finding"] is False
        status = conn.scalar(
            select(t.security_findings.c.verification_status)
            .where(t.security_findings.c.id == first["finding_id"])
        )
        assert status == "verified"


def test_fingerprint_keys_on_the_root_cwe_and_folds_case_whitespace_and_ids():
    fp = findings.finding_fingerprint
    # The same weakness named differently in free text still collides.
    assert fp(["CWE-639"], "IDOR", [], "GET /a/1") == fp(["cwe-639", "CWE-284"], "越权", [], "get  /A/22")
    assert fp(["CWE-639"], "IDOR", [], "GET /a/1") != fp(["CWE-89"], "IDOR", [], "GET /a/1")
    assert fp(["CWE-639"], "x", ["as2", "as1"], "x") == fp(["CWE-639"], "y", ["as1", "as2"], "y")
    assert fp(["CWE-639"], "x", ["as1"], "x") != fp(["CWE-639"], "x", ["as3"], "x")
    # Reports without a CWE (other scenarios) fall back to the folded class.
    assert fp([], "IDOR", [], "GET /a/1") == fp([], " idor ", [], "GET /a/2")


def test_fingerprint_is_stored_and_legacy_rows_still_match(store):
    with store.begin() as conn:
        project = setup(conn)
        first = findings.record(conn, project, _run("execute", "i001"), 1, report("f001"), binding=DastBinding())
        ctx = t.investigation_finding_context
        stored = conn.scalar(select(ctx.c.root_fingerprint).where(ctx.c.finding_id == first["finding_id"]))
        assert stored == findings.finding_fingerprint(["CWE-639"], "IDOR", [], "GET /api/orders/1002/export")
        # A Finding stored before the column existed is still compared.
        conn.execute(update(ctx).where(ctx.c.finding_id == first["finding_id"]).values(root_fingerprint=None))
        assert findings.fingerprint_match(conn, PROJECT_A, stored) == first["finding_id"]
        assert findings.fingerprint_match(conn, PROJECT_A, "0" * 64) is None


def test_merge_into_finding_id_merges_and_upgrades_severity(store):
    with store.begin() as conn:
        project = setup(conn)
        first = findings.record(
            conn, project, _run("execute", "i001"), 1,
            report("f001", severity="medium", verification_status="unverified", verification_note="初筛"),
            binding=DastBinding(),
        )
        merged = findings.record(
            conn, project, _run("execute", "i002", run_id="run-2"), 1,
            report(
                "f002",
                ref="r2",
                location="GET /api/orders/other-endpoint/export",
                severity="high",
                merge_into_finding_id=first["finding_id"],
            ),
            binding=DastBinding(),
        )
        assert merged["finding_id"] == first["finding_id"]
        assert merged["new_finding"] is False
        row = conn.execute(
            select(t.security_findings.c.severity, t.security_findings.c.verification_status)
            .where(t.security_findings.c.id == first["finding_id"])
        ).mappings().one()
        assert row["severity"] == "high"
        assert row["verification_status"] == "verified"


def test_meta_finding_titles_are_rejected(store):
    with store.begin() as conn:
        project = setup(conn)
        for bad_title in (
            "撤回 #1106：非账号存在性枚举",
            "匿名连接器执行面归并：与 Finding 1131 同根因",
            "SSRF 新变体（不重复计数）",
        ):
            with pytest.raises(ValueError, match="withdraw_finding"):
                findings.record(
                    conn, project, _run("execute", "i001"), 1,
                    report("f001", title=bad_title), binding=DastBinding(),
                )


def test_withdraw_finding_marks_false_positive_and_blocks_merge(store):
    with store.begin() as conn:
        project = setup(conn)
        first = findings.record(
            conn, project, _run("execute", "i001"), 1, report("f001"), binding=DastBinding()
        )
        res = findings.withdraw(
            conn, project, _run("execute", "i002", run_id="run-2"),
            {
                "finding_id": first["finding_id"],
                "reason": "复核确认由失败计数触发，非账号存在性枚举",
                "evidence_fact_ids": ["f002"],
            },
        )
        assert res["withdrawn"] is True
        assert res["verification_status"] == "false_positive"
        status = conn.scalar(
            select(t.security_findings.c.verification_status)
            .where(t.security_findings.c.id == first["finding_id"])
        )
        assert status == "false_positive"
        with pytest.raises(repo.SolvingConflict, match="false_positive"):
            findings.record(
                conn, project, _run("execute", "i003", run_id="run-3"), 1,
                report("f003", ref="r3", merge_into_finding_id=first["finding_id"]),
                binding=DastBinding(),
            )
