"""Disposable MySQL replay: historical ledger duplicates and new no-Fact closure.

No dispatcher, model invocation or target traffic is used by these fixtures.
"""

from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from dispatcher_contracts import ResultSubmission, canonical_sha256
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import delete, func, insert, select, update

from cyber_agent.api.dependencies import services
from cyber_agent.core.projects.models import ProjectStatus, new_project_id
from cyber_agent.core.projects.repository import get_project, insert_project
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets import (
    coverage,
    coverage_queries,
    queries,
    routes,
    service,
)
from cyber_agent.scenarios.investigation.dast.adapter import (
    DastBinding,
    untested_target_assets,
)
from cyber_agent.scenarios.investigation.fgs import pages, tools
from cyber_agent.scenarios.investigation.scenario import InvestigationScenario
from tests.binding_support import project_stub


@pytest.fixture
def ledger_project(core_database):
    project = project_stub(id=new_project_id(), project_type="dast")
    with core_database.transaction() as conn:
        insert_project(conn, project)
        repo.create_project(conn, project, {"origin": "isolated coverage fixture", "goal": "bounded asset coverage"})
        step = repo.create_intent(conn, project.id, ["origin"], "排除无攻击面的静态路径", "fixture")
    run = SimpleNamespace(
        run_id=f"{project.id}/{step['goal_id']}/execute/{step['id']}",
        work_ref=step["id"], task_kind="execute", worker_profile="fixture",
        context={"goal_id": step["goal_id"]},
        spec=SimpleNamespace(runtime=SimpleNamespace(environment_key=project.id)),
    )
    try:
        yield project, step, run
    finally:
        with core_database.transaction() as conn:
            repo.delete_project(conn, project.id)
            conn.execute(delete(t.projects).where(t.projects.c.id == project.id))


def observations(conn, project, run, count):
    values = [{"client_ref": "site", "kind": "web_origin", "target": "https://coverage-fixture.test", "summary": "匿名 GET 首页；200，纯静态内容"}]
    values += [{"client_ref": f"ep{n}", "kind": "endpoint", "method": "GET", "target": f"https://coverage-fixture.test/item/{n}", "summary": f"匿名 GET /item/{n}；200，纯静态内容"} for n in range(count - 1)]
    items = []
    for start in range(0, len(values), 20):
        items.extend(service.record_observations(conn, project, run, 1, {"observations": values[start:start + 20]})["items"])
    conn.execute(update(t.investigation_project_assets).where(
        t.investigation_project_assets.c.project_id == project.id).values(scope_status="in_scope"))
    return items


def exclusions(conn, project, run, items):
    values = [{"asset_id": item["asset_id"], "reason_code": "no_attack_surface", "rationale": "匿名 GET 实测为纯静态资源，无参数或身份边界", "retest_when": "新增动态行为、参数或鉴权时"} for item in items]
    result = []
    for start in range(0, len(values), 20):
        result.extend(service.record_exclusions(conn, project, run, 1, {"exclusions": values[start:start + 20]})["exclusions"])
    return result


def test_mysql_replays_205_legacy_exclusions_without_losing_references_or_evidence(core_database, ledger_project):
    project, step, run = ledger_project
    with core_database.transaction() as conn:
        items = observations(conn, project, run, 205)
        exclusions(conn, project, run, items)
        old = []
        cursor, seen = 0, []
        while True:
            page = coverage.ledger_page(conn, project.id, limit=37, cursor=cursor)
            seen.extend(page["items"])
            if page["next_cursor"] is None:
                break
            cursor = page["next_cursor"]
        assert len({item["observation_id"] for item in seen}) == 205
        for item in seen:
            old.append(repo.create_fact(conn, project.id, {
                "claim": f"排除结论[{item['reason_code']}] {item['kind']} {item['label']}：{item['rationale']}",
                "evidence": f"探测留痕（{item['probe_observation_id']}）：{item['probe_summary']}\n重测条件：{item['retest_when']}",
                "asset_ids": [item["asset_id"]],
            }))
        downstream = repo.create_intent(conn, project.id, [old[0]["id"]], "有意义的下游引用", "fixture")
        conn.execute(insert(t.investigation_finding_facts).values(project_id=project.id, finding_id=42, fact_id=old[1]["id"]))
        negative = repo.create_fact(conn, project.id, {"claim": "匿名与基线对照确认资源中未包含业务数据", "evidence": "这是有信息增量的负面验证", "asset_ids": [items[0]["asset_id"]]})
        manual = repo.create_fact(conn, project.id, {"claim": old[2]["claim"], "evidence": "手工对照结论，具有独立验证条件", "asset_ids": [items[2]["asset_id"]]})
        before = coverage_queries.coverage(conn, project.id)
        detail = repo.detail(conn, project.id)
        assert detail["coverage_ledger"]["historical_fact_count"] == 203
        assert {f["id"] for f in detail["facts"]} == {old[0]["id"], old[1]["id"], negative["id"], manual["id"]}
        assert downstream["from_facts"] == [old[0]["id"]]
        raw = repo.detail(conn, project.id, include_ledger_facts=True)
        assert len(raw["facts"]) == 207
        assert pages.node_slice(raw, step["goal_id"], "fact", old[17]["id"])["id"] == old[17]["id"]
        result = tools.execute(conn, project, run, SimpleNamespace(tool_name="get_node", arguments={"kind": "fact", "id": old[17]["id"]}), SimpleNamespace(binding=DastBinding()))
        assert result["id"] == old[17]["id"]
        assert coverage_queries.coverage(conn, project.id) == before  # read-only projection
        assert before["excluded_total"] == 205
        assert before["tested"] == 205
        assert untested_target_assets(conn, project.id) == []
        assert len(repo.rows(conn, repo.facts, project.id)) == 207
        assert coverage.ledger_page(conn, project.id)["total"] == 205


def test_mysql_ledger_only_step_finishes_without_fact_and_project_without_review_gate(core_database, ledger_project, monkeypatch):
    project, step, run = ledger_project
    binding = DastBinding()
    scenario = object.__new__(InvestigationScenario)
    scenario.binding = binding
    scenario.run_is_active = Mock(return_value=True)
    run.result = ResultSubmission(tool_name="finish_intent", arguments={"fact_ids": [], "summary": "首页与路径已在匿名 GET 条件下有界排除；动态行为出现时重测"})
    original_hash = canonical_sha256(run.result)
    with core_database.transaction() as conn:
        items = observations(conn, project, run, 2)
        entries = exclusions(conn, project, run, items)
        conn.execute(update(t.investigation_intents).where(
            t.investigation_intents.c.project_id == project.id,
            t.investigation_intents.c.id == step["id"]
        ).values(claimed_run_id=run.run_id, worker=run.worker_profile))
        scenario.validate_result(conn, project, run, run.result)
        scenario.accept_result(conn, project, run)
        assert canonical_sha256(run.result) == original_hash
        detail = repo.detail(conn, project.id)
        assert detail["facts"] == []
        finished = next(s for s in detail["intents"] if s["id"] == step["id"])
        assert finished["concluded_at"] and finished["to"] is None
        assert finished["execution"]["outcome"] == "completed"
        assert finished["execution"]["coverage"]["count"] == 2
        assert finished["produced"] == []
        # The Step closed on the ledger alone; risk coverage never gates completion.
        endpoint_exclusion = next(e for e in entries if e["asset_id"] == items[1]["asset_id"])
        service.record_risk_coverage(conn, project, run, 1, {"entries": [{
            "asset_id": items[1]["asset_id"], "risk_area": "injection",
            "outcome": "not_applicable", "reason": endpoint_exclusion["observation_id"],
        }]})
        proposal = binding.result_models["complete_goal"](from_facts=["origin"], description="覆盖有界排除且探索已收敛，无漏洞结论")
        with pytest.raises(repo.SolvingConflict, match="not yet saturated"):
            binding.validate_completion(conn, project, proposal)
        # No assets were discovered during the saturation window. A run-free
        # fixture advances the Step timestamps; it never dispatches a scan.
        future = utc_now() + timedelta(seconds=3)
        conn.execute(update(t.investigation_intents).where(
            t.investigation_intents.c.project_id == project.id
        ).values(created_at=future, concluded_at=future + timedelta(seconds=1)))
        monkeypatch.setenv("CYBER_AGENT_DAST_SATURATION_STEPS", "1")
        proposal = binding.result_models["complete_goal"](from_facts=["origin"], description="覆盖有界排除且探索已收敛，无漏洞结论")
        assert binding.validate_completion(conn, project, proposal) == "converged_no_findings"
        binding.validate_manual_completion(conn, project, proposal)
        binding.complete_goal(conn, project, run, proposal)
        assert get_project(conn, project.id).status == ProjectStatus.COMPLETED
        completion = next(s for s in repo.detail(conn, project.id)["intents"] if s.get("to") == "goal")
        assert completion["execution"]["completion"]["risk_coverage"]["by_outcome"] == {"not_applicable": 1}
        assert completion["execution"]["completion"]["risk_coverage"]["completeness"]["complete"] is True
        assert conn.execute(select(func.count()).select_from(t.investigation_facts).where(
            t.investigation_facts.c.project_id == project.id)).scalar_one() == 0
    app = FastAPI()
    app.include_router(routes.router)
    app.dependency_overrides[services] = lambda: SimpleNamespace(database=core_database)
    with TestClient(app) as client:
        url = f"/api/projects/{project.id}"
        page = client.get(url + "/coverage-ledger?limit=1").json()
        assert page["total"] == 2 and page["next_cursor"]
        assert client.get(url + "/coverage-ledger?limit=101").status_code == 422
        assert client.get(url + "/coverage-ledger?reason_code=invalid").status_code == 422
        assert client.get(url + "/coverage-ledger?intent_id=other-step").json()["items"] == []
        raw = client.get(url + f"/assets/{items[0]['asset_id']}/observations", params={"observation_id": items[0]["observation_id"]}).json()
        assert raw["items"][0]["id"] == items[0]["observation_id"]
        assert client.get(url + f"/assets/{items[1]['asset_id']}/observations", params={"observation_id": items[0]["observation_id"]}).json()["items"] == []
        assert len(entries) == 2


def test_mysql_ledger_rows_carry_each_endpoints_newest_risk_coverage(core_database, ledger_project):
    project, _, run = ledger_project
    with core_database.transaction() as conn:
        items = observations(conn, project, run, 41)
        endpoints = [item["asset_id"] for item in items[1:]]
        fact = repo.create_fact(conn, project.id, {
            "claim": "目录接口的输入处理尚不能确认", "evidence": "仅有匿名 GET 的正常响应",
            "asset_ids": endpoints[:16],
        })

        def record(asset_ids, **changes):
            return service.record_risk_coverage(conn, project, run, 1, {"entries": [{
                "asset_id": asset_id, "risk_area": "injection", "outcome": "no_issue_found",
                **changes,
            } for asset_id in asset_ids]})

        record(endpoints[:16])
        # A later record replaces the pair's state without rewriting history.
        record(endpoints[:4], evidence=f"{fact['id']} 对照")

        def pages(risk):
            cursor, seen = 0, []
            while True:
                page = queries.page(conn, project.id, coverage_status="all", with_summary=False,
                                    risk=risk, cursor=cursor, limit=7)
                seen.extend(page["items"])
                if page["next_cursor"] is None:
                    return seen
                cursor = page["next_cursor"]

        rows = {row["id"]: row["risk_coverage"] for row in pages("all")}
        assert set(endpoints) < rows.keys() and rows[items[0]["asset_id"]] == []
        assert rows[endpoints[0]][0]["gap"] is None and rows[endpoints[5]][0]["gap"] == "no_evidence"
        assert rows[endpoints[20]] == []
        assert {row["id"] for row in pages("recorded")} == set(endpoints[:16])
        assert {row["id"] for row in pages("gaps")} == set(endpoints[4:16])
        counts = coverage_queries.coverage(conn, project.id, risk=True)["risk_coverage"]
        assert (counts["entries"], counts["assets"], counts["gaps"]) == (16, 16, 12)
        assert counts["by_area"] == {"injection": {"no_issue_found": 16}}
        with pytest.raises(repo.SolvingConflict, match="not found in this project"):
            record(endpoints[:1], evidence="f999")
