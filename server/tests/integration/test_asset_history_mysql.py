"""Asset history semantics on the explicit disposable MySQL fixture."""

import json
from types import SimpleNamespace

import pytest
from sqlalchemy import delete, func, insert, select, update

from cyber_agent.core.projects.models import new_project_id
from cyber_agent.core.projects.repository import insert_project
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets import history as asset_history
from cyber_agent.scenarios.investigation.assets import queries, service
from cyber_agent.scenarios.investigation.dast.adapter import DastBinding
from cyber_agent.scenarios.investigation.scenario import InvestigationScenario
from tests.binding_support import project_stub, unfenced


def test_mysql_asset_history_goal_project_sources_paging_and_read_only_coverage(core_database):
    project = project_stub(id=new_project_id(), project_type="dast")
    peer = project_stub(id=new_project_id(), project_type="dast")
    realm = "history-test-" + project.id

    def record(conn, owner, step, summary):
        run = SimpleNamespace(
            run_id=f"{owner.id}/{step['goal_id']}/execute/{step['id']}",
            work_ref=step["id"], task_kind="execute",
            context={"goal_id": step["goal_id"]},
            spec=SimpleNamespace(runtime=SimpleNamespace(environment_key=owner.id)),
        )
        return service.record_observations(conn, owner, run, 1, {"observations": [{
            "client_ref": "endpoint", "kind": "endpoint", "method": "GET",
            "target": "https://history-fixture.test/api/object", "summary": summary,
        }]})["items"][0]

    try:
        with core_database.transaction() as conn:
            for owner in (project, peer):
                insert_project(conn, owner)
                repo.create_project(conn, owner, {"origin": "isolated history fixture", "goal": "evidence attribution"})
                conn.execute(update(t.investigation_projects).where(
                    t.investigation_projects.c.project_id == owner.id).values(asset_realm=realm))
            first = repo.create_intent(conn, project.id, ["origin"], "first Goal observation", "fixture")
            one = record(conn, project, first, "same Goal first observation")
            record(conn, project, first, "same Goal second observation")
            other_step = repo.create_intent(conn, peer.id, ["origin"], "peer observation", "fixture")
            other = record(conn, peer, other_step, "private peer observation")
            assert other["asset_id"] == one["asset_id"]  # Shared identity is not shared evidence.
            worker = repo.create_intent(conn, project.id, ["origin"], "same asset followup", "fixture",
                                        target_asset_ids=[one["asset_id"]])
            scene = InvestigationScenario(core_database, SimpleNamespace(), DastBinding())
            _, state = repo.scope(conn, project.id)
            working = json.loads(unfenced(scene._prompt_context(conn, project, state, "execute", worker)["graph_yaml"]))
            history = working["worker_asset_history"][0]
            assert history["asset_id"] == one["asset_id"]
            assert history["evidence_status"]["direct_step_observations"] == 2
            assert len(history["observations"]) == 2
            assert "private peer observation" not in json.dumps(working)
            second_goal = repo.open_goal(conn, project.id, first["goal_id"], "second Goal", [], "user")
            second = repo.create_intent(conn, project.id, ["origin"], "second Goal observation", "fixture")
            record(conn, project, second, "private second Goal observation")
            assert second["goal_id"] != first["goal_id"]
            # Endpoint topology contains related domain/origin assets, neither of
            # which was directly observed by a Step in this fixture.
            assets = list(conn.execute(queries.base(project.id)).mappings())
            domain = next(a["id"] for a in assets if a["kind"] == "domain")
            origin = next(a["id"] for a in assets if a["kind"] == "web_origin")
            conn.execute(insert(t.investigation_asset_observations).values(
                id="o-history-dns", project_id=project.id, asset_id=domain,
                run_id="system:dns", attempt=0, intent_id="system:dns", source_kind="dns_probe",
                summary="fixture DNS response", attributes_json={"source_kind": "dns_probe"},
                created_at=utc_now()))
            before_tested = conn.execute(select(func.count()).select_from(
                t.investigation_fact_assets).where(t.investigation_fact_assets.c.project_id == project.id)).scalar_one()
            first_page = asset_history.history(conn, project.id, first["goal_id"], one["asset_id"], limit=1)
            next_page = asset_history.history(conn, project.id, first["goal_id"], one["asset_id"], limit=1,
                                        cursor=first_page["next_cursor"], view_version=first_page["view_version"])
            assert [p["items"][0]["summary"] for p in (first_page, next_page)] == [
                "same Goal second observation", "same Goal first observation"]
            assert first_page["evidence_status"]["direct_step_observations"] == 2
            assert next_page["next_cursor"] is None
            assert asset_history.history(conn, project.id, second_goal["id"], one["asset_id"])["items"][0]["summary"] == "private second Goal observation"
            assert asset_history.history(conn, peer.id, other_step["goal_id"], one["asset_id"])["items"][0]["summary"] == "private peer observation"
            dns = asset_history.history(conn, project.id, first["goal_id"], domain)
            assert dns["evidence_status"]["system_dns_observations"] == 1
            assert dns["evidence_status"]["missing_direct_observation"]
            indirect = asset_history.history(conn, project.id, first["goal_id"], origin)
            assert not indirect["items"] and indirect["relations"]
            assert indirect["evidence_status"]["missing_direct_observation"]
            assert all(r["evidence_role"] == "indirect_relation" for r in indirect["relations"])
            with pytest.raises(repo.SolvingNotFound):
                asset_history.history(conn, project.id, first["goal_id"], one["asset_id"],
                                observation_id=other["observation_id"])
            record(conn, project, first, "new observation during paging")
            changed = asset_history.history(conn, project.id, first["goal_id"], one["asset_id"], limit=1,
                                      cursor=first_page["next_cursor"], view_version=first_page["view_version"])
            assert changed["view_changed"] and changed["next_cursor"] == 0
            assert conn.execute(select(func.count()).select_from(
                t.investigation_fact_assets).where(t.investigation_fact_assets.c.project_id == project.id)).scalar_one() == before_tested
    finally:
        with core_database.transaction() as conn:
            for owner in (project, peer):
                repo.delete_project(conn, owner.id)
                conn.execute(delete(t.projects).where(t.projects.c.id == owner.id))
