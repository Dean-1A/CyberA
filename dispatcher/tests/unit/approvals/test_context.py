import json
from datetime import timedelta

import pytest
from sqlalchemy import insert, select, update

from agent_dispatcher.approvals.context import MAX_CONTEXT_CHARS, recent_context, scrub
from agent_dispatcher.persistence import agent_run_events, agent_runs, utcnow
from tests.unit.approvals.test_approvals import create_claim


def fixture_rows(database, config, run_spec):
    service, run, claim, approvals = create_claim(database, config, run_spec)
    with database.connection() as conn:
        root = dict(
            conn.execute(select(agent_runs).where(agent_runs.c.id == run.id))
            .mappings()
            .one()
        )
    parent = {key: value for key, value in root.items() if key != "pk_id"}
    parent.update(
        id="parent-run",
        created_at=root["created_at"] - timedelta(minutes=1),
        attempt_count=1,
    )
    parent_spec = json.loads(parent["spec_json"])
    parent_spec["run_id"] = parent["id"]
    parent["spec_json"] = json.dumps(parent_spec)
    spec = json.loads(root["spec_json"])
    spec["resume_session_from"] = parent["id"]
    spec["correlation"]["parent_run_ids"] = [parent["id"], "parallel-run"]
    root["spec_json"] = json.dumps(spec)
    with database.transaction() as conn:
        conn.execute(insert(agent_runs).values(**parent))
        conn.execute(
            update(agent_runs)
            .where(agent_runs.c.id == root["id"])
            .values(spec_json=root["spec_json"])
        )
    return root, parent


def event(database, run_id, text, *, attempt=1, kind="tool_result", when=None):
    with database.transaction() as conn:
        count = len(conn.execute(select(agent_run_events.c.id)).all())
        conn.execute(
            insert(agent_run_events).values(
                run_id=run_id,
                attempt=attempt,
                seq=count,
                kind=kind,
                content=text,
                tool_name="bash",
                call_id=f"call-{count}",
                is_error=kind == "error",
                recorded_at=when or utcnow(),
            )
        )


def test_recent_history_follows_resume_not_parallel_and_keeps_order(
    database, config, run_spec
):
    root, parent = fixture_rows(database, config, run_spec)
    event(
        database,
        parent["id"],
        "prior response",
        when=root["created_at"] - timedelta(seconds=20),
    )
    event(database, "parallel-run", "must not enter analysis")
    event(database, root["id"], "other attempt", attempt=99)
    event(database, parent["id"], "parent activity after fork")
    event(database, root["id"], "current command", kind="tool_use")
    event(database, root["id"], "timeout error", kind="error")
    result = recent_context(database, config.namespace, root, 1, lambda text: text)
    assert [item["content"] for item in result["events"]] == [
        "prior response",
        "current command",
        "timeout error",
    ]
    assert result["events"][-1]["is_error"]


@pytest.mark.parametrize("mismatch", ["namespace", "client_id", "project"])
def test_history_never_crosses_ownership_boundaries(
    database, config, run_spec, mismatch
):
    root, parent = fixture_rows(database, config, run_spec)
    if mismatch == "project":
        spec = json.loads(parent["spec_json"])
        spec["correlation"]["project_id"] = "other-project"
        changes = {"spec_json": json.dumps(spec)}
    else:
        changes = {mismatch: "other"}
    with database.transaction() as conn:
        conn.execute(
            update(agent_runs).where(agent_runs.c.id == parent["id"]).values(**changes)
        )
    event(
        database,
        parent["id"],
        "foreign data",
        when=root["created_at"] - timedelta(seconds=5),
    )
    result = recent_context(database, config.namespace, root, 1, lambda text: text)
    assert result["events"] == []
    assert result["truncated"]


def test_context_is_bounded_and_redacted_before_truncation(database, config, run_spec):
    root, parent = fixture_rows(database, config, run_spec)
    for i in range(25):
        event(
            database,
            root["id"],
            f"{i} Authorization: Bearer abc-secret\n" + "X" * 1200 + " pool-secret",
        )
    result = recent_context(
        database,
        config.namespace,
        root,
        1,
        lambda text: text.replace("pool-secret", "[REDACTED]"),
    )
    encoded = json.dumps(result, ensure_ascii=False)
    assert "abc-secret" not in encoded and "pool-secret" not in encoded
    assert len(encoded) <= MAX_CONTEXT_CHARS
    assert len(result["events"]) <= 12 and result["truncated"]
    assert result["events"][-1]["content"].startswith("24 ")


def test_common_credentials_are_redacted():
    text = '{"Authorization":"Bearer abc", "password":"pass123"}\nhttps://user:pass@example.invalid?token=secret-value\nCookie: session=private\n'
    clean = scrub(text, lambda value: value)
    for secret in (
        "Bearer abc",
        "pass123",
        "user:pass",
        "secret-value",
        "session=private",
    ):
        assert secret not in clean


def test_cycles_stop_at_resume_budget(database, config, run_spec):
    root, parent = fixture_rows(database, config, run_spec)
    with database.transaction() as conn:
        spec = json.loads(parent["spec_json"])
        spec["resume_session_from"] = root["id"]
        conn.execute(
            update(agent_runs)
            .where(agent_runs.c.id == parent["id"])
            .values(spec_json=json.dumps(spec))
        )
    assert recent_context(database, config.namespace, root, 1, lambda text: text)[
        "truncated"
    ]


def test_authorization_excerpt_and_recent_approvals_flow_into_context(
    database, config, run_spec
):
    from datetime import datetime, timezone

    from agent_dispatcher.persistence.tables import approval_requests

    service, run, claim, approvals = create_claim(database, config, run_spec)
    with database.connection() as conn:
        root = dict(
            conn.execute(select(agent_runs).where(agent_runs.c.id == run.id))
            .mappings()
            .one()
        )
    spec = json.loads(root["spec_json"])
    spec["prompt"]["text"] = (
        "# Phase\nexecute\n\n## Context\n\n"
        "### Origin（授权范围与报告摘要）\n```\n"
        "## 授权目标与验证范围\n仅允许 https://target.test/api/poc\n\n## SRC 报告\n"
        "Step1: 真假条件对照\n```\n\n### Current Step\ni001\n"
    )
    spec["correlation"]["project_id"] = "proj_ctx"
    root["spec_json"] = json.dumps(spec)
    with database.transaction() as conn:
        conn.execute(
            update(agent_runs)
            .where(agent_runs.c.id == root["id"])
            .values(spec_json=root["spec_json"])
        )
        conn.execute(
            insert(approval_requests).values(
                id="approval_ctx1",
                run_id=root["id"],
                attempt=claim.attempt,
                tool="bash",
                tool_call_id="call-1",
                command="curl -s https://target.test/api/poc?x=1",
                fingerprint="fp-ctx-1",
                status="approved",
                decided_by="reviewer",
                created_at=datetime.now(timezone.utc),
                expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
            )
        )
        conn.execute(
            insert(approval_requests).values(
                id="approval_ctx2",
                run_id=root["id"],
                attempt=claim.attempt,
                tool="bash",
                tool_call_id="call-2",
                command="curl -s https://other.test/",
                fingerprint="fp-ctx-2",
                status="denied",
                decided_by="reviewer",
                created_at=datetime.now(timezone.utc),
                expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
            )
        )
    redact = service.pool.redact
    context = recent_context(database, config.namespace, root, claim.attempt, redact)
    assert "https://target.test/api/poc" in context["authorization_excerpt"]
    assert "Step1" in context["authorization_excerpt"]
    assert {item["status"] for item in context["recent_approvals"]} == {
        "approved",
        "denied",
    }
    assert any("other.test" in item["command"] for item in context["recent_approvals"])


def test_recent_approvals_stay_within_project(database, config, run_spec):
    from datetime import datetime, timezone

    from agent_dispatcher.persistence.tables import approval_requests

    service, run, claim, approvals = create_claim(database, config, run_spec)
    with database.connection() as conn:
        root = dict(
            conn.execute(select(agent_runs).where(agent_runs.c.id == run.id))
            .mappings()
            .one()
        )
    spec = json.loads(root["spec_json"])
    spec["correlation"]["project_id"] = "proj_ctx_mine"
    root["spec_json"] = json.dumps(spec)
    sibling = {key: value for key, value in root.items() if key != "pk_id"}
    sibling_spec = json.loads(root["spec_json"])
    sibling_spec["run_id"] = "sibling-run"
    sibling_spec["correlation"]["project_id"] = "proj_ctx_other"
    sibling.update(
        id="sibling-run",
        spec_json=json.dumps(sibling_spec),
        created_at=root["created_at"] + timedelta(minutes=1),
    )
    stamp = datetime.now(timezone.utc)
    with database.transaction() as conn:
        conn.execute(
            update(agent_runs)
            .where(agent_runs.c.id == root["id"])
            .values(spec_json=root["spec_json"])
        )
        conn.execute(insert(agent_runs).values(**sibling))
        conn.execute(
            insert(approval_requests).values(
                id="approval_other_project",
                run_id="sibling-run",
                attempt=claim.attempt,
                tool="bash",
                tool_call_id="call-o",
                command="curl -s https://neighbor.test/",
                fingerprint="fp-ctx-3",
                status="approved",
                decided_by="reviewer",
                created_at=stamp,
                expires_at=stamp + timedelta(minutes=5),
            )
        )
    redact = service.pool.redact
    context = recent_context(database, config.namespace, root, claim.attempt, redact)
    commands = [item["command"] for item in context["recent_approvals"]]
    assert "curl -s https://neighbor.test/" not in commands
