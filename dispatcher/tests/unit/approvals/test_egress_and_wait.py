from datetime import timedelta

import pytest
from sqlalchemy import insert, select, update

from agent_dispatcher.approvals import EgressClassifier
from agent_dispatcher.approvals.local_commands import is_local_read
from agent_dispatcher.persistence import approval_requests
from agent_dispatcher.runs import service as service_module
from tests.unit.approvals.test_approvals import create_claim, request_body


@pytest.mark.parametrize(
    "command",
    [
        "ls -la",
        "pwd",
        "ls -la /workspace 2>/dev/null; echo '---'; find /workspace -maxdepth 3 -type f 2>/dev/null | head -50",
        "/bin/ls /workspace && /usr/bin/head -20 /workspace/report.txt",
        "cat /workspace/report.txt | grep error",
        "ls /tmp;",
    ],
)
def test_local_reads_do_not_need_model_or_approval(config, command):
    class NoNetwork:
        def post(self, *args, **kwargs):
            raise AssertionError("local read must not call AI")

    result = EgressClassifier(config, client=NoNetwork()).classify(
        "bash", command, context={"task_excerpt": "only pwd was requested"}
    )
    assert result.external is False


@pytest.mark.parametrize(
    "command",
    [
        "ls; curl https://example.invalid",
        "ls $(curl https://example.invalid)",
        "find /tmp -exec python worker.py ;",
        "cat /dev/tcp/example.invalid/80",
        "rg --pre=script.py x",
        "ls | python unknown.py",
        "PATH=/tmp ls",
        "ls &",
        "echo x > /tmp/file",
    ],
)
def test_uncertain_or_outbound_shell_is_not_local_allowlisted(command):
    assert not is_local_read("bash", command)


def test_watchdog_wait_is_bounded_and_does_not_double_count(
    database, config, run_spec, monkeypatch
):
    runs, run, claim, approvals = create_claim(database, config, run_spec)
    opened = approvals.request(claim.approval_token, request_body())
    start = opened.created_at
    with database.transaction() as conn:
        row = dict(
            conn.execute(
                select(approval_requests).where(approval_requests.c.id == opened.id)
            )
            .mappings()
            .one()
        )
        row.pop("pk_id")
        row.pop("pending_fingerprint")
        row.update(
            id="overlap", fingerprint="a" * 64, created_at=start + timedelta(seconds=10)
        )
        conn.execute(insert(approval_requests).values(**row))
        row.update(
            id="other-attempt",
            attempt=99,
            fingerprint="b" * 64,
            created_at=start - timedelta(days=1),
        )
        conn.execute(insert(approval_requests).values(**row))
    monkeypatch.setattr(service_module, "utcnow", lambda: start + timedelta(seconds=30))
    assert runs.execution_wait_seconds(run.id, claim.attempt) == 30
    with database.transaction() as conn:
        conn.execute(
            update(approval_requests)
            .where(approval_requests.c.attempt == claim.attempt)
            .values(status="denied", decided_at=start + timedelta(seconds=25))
        )
    assert runs.execution_wait_seconds(run.id, claim.attempt) == 25
    assert runs.execution_wait_seconds("not-owned", 1) == 0
    with database.transaction() as conn:
        conn.execute(
            update(approval_requests)
            .where(approval_requests.c.attempt == claim.attempt)
            .values(status="pending", expires_at=start + timedelta(seconds=20))
        )
    assert runs.execution_wait_seconds(run.id, claim.attempt) == 20
