from datetime import datetime, timezone

import pytest
from dispatcher_contracts import RunEvent, RunUsage
from sqlalchemy import event, update

from agent_dispatcher.persistence.tables import agent_runs
from agent_dispatcher.runs.rows import DispatcherNotFound
from agent_dispatcher.runs.service import RunService


def test_batch_reads_use_three_queries_and_preserve_order(database, config, run_spec):
    service = RunService(database, config)
    ids = [f"batch-run-{index}" for index in range(8)]
    for run_id in ids:
        service.create(
            run_spec.model_copy(update={"run_id": run_id}), client_id="cyber-agent"
        )
    expected = [service.get(run_id).model_dump() for run_id in reversed(ids)]
    statements = []

    def record(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    event.listen(database.engine, "before_cursor_execute", record)
    try:
        actual = service.get_many(list(reversed(ids)), client_id="cyber-agent")
    finally:
        event.remove(database.engine, "before_cursor_execute", record)
    assert len(statements) == 3
    assert [run.model_dump() for run in actual] == expected
    assert all(run.event_count == 0 and run.usage.input_tokens == 0 for run in actual)


def test_batch_reads_do_not_expose_other_clients(database, config, run_spec):
    service = RunService(database, config)
    service.create(run_spec, client_id="cyber-agent")
    with database.transaction() as conn:
        conn.execute(
            update(agent_runs)
            .where(agent_runs.c.id == run_spec.run_id)
            .values(client_id="another-client")
        )
    assert service.get_many([run_spec.run_id, "missing"], client_id="cyber-agent") == []
    assert service.get_many([], client_id="cyber-agent") == []
    with pytest.raises(DispatcherNotFound):
        service.get(run_spec.run_id, client_id="cyber-agent")


def test_batch_observability_stays_isolated_per_run(database, config, run_spec):
    # Independent expectations, not service.get as its own oracle: if GROUP BY
    # scoping regresses, per-run counts must still disagree instead of leaking.
    service = RunService(database, config)
    fixtures = {"batch-a": ("model-a", 30), "batch-b": ("model-b", 70)}
    for run_id, (model, tokens) in fixtures.items():
        service.create(
            run_spec.model_copy(update={"run_id": run_id}), client_id="cyber-agent"
        )
        claim = service.claim_next("replica-batch")
        assert claim is not None
        events = [
            RunEvent(
                seq=0,
                kind="think",
                content="probe",
                model=model,
                usage=RunUsage(input_tokens=tokens, output_tokens=1),
                recorded_at=datetime.now(timezone.utc),
            )
        ]
        if run_id == "batch-a":
            events.append(
                RunEvent(
                    seq=1,
                    kind="error",
                    content="OpenAI API error (503): chat_admission_busy",
                    is_error=True,
                    recorded_at=datetime.now(timezone.utc),
                )
            )
        service.append_events(run_id, claim.attempt, claim.token, events)

    pair = service.get_many(["batch-b", "batch-a"], client_id="cyber-agent")
    assert [run.id for run in pair] == ["batch-b", "batch-a"]
    by_id = {run.id: run for run in pair}
    assert by_id["batch-a"].model == "model-a"
    assert by_id["batch-b"].model == "model-b"
    assert by_id["batch-a"].usage.input_tokens == 30
    assert by_id["batch-b"].usage.input_tokens == 70
