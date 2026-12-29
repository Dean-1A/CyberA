"""Conclude handoff classification is the single held-slot authority.

scheduler.reconcile and scenario.held_run_ids must never drift apart; both
derive from conclude_slots, so these tests pin the exact semantics.
"""

from types import SimpleNamespace


def intent(id, *, concluded=None, awaiting_replan=False, segment=0):
    execution = {"awaiting_replan": awaiting_replan, "segment": segment}
    if awaiting_replan:
        execution["segment"] = segment
    return {
        "id": id,
        "concluded_at": concluded,
        "execution_json": execution,
    }


def run(id, work_ref, kind, status, *, segment=0, model="m1"):
    return SimpleNamespace(
        run_id=id,
        work_ref=work_ref,
        task_kind=kind,
        status=status,
        context={"segment": segment},
        llm_model_id=model,
        spec=SimpleNamespace(llm_model_id=model),
    )


def test_succeeded_execution_without_conclusion_is_due_and_held():
    from cyber_agent.scenarios.investigation.fgs.scheduler import conclude_slots

    runs = [run("r1", "i001", "execute", "succeeded")]
    due, held = conclude_slots(runs, [intent("i001")])
    assert due == {"i001": runs[0]}
    assert held == {"r1"}


def test_existing_conclusion_is_due_but_not_held():
    from cyber_agent.scenarios.investigation.fgs.scheduler import conclude_slots

    runs = [
        run("r1", "i001", "execute", "succeeded"),
        run("r2", "i001", "execute_conclude", "failed"),
    ]
    due, held = conclude_slots(runs, [intent("i001")])
    assert due == {"i001": runs[0]}
    assert held == set()


def test_only_current_segment_counts():
    from cyber_agent.scenarios.investigation.fgs.scheduler import conclude_slots

    runs = [
        run("r1", "i001", "execute", "succeeded", segment=0),
        run("r2", "i001", "execute", "running", segment=1),
    ]
    due, held = conclude_slots(runs, [intent("i001", segment=1)])
    assert due == {}
    assert held == set()


def test_running_execution_is_not_due():
    from cyber_agent.scenarios.investigation.fgs.scheduler import conclude_slots

    runs = [run("r1", "i001", "execute", "running")]
    due, held = conclude_slots(runs, [intent("i001")])
    assert due == {}
    assert held == set()


def test_concluded_or_awaiting_replan_intents_are_ignored():
    from cyber_agent.scenarios.investigation.fgs.scheduler import conclude_slots

    runs = [run("r1", "i001", "execute", "succeeded")]
    due, held = conclude_slots(
        runs,
        [
            intent("i001", concluded="2026-09-15 00:00:00"),
            intent("i002", awaiting_replan=True),
        ],
    )
    assert due == {}
    assert held == set()


def test_model_less_runs_never_hold_slots():
    from cyber_agent.scenarios.investigation.fgs.scheduler import conclude_slots

    runs = [run("r1", "i001", "execute", "succeeded", model=None)]
    due, held = conclude_slots(runs, [intent("i001")])
    assert due == {}
    assert held == set()


def _ts(seconds_ago, now):
    from datetime import timedelta

    return now - timedelta(seconds=seconds_ago)


def test_stall_recheck_fires_after_min_interval():
    """Zero-Step Decide idles: re-dispatch once the debounce floor passes."""
    from datetime import datetime, timezone

    from cyber_agent.scenarios.investigation.fgs.scheduler import stall_recheck_due

    now = datetime(2026, 9, 16, 6, 30, tzinfo=timezone.utc)
    last = SimpleNamespace(
        finished_at=_ts(120, now), updated_at=_ts(130, now)
    )
    assert stall_recheck_due(last, now, 15) is True


def test_stall_recheck_silent_within_min_interval():
    from datetime import datetime, timezone

    from cyber_agent.scenarios.investigation.fgs.scheduler import stall_recheck_due

    now = datetime(2026, 9, 16, 6, 30, tzinfo=timezone.utc)
    last = SimpleNamespace(finished_at=_ts(5, now), updated_at=_ts(6, now))
    assert stall_recheck_due(last, now, 15) is False


def test_stall_recheck_falls_back_to_updated_at():
    from datetime import datetime, timezone

    from cyber_agent.scenarios.investigation.fgs.scheduler import stall_recheck_due

    now = datetime(2026, 9, 16, 6, 30, tzinfo=timezone.utc)
    last = SimpleNamespace(finished_at=None, updated_at=_ts(20, now))
    assert stall_recheck_due(last, now, 15) is True


def test_stall_recheck_needs_a_last_decide():
    from datetime import datetime, timezone

    from cyber_agent.scenarios.investigation.fgs.scheduler import stall_recheck_due

    now = datetime(2026, 9, 16, 6, 30, tzinfo=timezone.utc)
    assert stall_recheck_due(None, now, 15) is False
