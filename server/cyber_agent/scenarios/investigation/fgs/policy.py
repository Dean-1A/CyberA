"""Project-slot allocation and Decide Quiet Mode policy. No I/O, no scenario knowledge."""

from dataclasses import dataclass

# Events Quiet Mode never holds back: a human hint, a new Finding, a human
# model-failure recovery, and a reactive cross-stage chain opportunity each
# need Decide now.
QUIET_WAKE_TRIGGERS = frozenset(
    {"hint", "finding", "model_recovery", "chain_opportunity"}
)
# Deferred events still reach Decide at least this often (heartbeat floor).
QUIET_HEARTBEAT_SECONDS = 600


@dataclass(frozen=True)
class Allocation:
    run_decide: bool
    execute_slots: int


def allocate(
    *,
    new_slots: int,
    project_limit: int,
    active_execute: int,
    decide_running: bool,
    decide_due: bool,
) -> Allocation:
    """Reserve a Decide slot when the project allows parallel work.

    `new_slots` is newly admissible Runs (not replacements of held conclude slots).
    Execute never checkpoint-steals. Capacity 1 waits for Execute to finish.
    """
    new_slots = max(0, new_slots)
    reserved = project_limit >= 2
    max_execute = max(0, project_limit - 1) if reserved else project_limit
    execute_slots = min(new_slots, max(0, max_execute - active_execute))
    run_decide = bool(decide_due and not decide_running and new_slots > 0)
    if run_decide and not reserved and active_execute > 0:
        run_decide = False
    if run_decide:
        execute_slots = min(execute_slots, new_slots - 1)
    return Allocation(run_decide=run_decide, execute_slots=execute_slots)
