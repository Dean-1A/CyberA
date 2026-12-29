from cyber_agent.scenarios.investigation.fgs.policy import allocate


def test_reserved_limit_keeps_a_decide_slot_empty_when_execute_is_full():
    plan = allocate(
        new_slots=1,
        project_limit=3,
        active_execute=2,
        decide_running=False,
        decide_due=True,
    )
    assert plan.run_decide is True
    assert plan.execute_slots == 0


def test_reserved_limit_does_not_steal_when_decide_is_not_due():
    plan = allocate(
        new_slots=1,
        project_limit=3,
        active_execute=2,
        decide_running=False,
        decide_due=False,
    )
    assert plan.run_decide is False
    assert plan.execute_slots == 0


def test_first_turn_uses_decide_then_leaves_execute_room():
    plan = allocate(
        new_slots=3,
        project_limit=3,
        active_execute=0,
        decide_running=False,
        decide_due=True,
    )
    assert plan.run_decide is True
    assert plan.execute_slots == 2


def test_single_free_key_is_not_left_idle_when_decide_is_quiet():
    plan = allocate(
        new_slots=1,
        project_limit=3,
        active_execute=0,
        decide_running=False,
        decide_due=False,
    )
    assert plan.run_decide is False
    assert plan.execute_slots == 1


def test_capacity_one_waits_for_execute_instead_of_preempting():
    plan = allocate(
        new_slots=0,
        project_limit=1,
        active_execute=1,
        decide_running=False,
        decide_due=True,
    )
    assert plan.run_decide is False
    assert plan.execute_slots == 0


def test_capacity_one_runs_decide_when_idle():
    plan = allocate(
        new_slots=1,
        project_limit=1,
        active_execute=0,
        decide_running=False,
        decide_due=True,
    )
    assert plan.run_decide is True
    assert plan.execute_slots == 0
