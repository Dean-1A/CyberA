"""FGS mutations. Callers already hold the Project row lock.

These run only inside Decide live tools. They deliberately do NOT advance
frontier_revision: a planner re-assessing its own writes would self-retrigger.
World-side events (Execute facts/candidates/blockage, conclude, hints) wake Decide.
"""

from sqlalchemy import insert, select, update

from cyber_agent.core.runs.repository import list_runs
from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.tables import investigation_subgoals as subgoals
from cyber_agent.scenarios.investigation import budgeting
from cyber_agent.scenarios.investigation import repository as repo


def subgoal_rows(conn, project_id, goal_id=None):
    rows = repo.rows(conn, subgoals, project_id)
    if goal_id is None:
        return rows
    return [row for row in rows if row["goal_id"] == goal_id]


def subgoal_record(conn, project_id, subgoal_id):
    return repo.record(conn, subgoals, project_id, subgoal_id)


def add_subgoal(
    conn,
    project_id,
    goal_id,
    description,
    *,
    success_criteria=None,
    created_by_run_id=None,
):
    repo.require_solving(conn, project_id)
    subgoal_id = repo.next_id(conn, project_id, "sg")
    now = utc_now()
    conn.execute(
        insert(subgoals).values(
            id=subgoal_id,
            project_id=project_id,
            goal_id=goal_id,
            description=description,
            success_criteria=success_criteria,
            summary=None,
            status="open",
            evidence_facts_json=[],
            created_by_run_id=created_by_run_id,
            reason=None,
            created_at=now,
            updated_at=now,
        )
    )
    return repo.public_row(subgoal_record(conn, project_id, subgoal_id))


def require_open_subgoal(conn, project_id, subgoal_id):
    current = subgoal_record(conn, project_id, subgoal_id)
    _, state = repo.scope(conn, project_id)
    if current["goal_id"] != state["active_goal_id"]:
        raise repo.SolvingConflict("SubGoal does not belong to the active Goal")
    if current["status"] != "open":
        raise repo.SolvingConflict("SubGoal is already closed")
    return current


def require_settled_subgoal(conn, project_id, subgoal_id):
    attached = [
        intent
        for intent in repo.rows(conn, repo.intents, project_id)
        if intent.get("sub_goal_id") == subgoal_id
    ]
    step_ids = {i["id"] for i in attached}
    open_ids = [i["id"] for i in attached if i["concluded_at"] is None]
    pending = [
        r.run_id
        for r in list_runs(conn, project_id, pending_only=True)
        if r.work_ref in step_ids
    ]
    if open_ids or pending:
        raise repo.SolvingConflict(
            f"close attached Steps and wait for Runs before closing SubGoal: "
            f"steps={open_ids}, runs={pending}"
        )
    return step_ids


def subgoal_revision(
    current, *, description=None, success_criteria=None, reason=None, run_id=None, at
):
    """Column changes for a scope revision of an open SubGoal (raw table row).

    Replaced values move into revisions_json, so Steps and evidence written
    against the earlier text stay interpretable. UpdateSubgoalArguments
    requires a reason with any description; criteria-only edits from frozen
    schemas carry none.
    """
    changes = {
        key: value
        for key, value in (
            ("description", description),
            ("success_criteria", success_criteria),
        )
        if value is not None and value != current.get(key)
    }
    if not changes:
        return {}
    entry = {
        "at": at.isoformat(),
        "run_id": run_id,
        "reason": reason,
        "previous": {key: current.get(key) for key in changes},
    }
    return {
        **changes,
        "revisions_json": [*(current.get("revisions_json") or []), entry],
    }


def summary_basis(conn, project_id, fact_ids, *, run_id=None, invalid_reasons=()):
    from cyber_agent.scenarios.investigation.fgs.context import (
        scoped,
        source_signature,
    )

    detail = repo.detail(conn, project_id)
    visible_facts = (
        scoped(detail, detail["active_goal_id"])[3]
        if detail.get("active_goal_id")
        else detail["facts"]
    )
    visible = {f["id"]: f for f in visible_facts}
    if any(fid not in visible and fid != "origin" for fid in fact_ids):
        raise repo.SolvingConflict("Summary evidence is outside the active Goal")
    return {
        "schema_version": 1,
        "fact_ids": list(fact_ids),
        "fact_signatures": {
            fid: source_signature(visible[fid]) for fid in fact_ids if fid in visible
        },
        "run_id": run_id,
        "confirmed_at": utc_now().isoformat(),
        "invalid_reasons": list(invalid_reasons),
    }


def update_subgoal(
    conn,
    project_id,
    subgoal_id,
    summary,
    evidence_fact_ids,
    *,
    success_criteria=None,
    description=None,
    revision_reason=None,
    run_id=None,
):
    current = require_open_subgoal(conn, project_id, subgoal_id)
    repo.validate_sources(conn, project_id, evidence_fact_ids)
    now = utc_now()
    changes = {
        "summary": summary,
        "summary_basis_json": summary_basis(
            conn, project_id, evidence_fact_ids, run_id=run_id
        ),
        "updated_at": now,
        **subgoal_revision(
            current,
            description=description,
            success_criteria=success_criteria,
            reason=revision_reason,
            run_id=run_id,
            at=now,
        ),
    }
    from cyber_agent.scenarios.investigation.fgs.context import source_signature

    changes["summary_basis_json"]["scope_signature"] = source_signature(
        {
            key: changes.get(key, current.get(key))
            for key in ("description", "success_criteria")
        }
    )
    previous_basis = current.get("summary_basis_json") or {}
    if summary == current.get("summary") and (
        any(key in changes for key in ("description", "success_criteria"))
        or set(previous_basis.get("fact_ids") or []) != set(evidence_fact_ids)
    ):
        changes["summary_basis_json"]["invalid_reasons"] = [
            "沿用旧摘要且范围或依据变化，需要更新"
        ]
    conn.execute(
        update(subgoals)
        .where(subgoals.c.project_id == project_id, subgoals.c.id == subgoal_id)
        .values(**changes)
    )
    return repo.public_row(subgoal_record(conn, project_id, subgoal_id))


def abandon_subgoal(
    conn,
    project_id,
    subgoal_id,
    reason,
    *,
    summary=None,
    evidence_fact_ids=None,
    run_id=None,
):
    require_open_subgoal(conn, project_id, subgoal_id)
    require_settled_subgoal(conn, project_id, subgoal_id)
    changes = {
        "summary": summary or reason,
        "summary_basis_json": summary_basis(
            conn, project_id, evidence_fact_ids or [], run_id=run_id
        ),
    }
    if evidence_fact_ids:
        repo.validate_sources(conn, project_id, evidence_fact_ids)
        changes["evidence_facts_json"] = evidence_fact_ids
    conn.execute(
        update(subgoals)
        .where(subgoals.c.project_id == project_id, subgoals.c.id == subgoal_id)
        .values(status="abandoned", reason=reason, updated_at=utc_now(), **changes)
    )
    return repo.public_row(subgoal_record(conn, project_id, subgoal_id))


def achieve_subgoal(
    conn, project_id, subgoal_id, evidence_fact_ids, *, summary=None, run_id=None
):
    current = require_open_subgoal(conn, project_id, subgoal_id)
    require_settled_subgoal(conn, project_id, subgoal_id)
    repo.validate_sources(conn, project_id, evidence_fact_ids)
    conn.execute(
        update(subgoals)
        .where(subgoals.c.project_id == project_id, subgoals.c.id == subgoal_id)
        .values(
            status="achieved",
            summary=summary or current.get("summary") or "已完成；详见引用证据。",
            summary_basis_json=summary_basis(
                conn,
                project_id,
                evidence_fact_ids,
                run_id=run_id,
                invalid_reasons=() if summary else ("沿用旧摘要，需要更新依据",),
            ),
            evidence_facts_json=evidence_fact_ids,
            updated_at=utc_now(),
        )
    )
    return repo.public_row(subgoal_record(conn, project_id, subgoal_id))


def reopen_subgoal(
    conn,
    project_id,
    subgoal_id,
    reason,
    evidence_fact_ids,
    *,
    summary=None,
    run_id=None,
):
    current = subgoal_record(conn, project_id, subgoal_id)
    _, state = repo.scope(conn, project_id)
    if current["goal_id"] != state["active_goal_id"]:
        raise repo.SolvingConflict("SubGoal does not belong to the active Goal")
    if current["status"] == "open":
        raise repo.SolvingConflict("SubGoal is already open")
    if current["status"] not in {"abandoned", "achieved"}:
        raise repo.SolvingConflict("SubGoal cannot be reopened")
    repo.validate_sources(conn, project_id, evidence_fact_ids)
    changes = {
        "status": "open",
        "summary_basis_json": summary_basis(
            conn,
            project_id,
            evidence_fact_ids,
            run_id=run_id,
            invalid_reasons=("分支重开",),
        ),
        "reason": reason,
        "evidence_facts_json": evidence_fact_ids,
        "updated_at": utc_now(),
    }
    if summary is not None:
        changes["summary"] = summary
    conn.execute(
        update(subgoals)
        .where(subgoals.c.project_id == project_id, subgoals.c.id == subgoal_id)
        .values(**changes)
    )
    return repo.public_row(subgoal_record(conn, project_id, subgoal_id))


def add_steps(conn, project_id, creator, items, *, created_by_run_id):
    repo.require_solving(conn, project_id)
    from cyber_agent.scenarios.investigation.assets import intercept

    _, state = repo.scope(conn, project_id)
    existing = {row["id"]: row for row in repo.rows(conn, repo.intents, project_id)}
    visible_facts = None
    created = []
    for item in items:
        sub_goal_id = item.get("sub_goal_id")
        if sub_goal_id:
            parent = subgoal_record(conn, project_id, sub_goal_id)
            _, state = repo.scope(conn, project_id)
            if parent["goal_id"] != state["active_goal_id"]:
                raise repo.SolvingConflict("SubGoal does not belong to the active Goal")
            if parent["status"] != "open":
                raise repo.SolvingConflict("Step must attach to an open SubGoal")
        targets = item.get("target_asset_ids") or []
        finding_id = item.get("followup_finding_id")
        if finding_id is not None:
            from cyber_agent.scenarios.investigation.fgs.context import scoped
            from cyber_agent.scenarios.investigation.findings import followup_source

            refs = followup_source(
                conn, project_id, state["active_goal_id"], finding_id
            )
            if not refs.intersection(item["from_facts"]):
                raise repo.SolvingConflict(
                    "follow-up must cite evidence from the original Finding"
                )
            if visible_facts is None:
                _, _, _, visible = scoped(
                    repo.detail(conn, project_id), state["active_goal_id"]
                )
                visible_facts = {
                    "origin",
                    *(f["id"] for f in visible if not f.get("withdrawn_at")),
                }
            if not set(item["from_facts"]) <= visible_facts:
                raise repo.SolvingConflict(
                    "follow-up evidence is outside the active Goal or withdrawn"
                )
            question = " ".join(item["description"].casefold().split())
            duplicate = None
            for candidate in [*existing.values(), *created]:
                if (
                    candidate.get("followup_finding_id") != finding_id
                    or candidate.get("goal_id") != state["active_goal_id"]
                    or " ".join(candidate["description"].casefold().split()) != question
                ):
                    continue
                old_refs = set(
                    conn.scalars(
                        select(repo.edges.c.fact_id).where(
                            repo.edges.c.project_id == project_id,
                            repo.edges.c.intent_id == candidate["id"],
                            repo.edges.c.edge_role == "source",
                        )
                    )
                )
                if set(item["from_facts"]) <= old_refs:
                    duplicate = repo.public_row(candidate)
                    break
            if duplicate:
                created.append(duplicate)
                continue
        if targets:
            # Dispatch gate (design §4.10): out_of_scope assets and rule-blocked
            # hosts cannot be scheduled; an empty rule table changes nothing.
            violations = intercept.step_target_violations(conn, project_id, targets)
            if violations:
                raise repo.SolvingConflict(
                    "step targets violate asset policy: " + "; ".join(violations)
                )
        if item.get("accounts") is not None:
            from cyber_agent.scenarios.investigation.login_availability import (
                expected_accounts,
            )

            configured = expected_accounts(conn, project_id)
            invalid = [acct for acct in item["accounts"] if acct not in configured]
            if invalid:
                raise repo.SolvingConflict(
                    f"step accounts {invalid} are not configured on this project (configured: {configured})"
                )
        created.append(
            repo.create_intent(
                conn,
                project_id,
                item["from_facts"],
                item["description"],
                creator,
                title=item.get("title"),
                advance=False,
                priority=item.get("priority", 0),
                sub_goal_id=sub_goal_id,
                followup_finding_id=finding_id,
                created_by_run_id=created_by_run_id,
                target_asset_ids=item.get("target_asset_ids", []),
                requires_browser=item.get("requires_browser"),
                browser_mode=item.get("browser_mode"),
                executor_role=item.get("executor_role"),
                accounts=item.get("accounts"),
                depends_on=accept_dependencies(
                    item.get("depends_on") or [], state["active_goal_id"], existing
                ),
            )
        )
    return created


def abandon_steps(conn, project_id, intent_ids, reason):
    abandoned = []
    for intent_id in intent_ids:
        intent = repo.record(conn, repo.intents, project_id, intent_id)
        if intent["concluded_at"] is not None:
            raise repo.SolvingConflict("Step is already closed")
        if intent["claimed_run_id"]:
            raise repo.SolvingConflict("stop the running Step before abandoning it")
        budgeting.set_execution(
            conn, project_id, intent_id, abandoned=True, abandon_reason=reason
        )
        conn.execute(
            update(repo.intents)
            .where(
                repo.intents.c.project_id == project_id,
                repo.intents.c.id == intent_id,
            )
            .values(concluded_at=utc_now(), claimed_run_id=None, worker=None)
        )
        abandoned.append(intent_id)
    return abandoned


def dependencies(intent):
    if "depends_on_json" in intent:
        return list(intent.get("depends_on_json") or [])
    return list(intent.get("depends_on") or [])


def _execution(intent):
    if "execution_json" in intent:
        return intent.get("execution_json") or {}
    return intent.get("execution") or {}


def dependency_blocks(intent, by_id):
    """Why this Step cannot be claimed yet. Empty means its dependencies are satisfied.

    A predecessor is satisfied only when it has concluded and was not abandoned.
    awaiting_replan, still running, and yielded-but-not-concluded all stay open.
    """
    blocks = []
    for dep_id in dependencies(intent):
        pred = by_id.get(dep_id)
        if pred is None:
            blocks.append({"id": dep_id, "state": "missing"})
            continue
        if _execution(pred).get("abandoned"):
            blocks.append({"id": dep_id, "state": "abandoned"})
        elif pred.get("concluded_at") is None:
            blocks.append({"id": dep_id, "state": "open"})
    return blocks


def idle_blocker(intent, by_id):
    """Unclaimed Steps waiting on dependencies are not idle work.

    Counting them as open would suppress the stall recheck after a predecessor
    is abandoned, because abandon does not advance frontier_revision.
    """
    if intent.get("claimed_run_id") or intent.get("worker"):
        return False
    return bool(dependency_blocks(intent, by_id))


def accept_dependencies(depends_on, goal_id, by_id):
    """Edges point only at Steps that already exist. That keeps the graph a DAG
    without a same-batch temporary key: a new Step cannot be referenced until
    its id has been returned.
    """
    if not depends_on:
        return None
    if len(depends_on) != len(set(depends_on)):
        raise repo.SolvingConflict("duplicate step dependency")
    for dep_id in depends_on:
        pred = by_id.get(dep_id)
        if pred is None:
            raise repo.SolvingConflict(f"dependency Step does not exist: {dep_id}")
        if pred.get("goal_id") != goal_id:
            raise repo.SolvingConflict("dependency Step is not in the active Goal")
        if budgeting.execution(pred).get("abandoned"):
            raise repo.SolvingConflict("dependency Step is abandoned")
    return list(depends_on)


def claim_priority(value):
    """领取排序用的优先级：新档位 1-10；旧 0-100 记录取整折算到同刻度。"""
    raw = int(value or 0)
    if raw > 10:
        return min(10, max(1, round(raw / 10)))
    return max(1, raw)


def _normalize_utc(value):
    from datetime import UTC, datetime

    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def rank_claimable_steps(
    steps,
    *,
    deprioritized_subgoals=None,
    deprioritized_branches=None,
    active_subgoal_counts=None,
    now=None,
):
    """Order claimable Steps balancing priority, anti-starvation aging, branch
    burn penalties, and per-SubGoal concurrency diversity."""
    dep_sg = set(deprioritized_subgoals or ())
    dep_br = set(deprioritized_branches or ())
    sg_counts = dict(active_subgoal_counts or {})
    distinct_subgoals = {item.get("sub_goal_id") for item in steps}
    multi_subgoal = len(distinct_subgoals) > 1 and any(
        sg is not None for sg in distinct_subgoals
    )
    current_now = (
        _normalize_utc(now)
        if now is not None
        else _normalize_utc(utc_now())
    )

    def _sort_key(item):
        base = claim_priority(item.get("priority"))
        aging_bonus = 0
        created = _normalize_utc(item.get("created_at"))
        if created is not None and current_now is not None:
            waited = max(0.0, (current_now - created).total_seconds())
            aging_bonus = min(3, int(waited // 600))
        sg = item.get("sub_goal_id")
        burn_penalty = (
            -3
            if (sg and (sg in dep_sg or sg in dep_br)) or item["id"] in dep_br
            else 0
        )
        active_siblings = sg_counts.get(sg, 0) if (sg and multi_subgoal) else 0
        diversity_penalty = -2 * active_siblings
        effective = base + aging_bonus + burn_penalty + diversity_penalty
        return (-effective, active_siblings, item["id"])

    return sorted(steps, key=_sort_key)


def claimable_steps(
    conn,
    project_id,
    goal_id,
    *,
    intent_rows=None,
    deprioritized_subgoals=None,
    deprioritized_branches=None,
    active_subgoal_counts=None,
    now=None,
):
    open_subgoals = {
        r["id"]
        for r in subgoal_rows(conn, project_id, goal_id)
        if r["status"] == "open"
    }
    rows = (
        intent_rows
        if intent_rows is not None
        else repo.rows(conn, repo.intents, project_id)
    )
    by_id = {intent["id"]: intent for intent in rows}
    steps = [
        intent
        for intent in rows
        if intent["concluded_at"] is None
        and intent["claimed_run_id"] is None
        and intent["worker"] is None
        and intent["goal_id"] in {None, goal_id}
        and (not intent.get("sub_goal_id") or intent["sub_goal_id"] in open_subgoals)
        and not budgeting.execution(intent).get("awaiting_replan")
        and not budgeting.execution(intent).get("abandoned")
        and not dependency_blocks(intent, by_id)
    ]
    return rank_claimable_steps(
        steps,
        deprioritized_subgoals=deprioritized_subgoals,
        deprioritized_branches=deprioritized_branches,
        active_subgoal_counts=active_subgoal_counts,
        now=now,
    )
