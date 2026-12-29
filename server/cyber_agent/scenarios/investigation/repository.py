"""Solving relational invariants. Every mutation holds the shared Project row lock."""

from __future__ import annotations

import hashlib
import json
from datetime import timedelta

from sqlalchemy import delete, insert, select, update
from sqlalchemy.exc import OperationalError, ProgrammingError

from cyber_agent.core.projects.models import ProjectStatus
from cyber_agent.core.projects.repository import enqueue, get_project, set_status
from cyber_agent.core.runs.models import PENDING_STATUSES
from cyber_agent.core.runs.repository import RunConflict
from cyber_agent.persistence.database import is_read_only_snapshot, utc_now
from cyber_agent.persistence.tables import (
    investigation_dast_entries,
    investigation_dast_identities,
    investigation_digest_heads,
    investigation_digest_versions,
    investigation_tool_receipts,
    project_runs,
)
from cyber_agent.persistence.tables import (
    investigation_facts as facts,
)
from cyber_agent.persistence.tables import (
    investigation_goals as goals,
)
from cyber_agent.persistence.tables import (
    investigation_hints as hints,
)
from cyber_agent.persistence.tables import (
    investigation_intent_edges as edges,
)
from cyber_agent.persistence.tables import (
    investigation_intents as intents,
)
from cyber_agent.persistence.tables import (
    investigation_planning_events as planning_events,
)
from cyber_agent.persistence.tables import (
    investigation_project_assets as project_assets,
)
from cyber_agent.persistence.tables import (
    investigation_projects as aggregate,
)
from cyber_agent.persistence.tables import (
    investigation_subgoals as subgoals,
)
from cyber_agent.scenarios.investigation.history import with_historical_authors
from cyber_agent.scenarios.investigation.models import FactInput


class SolvingConflict(ValueError):
    code = "solving_conflict"


class SolvingNotFound(LookupError):
    code = "solving_resource_not_found"


_VALID_BROWSER_MODES = frozenset({"shared_project", "isolated_context", "none"})
_VALID_EXECUTOR_ROLES = frozenset(
    {
        "recon_unpacker",
        "authz_logic",
        "injection_protocol",
        "chain_exploiter",
        "skeptic_verifier",
        "general",
    }
)


def is_missing_table_error(exc: Exception) -> bool:
    """True ONLY for missing-table errors in minimal SQLite/MySQL test fixtures.

    Never returns True for MySQL deadlocks (1213), lock wait timeouts (1205),
    or generic contention errors.
    """
    if not isinstance(exc, (OperationalError, ProgrammingError)):
        return False
    msg = str(exc).lower()
    if "no such table" in msg or "doesn't exist" in msg:
        return True
    orig = getattr(exc, "orig", None)
    args = getattr(orig, "args", ())
    return bool(args and args[0] == 1146)


def scope(conn, project_id, *, lock=False):
    project = get_project(conn, project_id, lock=lock)
    project.require_capability("fact_graph")
    row = (
        conn.execute(select(aggregate).where(aggregate.c.project_id == project_id))
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise SolvingNotFound("Solving project aggregate is missing")
    return project, dict(row)


def rows(conn, table, project_id):
    order = table.c.pk_id if "pk_id" in table.c else table.c.id
    return [
        dict(row)
        for row in conn.execute(
            select(table).where(table.c.project_id == project_id).order_by(order)
        ).mappings()
    ]


def record(conn, table, project_id, resource_id):
    row = (
        conn.execute(
            select(table).where(
                table.c.project_id == project_id, table.c.id == resource_id
            )
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise SolvingNotFound("Solving resource does not exist in this Project")
    return dict(row)


def require_solving(conn, project_id):
    project, state = scope(conn, project_id, lock=True)
    if (
        project.status is not ProjectStatus.ACTIVE
        or state["phase"] != "solving"
        or not state["active_goal_id"]
    ):
        raise SolvingConflict("Project is not solving an active Goal")
    return project, state


def require_idle(conn, project_id, *, work_ref=None):
    query = select(project_runs.c.run_id).where(
        project_runs.c.project_id == project_id,
        project_runs.c.status.in_(sorted(PENDING_STATUSES)),
    )
    if work_ref is not None:
        query = query.where(project_runs.c.work_ref == work_ref)
    if conn.execute(query.limit(1)).first():
        raise RunConflict(
            "work is owned by Dispatcher; pause and wait for cancellation first"
        )


def next_id(conn, project_id, kind):
    scope(conn, project_id, lock=True)
    column = {
        "g": aggregate.c.next_goal_no,
        "f": aggregate.c.next_fact_no,
        "i": aggregate.c.next_intent_no,
        "h": aggregate.c.next_hint_no,
        "sg": aggregate.c.next_subgoal_no,
    }[kind]
    value = conn.execute(
        select(column).where(aggregate.c.project_id == project_id).with_for_update()
    ).scalar_one()
    conn.execute(
        update(aggregate)
        .where(aggregate.c.project_id == project_id)
        .values({column.name: value + 1})
    )
    return f"{kind}{value:03d}"


def create_project(conn, project, request):
    project.require_capability("fact_graph")
    conn.execute(
        insert(aggregate).values(
            project_id=project.id,
            workspace_url=request.get("workspace_url"),
            phase="solving",
            origin_description=request["origin"],
            prompts_json=request.get("prompts"),
        )
    )
    # A new project is still queued; its first Goal needs no status gate.
    open_goal(conn, project.id, None, request["goal"], [], "user")
    for hint in request.get("hints", []):
        create_hint(conn, project.id, hint["content"], hint["creator"])


def validate_sources(conn, project_id, ids):
    if not ids or len(ids) != len(set(ids)):
        raise SolvingConflict("source Facts must be nonempty and unique")
    for fact_id in ids:
        if fact_id == "goal" or (fact_id.startswith("g") and fact_id[1:].isdigit()):
            raise SolvingConflict("a Goal cannot be an Intent source")
        if fact_id == "origin":
            continue
        row = conn.execute(
            select(facts.c.id, facts.c.withdrawn_at).where(
                facts.c.project_id == project_id, facts.c.id == fact_id
            )
        ).first()
        if not row:
            # Name the offender: models cite Hint ids here and then detour
            # through unrelated tools after an opaque lookup failure.
            raise SolvingConflict(
                f"unknown source Fact '{fact_id}': from_facts accepts only the "
                "literal 'origin' or existing Fact ids; Hint and Goal ids are "
                "not valid sources"
            )
        if row.withdrawn_at is not None:
            raise SolvingConflict(
                f"source Fact '{fact_id}' is withdrawn from planning; cite the "
                "Fact that replaced it or reopen the branch first"
            )


def require_assets(conn, project_id, ids):
    """Raise the ownership error for asset ids outside this Project.

    Used by the asset intercept gate when membership rows are missing: the
    model learns which ids are foreign instead of seeing an opaque failure.
    """
    if not ids:
        return
    known = {
        row.asset_id
        for row in conn.execute(
            select(project_assets.c.asset_id).where(
                project_assets.c.project_id == project_id,
                project_assets.c.asset_id.in_(ids),
            )
        )
    }
    foreign = sorted(set(ids) - known)
    if foreign:
        raise SolvingConflict(
            "unknown asset id(s) "
            + ", ".join(foreign)
            + ": target_asset_ids accepts only assets registered in this project"
        )


def create_goal(conn, project_id, description, seed_facts, proposed_by="user"):
    project, state = scope(conn, project_id, lock=True)
    if project.status not in {ProjectStatus.ACTIVE, ProjectStatus.PAUSED}:
        raise SolvingConflict("only an active or paused Project can add a Goal")
    return open_goal(
        conn, project_id, state["active_goal_id"], description, seed_facts, proposed_by
    )


def open_goal(conn, project_id, active_goal_id, description, seed_facts, proposed_by):
    """Replace the active Goal; callers own the project lock and status rules."""
    if seed_facts:
        validate_sources(conn, project_id, seed_facts)
    if active_goal_id:
        conn.execute(
            update(goals)
            .where(
                goals.c.project_id == project_id,
                goals.c.id == active_goal_id,
                goals.c.status == "active",
            )
            .values(status="abandoned")
        )
    conn.execute(
        update(intents)
        .where(intents.c.project_id == project_id, intents.c.concluded_at.is_(None))
        .values(worker=None, claimed_run_id=None, last_heartbeat_at=None)
    )
    goal_id = next_id(conn, project_id, "g")
    conn.execute(
        insert(goals).values(
            id=goal_id,
            project_id=project_id,
            description=description,
            status="active",
            seed_facts_json=seed_facts,
            proposed_by=proposed_by,
            created_at=utc_now(),
        )
    )
    conn.execute(
        update(aggregate)
        .where(aggregate.c.project_id == project_id)
        .values(
            active_goal_id=goal_id,
            phase="solving",
            reason_checkpoint_revision=None,
            frontier_revision=aggregate.c.frontier_revision + 1,
        )
    )
    clear_reason(conn, project_id)
    return public_row(record(conn, goals, project_id, goal_id))


def create_hint(conn, project_id, content, creator):
    project, _ = scope(conn, project_id, lock=True)
    if project.status in {ProjectStatus.FAILED, ProjectStatus.TIMED_OUT, ProjectStatus.INITIALIZING}:
        raise SolvingConflict("Project cannot accept hints in this state")
    hint_id = next_id(conn, project_id, "h")
    conn.execute(
        insert(hints).values(
            id=hint_id,
            project_id=project_id,
            content=content,
            creator=creator,
            created_at=utc_now(),
        )
    )
    advance_frontier(conn, project_id, delay=0, source_kind="hint", source_id=hint_id)
    return public_row(record(conn, hints, project_id, hint_id))


def create_fact(conn, project_id, fact):
    from cyber_agent.scenarios.investigation.assets.service import fact_refs, link_fact

    value = FactInput.model_validate(fact)
    fact_id = next_id(conn, project_id, "f")
    conn.execute(
        insert(facts).values(
            id=fact_id,
            project_id=project_id,
            claim=value.claim,
            evidence=value.evidence,
            artifacts_json=value.artifacts or None,
            created_at=utc_now(),
        )
    )
    link_fact(conn, project_id, fact_id, value.asset_ids, value.observation_ids)
    advance_frontier(conn, project_id, source_kind="fact", source_id=fact_id)
    return {
        **public_row(record(conn, facts, project_id, fact_id)),
        **fact_refs(conn, project_id, fact_id),
    }


def withdraw_facts(conn, project_id, fact_ids, reason):
    """Retire facts from planning views; rows and historical edges stay."""
    scope(conn, project_id, lock=True)
    if not fact_ids or len(fact_ids) != len(set(fact_ids)):
        raise SolvingConflict("Fact ids must be nonempty and unique")
    unknown, already, targets = [], [], []
    for fact_id in fact_ids:
        if (
            fact_id == "origin"
            or fact_id == "goal"
            or (fact_id.startswith("g") and fact_id[1:].isdigit())
        ):
            unknown.append(fact_id)
            continue
        row = (
            conn.execute(
                select(facts).where(
                    facts.c.project_id == project_id, facts.c.id == fact_id
                )
            )
            .mappings()
            .first()
        )
        if row is None:
            unknown.append(fact_id)
        elif row["withdrawn_at"] is not None:
            already.append(fact_id)
        else:
            targets.append(fact_id)
    if unknown:
        raise SolvingConflict(
            f"unknown Fact ids: {', '.join(unknown)}; only existing Fact ids can "
            "be withdrawn, 'origin' never"
        )
    if already:
        raise SolvingConflict(
            f"already withdrawn: {', '.join(already)}; get_node keeps their text"
        )
    open_ids = {
        row["id"]
        for row in rows(conn, intents, project_id)
        if row["concluded_at"] is None
    }
    blockers = {}
    retired = set(fact_ids)
    for edge in rows(conn, edges, project_id):
        if (
            edge["fact_id"] in retired
            and edge["edge_role"] == "source"
            and edge["intent_id"] in open_ids
        ):
            blockers.setdefault(edge["fact_id"], []).append(edge["intent_id"])
    if blockers:
        detail = "; ".join(
            f"{fact_id} <- {', '.join(sorted(ids))}"
            for fact_id, ids in sorted(blockers.items())
        )
        raise SolvingConflict(
            "close or abandon the open Steps that still cite these Facts as "
            f"evidence before withdrawing: {detail}"
        )
    now = utc_now()
    withdrawn = []
    from cyber_agent.scenarios.investigation import correction_tracker

    trigger_kind = "fact_corrected" if "corrected by" in (reason or "").lower() else "fact_withdrawn"
    for fact_id in targets:
        conn.execute(
            update(facts)
            .where(facts.c.project_id == project_id, facts.c.id == fact_id)
            .values(withdrawn_at=now, withdrawn_reason=reason)
        )
        withdrawn.append({"id": fact_id, "withdrawn_at": now.isoformat()})
        try:
            correction_tracker.on_fact_changed(
                conn,
                project_id,
                fact_id,
                trigger_kind=trigger_kind,
                reason=reason or "",
            )
        except (OperationalError, ProgrammingError) as exc:
            # Minimal SQLite unit fixtures that omit investigation_review_queue stay compatible;
            # never swallow deadlocks, lock timeouts, or ContentionError.
            if not is_missing_table_error(exc):
                raise
    return withdrawn


def create_intent(
    conn,
    project_id,
    from_facts,
    description,
    creator,
    worker=None,
    *,
    title=None,
    target=None,
    advance=True,
    priority=0,
    sub_goal_id=None,
    followup_finding_id=None,
    created_by_run_id=None,
    target_asset_ids=(),
    depends_on=None,
    requires_browser=None,
    browser_mode=None,
    executor_role=None,
    accounts=None,
):
    from cyber_agent.scenarios.investigation.assets.service import link_intent

    _, state = scope(conn, project_id, lock=True)
    if requires_browser is not None and type(requires_browser) is not bool:
        raise SolvingConflict("requires_browser must be a boolean or legacy null")
    if browser_mode is not None and browser_mode not in _VALID_BROWSER_MODES:
        raise SolvingConflict(
            f"browser_mode must be one of {sorted(_VALID_BROWSER_MODES)}"
        )
    if executor_role is not None and executor_role not in _VALID_EXECUTOR_ROLES:
        raise SolvingConflict(
            f"executor_role must be one of {sorted(_VALID_EXECUTOR_ROLES)}"
        )
    if accounts is not None and list(accounts) not in ([], ["A"], ["B"], ["A", "B"]):
        raise SolvingConflict("accounts must be a valid subset of configured accounts")
    validate_sources(conn, project_id, from_facts)
    if worker is not None and worker != creator:
        raise SolvingConflict("worker must be null or equal to creator")
    intent_id = next_id(conn, project_id, "i")
    now = utc_now()
    conn.execute(
        insert(intents).values(
            id=intent_id,
            project_id=project_id,
            to_fact_id=target,
            execution_json={"accounts": list(accounts)} if accounts is not None else None,
            goal_id=state["active_goal_id"],
            depends_on_json=list(depends_on) if depends_on else None,
            requires_browser=requires_browser,
            browser_mode=browser_mode,
            executor_role=executor_role,
            priority=int(priority or 0),
            sub_goal_id=sub_goal_id,
            followup_finding_id=followup_finding_id,
            created_by_run_id=created_by_run_id,
            title=title,
            description=description,
            creator=creator,
            worker=worker,
            last_heartbeat_at=now if worker else None,
            created_at=now,
            concluded_at=now if target else None,
        )
    )
    conn.execute(
        insert(edges),
        [
            {
                "project_id": project_id,
                "intent_id": intent_id,
                "fact_id": fact_id,
                "edge_role": "source",
            }
            for fact_id in from_facts
        ],
    )
    if target and target != "goal":
        record(conn, facts, project_id, target)
        conn.execute(
            insert(edges).values(
                project_id=project_id,
                intent_id=intent_id,
                fact_id=target,
                edge_role="product",
            )
        )
    link_intent(conn, project_id, intent_id, target_asset_ids)
    if advance:
        advance_frontier(conn, project_id)
    return intent_view(conn, project_id, record(conn, intents, project_id, intent_id))


def conclude(
    conn, project_id, intent_id, worker, fact, *, fact_ids=None, ledger_evidence=None
):
    require_solving(conn, project_id)
    current = record(conn, intents, project_id, intent_id)
    if current["concluded_at"] or current["worker"] not in {None, worker}:
        raise SolvingConflict("Intent is completed or belongs to another worker")
    coverage_ids = []
    if fact_ids == []:
        coverage_ids = list(ledger_evidence or ())
        if not coverage_ids:
            raise SolvingConflict(
                "finish_intent requires persisted Facts or this Step's valid ledger entries"
            )
        created = None
    elif fact_ids is not None:
        if not fact_ids or len(fact_ids) != len(set(fact_ids)):
            raise SolvingConflict("finish_intent Facts must be nonempty and unique")
        produced = {
            edge["fact_id"]
            for edge in rows(conn, edges, project_id)
            if edge["intent_id"] == intent_id and edge["edge_role"] == "product"
        }
        if not set(fact_ids) <= produced:
            raise SolvingConflict(
                "finish_intent requires this Intent's persisted Facts"
            )
        # Product Facts remain valid conclusion targets even if withdrawn from
        # planning concurrently while the Step was settling.
        records = [record(conn, facts, project_id, fact_id) for fact_id in fact_ids]
        created = public_row(records[0])
    else:
        created = create_fact(conn, project_id, fact)
        conn.execute(
            insert(edges).values(
                project_id=project_id,
                intent_id=intent_id,
                fact_id=created["id"],
                edge_role="product",
            )
        )
    now = utc_now()
    conn.execute(
        update(intents)
        .where(intents.c.project_id == project_id, intents.c.id == intent_id)
        .values(
            to_fact_id=created["id"] if created else None,
            **({"execution_json": {
                **(current.get("execution_json") or {}),
                "coverage": {"count": len(coverage_ids), "observation_ids": coverage_ids[:32]},
            }} if coverage_ids else {}),
            claimed_run_id=None,
            worker=worker,
            concluded_at=now,
            last_heartbeat_at=now,
        )
    )
    # Completion is a Step event whether its final Fact is new or already saved.
    advance_frontier(conn, project_id, source_kind="step", source_id=intent_id)
    return {
        "fact": created,
        "intent": intent_view(
            conn, project_id, record(conn, intents, project_id, intent_id)
        ),
    }


def achieve_goal(conn, project_id, from_facts, description, worker, *, run_id=None):
    _, state = require_solving(conn, project_id)
    validate_sources(conn, project_id, from_facts)
    completion = create_intent(
        conn,
        project_id,
        from_facts,
        description,
        worker,
        worker,
        target="goal",
        created_by_run_id=run_id,
    )
    now = utc_now()
    changed = conn.execute(
        update(goals)
        .where(
            goals.c.project_id == project_id,
            goals.c.id == state["active_goal_id"],
            goals.c.status == "active",
        )
        .values(
            status="achieved", achieved_via_intent_id=completion["id"], achieved_at=now
        )
    ).rowcount
    if changed != 1:
        raise SolvingConflict("Goal is no longer active")
    conn.execute(
        update(aggregate)
        .where(aggregate.c.project_id == project_id)
        .values(phase="awaiting_goal_decision", active_goal_id=None)
    )
    clear_reason(conn, project_id)
    return completion


COMPLETION_BYTES = 64 * 1024


def record_completion_outcome(conn, project_id, intent_id, outcome, **details):
    """Name how a Goal concluded on its completion Intent (e.g. a zero-finding convergence)."""
    current = record(conn, intents, project_id, intent_id)
    completion = {"outcome": outcome, **details}
    # Intents load as whole rows; a completion stores counts and references only.
    if len(json.dumps(completion, ensure_ascii=False).encode()) > COMPLETION_BYTES:
        raise SolvingConflict("completion outcome exceeds 64 KB; store references, not content")
    conn.execute(
        update(intents)
        .where(intents.c.project_id == project_id, intents.c.id == intent_id)
        .values(
            execution_json={
                **(current.get("execution_json") or {}),
                "completion": completion,
            }
        )
    )


def reopen_goal(conn, project_id, creator, correction):
    project, state = scope(conn, project_id, lock=True)
    if state["phase"] != "awaiting_goal_decision" or project.status not in {
        ProjectStatus.ACTIVE,
        ProjectStatus.COMPLETED,
    }:
        raise SolvingConflict("only a completed Goal can be reopened")
    goal = (
        conn.execute(
            select(goals)
            .where(goals.c.project_id == project_id, goals.c.status == "achieved")
            .order_by(goals.c.achieved_at.desc(), goals.c.pk_id.desc())
            .limit(1)
        )
        .mappings()
        .one_or_none()
    )
    if goal is None or not goal["achieved_via_intent_id"]:
        raise SolvingConflict("Goal has no completion edge")
    completion_id = goal["achieved_via_intent_id"]
    completion = record(conn, intents, project_id, completion_id)
    if completion["to_fact_id"] != "goal":
        raise SolvingConflict("Goal completion edge is inconsistent")
    source_ids = [
        r["fact_id"]
        for r in rows(conn, edges, project_id)
        if r["intent_id"] == completion_id and r["edge_role"] == "source"
    ]
    validate_sources(conn, project_id, source_ids)
    conn.execute(
        delete(edges).where(
            edges.c.project_id == project_id, edges.c.intent_id == completion_id
        )
    )
    conn.execute(
        delete(intents).where(
            intents.c.project_id == project_id, intents.c.id == completion_id
        )
    )
    fact = create_fact(conn, project_id, correction)
    feedback = create_intent(
        conn,
        project_id,
        source_ids,
        "external_feedback",
        creator,
        creator,
        target=fact["id"],
    )
    conn.execute(
        update(goals)
        .where(goals.c.project_id == project_id, goals.c.id == goal["id"])
        .values(status="active", achieved_at=None, achieved_via_intent_id=None)
    )
    conn.execute(
        update(aggregate)
        .where(aggregate.c.project_id == project_id)
        .values(
            phase="solving",
            active_goal_id=goal["id"],
            reason_checkpoint_revision=None,
            frontier_revision=aggregate.c.frontier_revision + 1,
        )
    )
    clear_reason(conn, project_id)
    if project.status is ProjectStatus.COMPLETED:
        enqueue(conn, project_id)
    else:
        set_status(conn, project_id, ProjectStatus.ACTIVE)
    return {
        "goal": public_row(record(conn, goals, project_id, goal["id"])),
        "fact": fact,
        "intent": feedback,
    }


def expire_manual_workers(conn, project_id, protected_work_refs, timeout_seconds):
    if timeout_seconds < 5:
        raise ValueError("manual Intent timeout must be at least 5 seconds")
    scope(conn, project_id, lock=True)
    query = update(intents).where(
        intents.c.project_id == project_id,
        intents.c.concluded_at.is_(None),
        intents.c.worker.is_not(None),
        intents.c.claimed_run_id.is_(None),
        intents.c.last_heartbeat_at <= utc_now() - timedelta(seconds=timeout_seconds),
    )
    if protected_work_refs:
        query = query.where(intents.c.id.not_in(protected_work_refs))
    conn.execute(query.values(worker=None, last_heartbeat_at=None))


def clear_reason(conn, project_id, *, run_id=None):
    query = update(aggregate).where(aggregate.c.project_id == project_id)
    if run_id is not None:
        query = query.where(aggregate.c.reason_run_id == run_id)
    conn.execute(
        query.values(
            reason_run_id=None,
        )
    )


def nudge_reason(conn, project_id, seconds):
    # Do not invent a delay before the first schedule; only pull an existing
    # min-interval earlier so bursts merge.
    current = conn.execute(
        select(aggregate.c.next_reason_at).where(aggregate.c.project_id == project_id)
    ).scalar()
    if current is None:
        return
    target = utc_now() + timedelta(seconds=max(0, seconds))
    if current <= target:
        return
    conn.execute(
        update(aggregate)
        .where(aggregate.c.project_id == project_id)
        .values(next_reason_at=target)
    )


def defer_reason(conn, project_id, seconds):
    conn.execute(
        update(aggregate)
        .where(aggregate.c.project_id == project_id)
        .values(next_reason_at=utc_now() + timedelta(seconds=max(0, seconds)))
    )


def advance_frontier(conn, project_id, *, delay=None, source_kind=None, source_id=None):
    revision = (
        conn.execute(
            select(aggregate.c.frontier_revision)
            .where(aggregate.c.project_id == project_id)
            .with_for_update()
        ).scalar_one()
        + 1
    )
    conn.execute(
        update(aggregate)
        .where(aggregate.c.project_id == project_id)
        .values(frontier_revision=revision)
    )
    if source_kind and source_id:
        conn.execute(
            insert(planning_events).values(
                project_id=project_id,
                frontier_revision=revision,
                source_kind=source_kind,
                source_id=source_id,
                created_at=utc_now(),
            )
        )
    if delay is None:
        from cyber_agent.core.model_settings import load_settings

        delay = load_settings(conn).agent_runtime.debounce_seconds
    nudge_reason(conn, project_id, delay)


def mark_recovery_boundary(conn, project_id):
    """Persist the model-failure recovery epoch for retry-budget accounting."""
    conn.execute(
        update(aggregate)
        .where(aggregate.c.project_id == project_id)
        .values(recovery_boundary_at=utc_now())
    )


def checkpoint(conn, project_id, input_revision):
    conn.execute(
        update(aggregate)
        .where(aggregate.c.project_id == project_id)
        .values(reason_checkpoint_revision=input_revision)
    )


def counts(conn, project_id):
    return (
        len(rows(conn, facts, project_id)) + 2,
        len(rows(conn, hints, project_id)),
        sum(i["concluded_at"] is None for i in rows(conn, intents, project_id)),
    )


def public_row(row):
    return {
        key.removesuffix("_json"): value
        for key, value in row.items()
        if key not in {"pk_id", "project_id", "namespace"}
    }


def intent_view(conn, project_id, row, *, edge_rows=None, asset_rows=None):
    from cyber_agent.persistence.tables import investigation_intent_assets

    result = public_row(row)
    asset_rows = (
        rows(conn, investigation_intent_assets, project_id)
        if asset_rows is None
        else asset_rows
    )
    result["target_asset_ids"] = [
        link["asset_id"]
        for link in asset_rows
        if link["intent_id"] == row["id"] and link["role"] == "planned"
    ]
    result["to"] = result.pop("to_fact_id")
    coverage = (result.get("execution") or {}).get("coverage")
    if result["to"] is None and coverage:
        # An exclusion-only DAST Step ends with a coverage ledger, not a Fact.
        result["product"] = {
            "kind": "coverage",
            "count": coverage.get("count", len(coverage.get("observation_ids") or [])),
            "observation_ids": coverage.get("observation_ids") or [],
        }
    edge_rows = rows(conn, edges, project_id) if edge_rows is None else edge_rows
    result["from_facts"] = [
        edge["fact_id"]
        for edge in edge_rows
        if edge["intent_id"] == row["id"] and edge["edge_role"] == "source"
    ]
    result["produced"] = [
        edge["fact_id"]
        for edge in edge_rows
        if edge["intent_id"] == row["id"] and edge["edge_role"] == "product"
    ]
    return result


def _is_db_conn(conn) -> bool:
    from unittest.mock import NonCallableMock

    return (
        conn is not None
        and hasattr(conn, "execute")
        and not isinstance(conn, NonCallableMock)
    )


def _resolve_flags(conn, project_id, *, project=None, state=None, flags=None):
    from cyber_agent.scenarios.investigation import capability_flags

    project_caps = getattr(project, "capabilities", None) if project is not None else None
    if flags is not None:
        return capability_flags.resolve(flags, project_capabilities=project_caps)
    if isinstance(state, dict) and "capability_flags_json" in state:
        return capability_flags.resolve(
            state.get("capability_flags_json"), project_capabilities=project_caps
        )
    if _is_db_conn(conn):
        try:
            raw = conn.execute(
                select(aggregate.c.capability_flags_json).where(
                    aggregate.c.project_id == project_id
                )
            ).scalar_one_or_none()
            return capability_flags.resolve(raw, project_capabilities=project_caps)
        except (OperationalError, ProgrammingError) as exc:
            msg = str(exc).lower()
            if not (is_missing_table_error(exc) or "no such column" in msg):
                raise
    return capability_flags.resolve(None, project_capabilities=project_caps)


def enrich_detail_for_planning(
    conn,
    project_id,
    detail,
    *,
    project=None,
    state=None,
    flags=None,
    goal_id=None,
):
    """Attach active primitives, hypotheses, and matched chain opportunities to ``detail``.

    Honors per-project ``capability_flags`` and skips missing-table errors in minimal
    SQLite test fixtures without ever swallowing deadlocks or lock timeouts.
    """
    resolved = _resolve_flags(
        conn, project_id, project=project, state=state, flags=flags
    )
    can_query = _is_db_conn(conn)
    active_goal = goal_id or detail.get("active_goal_id")

    if resolved.get("primitive_graph"):
        if can_query and "primitives" not in detail:
            from cyber_agent.scenarios.investigation import primitives as prim_store

            try:
                detail["primitives"] = prim_store.list_primitives(
                    conn, project_id, status="active"
                )
            except (OperationalError, ProgrammingError) as exc:
                if not is_missing_table_error(exc):
                    raise
                detail["primitives"] = []
        else:
            detail.setdefault("primitives", [])
    else:
        detail["primitives"] = []

    if resolved.get("hypothesis_tree"):
        if can_query and "hypotheses" not in detail:
            from cyber_agent.scenarios.investigation import hypotheses as hyp_store

            try:
                detail["hypotheses"] = hyp_store.list_hypotheses(
                    conn, project_id, goal_id=active_goal, include_closed=True
                )
            except (OperationalError, ProgrammingError) as exc:
                if not is_missing_table_error(exc):
                    raise
                detail["hypotheses"] = []
        else:
            detail.setdefault("hypotheses", [])
    else:
        detail["hypotheses"] = []

    if resolved.get("primitive_graph") and resolved.get("chain_matcher"):
        # Project detail and heat use a read-only snapshot. Never invoke a
        # producer that locks rows or appends events just to render a page.
        if can_query and not is_read_only_snapshot(conn) and "chain_opportunities" not in detail:
            if detail["primitives"]:
                from cyber_agent.scenarios.investigation import primitives as prim_store

                matcher = (
                    getattr(prim_store, "match_chain_opportunities", None)
                    or prim_store.match_chains_for_project
                )
                try:
                    matched = matcher(conn, project_id)
                except (OperationalError, ProgrammingError) as exc:
                    if not is_missing_table_error(exc):
                        raise
                    matched = []
                detail["chain_opportunities"] = [
                    opp.to_dict() if hasattr(opp, "to_dict") else opp
                    for opp in (matched or ())
                ]
            else:
                detail["chain_opportunities"] = []
        else:
            detail.setdefault("chain_opportunities", [])
    else:
        detail["chain_opportunities"] = []

    return detail


def detail(conn, project_id):
    project, state = scope(conn, project_id)
    intent_rows = rows(conn, intents, project_id)
    from cyber_agent.persistence import tables as t

    edge_rows = rows(conn, edges, project_id)
    intent_rows = with_historical_authors(conn, project_id, intent_rows)
    asset_rows = rows(conn, t.investigation_intent_assets, project_id)
    fact_rows = [public_row(r) for r in rows(conn, facts, project_id)]
    for key, table, column in (
        ("asset_ids", t.investigation_fact_assets, "asset_id"),
        ("observation_ids", t.investigation_fact_observations, "observation_id"),
    ):
        grouped = {}
        for link in rows(conn, table, project_id):
            grouped.setdefault(link["fact_id"], []).append(link[column])
        for fact in fact_rows:
            fact[key] = grouped.get(fact["id"], [])
    detail = {
        "project_id": project_id,
        "asset_revision": state["asset_revision"],
        "origin": {"id": "origin", "description": state["origin_description"]},
        "phase": state["phase"],
        "active_goal_id": state["active_goal_id"],
        "workspace_url": state["workspace_url"],
        "goals": [public_row(r) for r in rows(conn, goals, project_id)],
        "facts": fact_rows,
        "hints": [public_row(r) for r in rows(conn, hints, project_id)],
        "subgoals": [public_row(r) for r in rows(conn, subgoals, project_id)],
        "intents": [
            intent_view(
                conn, project_id, row, edge_rows=edge_rows, asset_rows=asset_rows
            )
            for row in intent_rows
        ],
    }
    from cyber_agent.core.runs.repository import list_run_states
    from cyber_agent.scenarios.investigation import browser_policy, capability_flags

    flags = capability_flags.resolve(
        state.get("capability_flags_json"),
        project_capabilities=getattr(project, "capabilities", None),
    )
    isolated_enabled = capability_flags.is_enabled(
        flags,
        "isolated_browser_contexts",
        project_capabilities=getattr(project, "capabilities", None),
    )

    # State columns only: whole RunSpecs are megabytes per project.
    holders = sorted(browser_policy.browser_holders(
        list_run_states(conn, project_id), intent_rows,
        active_goal_id=state["active_goal_id"],
        isolated_enabled=isolated_enabled,
    ))
    detail["browser"] = {
        "mode": "project", "busy": bool(holders), "holder_runs": holders[:4],
        "holder_count": len(holders),
    }
    for item in detail["intents"]:
        if (
            holders
            and not item.get("claimed_run_id")
            and not item.get("concluded_at")
            and browser_policy.needs_browser(item, isolated_enabled=isolated_enabled)
        ):
            item["resource_wait"] = "project_browser"
    enrich_detail_for_planning(
        conn,
        project_id,
        detail,
        project=project,
        state=state,
        flags=flags,
    )
    if project.status == ProjectStatus.TIMED_OUT:
        from cyber_agent.scenarios.investigation import findings as finding_store

        saved = conn.execute(finding_store._goal_findings(
            project_id, None, t.security_findings.c.id,
            t.investigation_finding_context.c.details_json,
        ).order_by(t.security_findings.c.id)).mappings()
        detail["deadline_summary"] = {
            "budget_seconds": state.get("deadline_budget_seconds"),
            "execution_seconds": project.execution_seconds,
            "findings": [{"id": f["id"],
                          "validation_level": (f["details_json"] or {}).get("validation_level")}
                         for f in saved],
            "unfinished_steps": [
                {"id": s["id"], "description": s["description"],
                 "checkpoint": (s.get("execution") or {}).get("checkpoint"),
                 "from_facts": s["from_facts"], "produced": s["produced"]}
                for s in detail["intents"] if not s["concluded_at"]
            ],
        }
        if "asset_intel" in project.capabilities:
            from cyber_agent.scenarios.investigation.assets import risk_coverage

            # A timed-out run is never a complete scan.
            detail["deadline_summary"]["risk_coverage"] = {
                **risk_coverage.counts(conn, project_id),
                "completeness": risk_coverage.completeness("timeout"),
            }
    return detail


def pending_triggers(
    conn,
    project_id,
    checkpoint_revision,
    *,
    limit=8,
    through_revision=None,
):
    """Read distinct changes since the Coordinator's last acknowledged revision,
    newest first by each change's latest event; origin heads a first run."""
    pending = select(planning_events.c.source_kind, planning_events.c.source_id).where(
        planning_events.c.project_id == project_id
    )
    if checkpoint_revision is not None:
        pending = pending.where(
            planning_events.c.frontier_revision > checkpoint_revision
        )
    if through_revision is not None:
        pending = pending.where(planning_events.c.frontier_revision <= through_revision)
    seen = {}
    for row in conn.execute(pending.order_by(planning_events.c.pk_id)):
        key = (row.source_kind, row.source_id)
        seen.pop(key, None)
        seen[key] = None
    ordered = [{"kind": kind, "id": identity} for kind, identity in reversed(seen)]
    if checkpoint_revision is None:
        origin = {"kind": "origin", "id": "origin"}
        ordered = [origin] + [item for item in ordered if item != origin]
    return ordered if limit is None else ordered[:limit]


def has_pending_trigger(conn, project_id, checkpoint_revision, kinds):
    """Whether any event of ``kinds`` arrived after the checkpoint, however
    many other events followed it."""
    query = select(planning_events.c.pk_id).where(
        planning_events.c.project_id == project_id,
        planning_events.c.source_kind.in_(sorted(kinds)),
    )
    if checkpoint_revision is not None:
        query = query.where(planning_events.c.frontier_revision > checkpoint_revision)
    return conn.execute(query.limit(1)).first() is not None


def open_goal_fingerprint(conn, project_id, goal_id):
    """Digest of the open-goal set Decide plans against: the active Goal and
    the ids of its open SubGoals. Steps are work, not goals, so they are out."""
    open_ids = conn.execute(
        select(subgoals.c.id).where(
            subgoals.c.project_id == project_id,
            subgoals.c.goal_id == goal_id,
            subgoals.c.status == "open",
        )
    ).scalars()
    members = "\n".join([goal_id, *sorted(open_ids)])
    return hashlib.sha256(members.encode()).hexdigest()


def record_goal_fingerprint(conn, project_id, goal_id):
    conn.execute(
        update(aggregate)
        .where(aggregate.c.project_id == project_id)
        .values(reason_goal_fingerprint=open_goal_fingerprint(conn, project_id, goal_id))
    )


def delete_project(conn, project_id):
    scope(conn, project_id, lock=True)
    from cyber_agent.scenarios.investigation.assets.service import delete_products

    delete_products(conn, project_id)

    for table in (
        investigation_digest_heads,
        investigation_digest_versions,
        investigation_tool_receipts,
            planning_events,
        subgoals,
        investigation_dast_entries,
        investigation_dast_identities,
        edges,
        intents,
        hints,
        facts,
        goals,
        aggregate,
    ):
        conn.execute(delete(table).where(table.c.project_id == project_id))
