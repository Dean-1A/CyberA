"""Project-scoped approval proxy for the web UI."""

import httpx
from dispatcher_contracts import ApprovalDecisionRequest, ApprovalStatus

from cyber_agent.core.errors import (
    DependencyFailure,
    DependencyUnavailable,
    StateConflict,
)
from cyber_agent.core.projects.models import ProjectStatus
from cyber_agent.core.projects.repository import get_project
from cyber_agent.core.runs.repository import list_runs


def _project_approval_runs(container, project_id: str, *, deciding: bool = False):
    with container.database.connection() as conn:
        project = get_project(conn, project_id)
        project.require_capability("approvals")
        if deciding and project.status is not ProjectStatus.ACTIVE:
            raise StateConflict("project is not active")
        run_ids = {
            run.run_id
            for run in list_runs(conn, project_id)
            if run.spec.approval_profile
        }
    if not container.coordinator:
        raise DependencyUnavailable("Dispatcher is not configured")
    return run_ids


def project_approvals(container, project_id: str, *, deciding: bool = False):
    run_ids = _project_approval_runs(container, project_id, deciding=deciding)
    if not run_ids:
        return []
    return [
        approval
        for approval in container.coordinator.client.pending_approvals()
        if approval.run_id in run_ids
    ]


def project_approval_history(
    container, project_id, *, status="all", offset=0, limit=20
):
    run_ids = _project_approval_runs(container, project_id)
    if not run_ids:
        return {"items": [], "has_more": False}
    rows = container.coordinator.client.approval_history(
        sorted(run_ids),
        status=status,
        offset=offset,
        limit=limit + 1,
    )
    # Keep the project boundary explicit even if the upstream endpoint changes.
    if any(row["run_id"] not in run_ids for row in rows):
        raise DependencyFailure("Dispatcher returned approvals outside this project")
    return {"items": rows[:limit], "has_more": len(rows) > limit}


def submit_decision(client, approval_id, decision: ApprovalDecisionRequest):
    try:
        result = client.decide_approval(approval_id, decision)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code in {404, 409}:
            raise StateConflict("approval changed; refresh the list") from None
        raise DependencyFailure(
            f"Dispatcher approval decision failed (HTTP {exc.response.status_code})"
        ) from None
    allowed = (
        {ApprovalStatus.APPROVED, ApprovalStatus.CONSUMED}
        if decision.approved
        else {ApprovalStatus.DENIED}
    )
    if result.status not in allowed:
        raise StateConflict("approval changed; refresh the list")
    return result


def decide_for_project(container, project_id, approval_id, decision):
    pending = project_approvals(container, project_id, deciding=True)
    if not any(item.id == approval_id for item in pending):
        raise StateConflict(
            "approval is no longer pending in this project; refresh the list"
        )
    return submit_decision(container.coordinator.client, approval_id, decision)
