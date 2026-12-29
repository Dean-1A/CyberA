"""Explicit ownership predicates; Key quotas remain global across namespaces."""

from sqlalchemy import select

from agent_dispatcher.persistence.tables import agent_runs


def run_scope(namespace: str, run_id_column):
    return run_id_column.in_(
        select(agent_runs.c.id).where(agent_runs.c.namespace == namespace)
    )
