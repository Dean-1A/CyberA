"""Read-only authorship projection for investigation rows predating author columns.

Current rows already carry their authors. Historical Step rows may recover them
from exact persisted add_steps receipts; neither stored rows nor frozen Runs change.
"""

from sqlalchemy import select

from cyber_agent.persistence.tables import investigation_tool_receipts


def with_historical_authors(conn, project_id, intent_rows):
    projected = [dict(row) for row in intent_rows]
    missing = [row for row in projected if row.get("created_by_run_id") is None]
    if missing:
        receipts = conn.execute(
            select(
                investigation_tool_receipts.c.run_id,
                investigation_tool_receipts.c.value_json,
            )
            .where(
                investigation_tool_receipts.c.project_id == project_id,
                investigation_tool_receipts.c.tool_name == "add_steps",
            )
            .order_by(investigation_tool_receipts.c.pk_id)
        ).mappings()
        authors = {}
        for receipt in receipts:
            for step in receipt["value_json"].get("steps", []):
                authors.setdefault(step["id"], receipt["run_id"])
        for row in missing:
            row["created_by_run_id"] = authors.get(row["id"])
    return projected
