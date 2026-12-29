"""Explicit shared product queries; callers own the surrounding transaction."""

from sqlalchemy import delete, insert, select, update

from cyber_agent.core.projects.repository import get_project
from cyber_agent.persistence.database import row_model, utc_now
from cyber_agent.persistence.tables import security_findings as findings
from cyber_agent.security.models import Finding, FindingInput

FINDING_SUMMARY_COLUMNS = tuple(c for c in findings.c if c.name != "report")


class SecurityConflict(ValueError):
    code = "security_conflict"


class SecurityNotFound(LookupError):
    code = "security_not_found"


def require_product(conn, project_id, capability, *, lock=False):
    project = get_project(conn, project_id, lock=lock)
    project.require_capability(capability)
    return project


class SecurityRepository:
    def get_finding(self, conn, project_id, record_id):
        require_product(conn, project_id, "findings")
        row = (
            conn.execute(
                select(findings).where(
                    findings.c.project_id == project_id,
                    findings.c.id == record_id,
                )
            )
            .mappings()
            .one_or_none()
        )
        if row is None:
            raise SecurityNotFound("Finding does not belong to this Project")
        return row_model(Finding, row)

    def put_finding(self, conn, project_id, value):
        require_product(conn, project_id, "findings", lock=True)
        parsed = FindingInput.model_validate(value)
        row = (
            conn.execute(
                select(findings).where(
                    findings.c.project_id == project_id,
                    findings.c.finding_key == parsed.finding_key,
                )
            )
            .mappings()
            .one_or_none()
        )
        data = parsed.model_dump()
        data["cwe_ids_json"] = data.pop("cwe_ids")
        now = utc_now()
        data["updated_at"] = now
        if row is None:
            record_id = conn.execute(
                insert(findings).values(
                    **data,
                    project_id=project_id,
                    created_at=now,
                )
            ).inserted_primary_key[0]
        else:
            record_id = row["id"]
            conn.execute(
                update(findings).where(findings.c.id == record_id).values(**data)
            )
        return self.get_finding(conn, project_id, record_id)

    def delete_project(self, conn, project_id):
        get_project(conn, project_id, lock=True)
        conn.execute(delete(findings).where(findings.c.project_id == project_id))
