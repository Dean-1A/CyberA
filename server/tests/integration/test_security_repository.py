
import pytest
from pydantic import ValidationError
from sqlalchemy import delete, insert

from cyber_agent.core.projects.models import (
    CAPABILITIES,
    ProjectCapabilityUnavailable,
    ProjectType,
    new_project_id,
)
from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.tables import projects
from cyber_agent.security.repository import (
    SecurityNotFound,
    SecurityRepository,
)


@pytest.fixture
def product_projects(core_database):
    ids = [new_project_id() for _ in range(3)]
    now = utc_now()
    with core_database.transaction() as conn:
        for index, project_id in enumerate(ids):
            conn.execute(
                insert(projects).values(
                    id=project_id,
                    project_type="dast",
                    title="product test",
                    status="active",
                    created_at=now,
                    updated_at=now,
                )
            )
    yield core_database, ids
    with core_database.transaction() as conn:
        repo = SecurityRepository()
        for project_id in ids:
            repo.delete_project(conn, project_id)
        conn.execute(delete(projects).where(projects.c.id.in_(ids)))


def test_shared_repository_keeps_findings_project_scoped_and_never_returns_report_in_list(
    product_projects, monkeypatch
):
    db, (project, other, plain) = product_projects
    repo = SecurityRepository()
    data = dict(
        finding_key="key",
        title="risk",
        threat_class="auth",
        severity="high",
        poe_level=3,
        verification_status="verified",
        report="evidence" * 15000,
    )
    with db.transaction() as conn:
        found = repo.put_finding(conn, project, data)
        assert repo.get_finding(conn, project, found.id).report == data["report"]
        with pytest.raises(SecurityNotFound):
            repo.get_finding(conn, other, found.id)
        updated = repo.put_finding(conn, project, {**data, "report": "changed"})
        assert updated.id == found.id
        assert repo.get_finding(conn, project, found.id).report == "changed"
        with pytest.raises(ValidationError):
            repo.put_finding(conn, project, {**data, "status": "sealed"})
        # Every current scene has findings; drop it from DAST to exercise the guard.
        monkeypatch.setitem(
            CAPABILITIES,
            ProjectType.DAST,
            tuple(c for c in CAPABILITIES[ProjectType.DAST] if c != "findings"),
        )
        with pytest.raises(ProjectCapabilityUnavailable):
            repo.get_finding(conn, plain, found.id)
