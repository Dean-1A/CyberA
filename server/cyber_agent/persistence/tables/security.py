"""Security table declarations sharing one metadata instance."""

from sqlalchemy import Column, Index
from sqlalchemy.dialects.mysql import TINYINT, VARCHAR

from ._shared import (
    identifier,
    json_column,
    pk,
    string,
    table,
    text_column,
    timestamp,
    unique,
)

security_findings = table(
    "security_findings",
    pk("id"),
    identifier("project_id"),
    string("finding_key", 512),
    string("title", 300),
    string("threat_class", 128),
    identifier("severity", 16),
    Column("poe_level", TINYINT(unsigned=True), nullable=False, server_default="0"),
    Column(
        "verification_status",
        VARCHAR(16, charset="ascii", collation="ascii_bin"),
        nullable=False,
        server_default="not_assessed",
    ),
    json_column("cwe_ids_json"),
    text_column("risk_summary", nullable=True),
    text_column("report", long=True),
    timestamp("created_at"),
    timestamp("updated_at"),
    unique("uk_security_findings_key", "project_id", "finding_key"),
    comment="Project-scoped security report",
)

Index(
    "idx_security_findings_list",
    security_findings.c.project_id,
    security_findings.c.severity,
    security_findings.c.id,
)
