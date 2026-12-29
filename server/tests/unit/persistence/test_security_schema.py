from sqlalchemy.dialects.mysql import JSON, LONGTEXT

from cyber_agent.persistence.tables import metadata, render_schema


def test_shared_findings_and_artifacts_survive_sast_retirement():
    assert {"security_findings"} <= metadata.tables.keys()
    assert not any(name.startswith("sast_") for name in metadata.tables)
    assert "security_interfaces" not in metadata.tables
    assert isinstance(metadata.tables["security_findings"].c.report.type, LONGTEXT)
    assert isinstance(metadata.tables["investigation_facts"].c.artifacts_json.type, JSON)
    for table in metadata.tables.values():
        assert not table.foreign_keys
        assert all(c.comment for c in table.c)
    sql = render_schema()
    assert "FOREIGN KEY" not in sql and "CHECK (" not in sql
