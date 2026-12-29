"""Project Facts preserve task evidence; report snapshots redact copies only."""

import json
from unittest.mock import Mock

from sqlalchemy import Column, Integer, MetaData, Table, create_engine

from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation.assets import service as assets
from cyber_agent.scenarios.investigation.fgs.pages import node_slice
from cyber_agent.scenarios.investigation.prompting import load_prompt, tool_description

EVIDENCE = (
    "Source: material/application.yml\n"
    "api_key: synthetic-task-key\n"
    'secret: "synthetic-task-secret"\n'
    "Authorization: Bearer synthetic-response-token\n"
    "Cookie: sample=synthetic-task-cookie\n"
    'Observed response: {"account_id": "tenant-fixture-42"}'
)


def test_fact_round_trip_preserves_exact_task_evidence(monkeypatch):
    metadata = MetaData()
    columns = []
    for column in repo.facts.c:
        kind = Integer() if column.name == "pk_id" else column.type.as_generic()
        if hasattr(kind, "collation"):
            kind.collation = None
        columns.append(
            Column(column.name, kind, primary_key=column.primary_key, nullable=True)
        )
    Table(repo.facts.name, metadata, *columns)
    engine = create_engine("sqlite://")
    metadata.create_all(engine)
    monkeypatch.setattr(repo, "next_id", lambda *args: "f001")
    monkeypatch.setattr(repo, "advance_frontier", Mock())
    monkeypatch.setattr(assets, "link_fact", Mock())
    monkeypatch.setattr(assets, "fact_refs", lambda *args: {})
    try:
        with engine.begin() as conn:
            saved = repo.create_fact(
                conn,
                "project-fixture",
                {"claim": "Task evidence retained", "evidence": EVIDENCE},
            )
            persisted = repo.public_row(
                repo.record(conn, repo.facts, "project-fixture", saved["id"])
            )
        assert saved["evidence"] == EVIDENCE
        assert persisted["evidence"] == EVIDENCE
        detail = {
            "origin": {"id": "origin", "description": "Fixture"},
            "goals": [{"id": "g001", "seed_facts": ["f001"]}],
            "subgoals": [],
            "intents": [],
            "facts": [persisted],
        }
        offset, pieces = 0, []
        while True:
            page = node_slice(detail, "g001", "fact", "f001", offset=offset, limit=64)
            pieces.append(page["content"])
            if page["next_offset"] is None:
                break
            offset = page["next_offset"]
        assert json.loads("".join(pieces))["evidence"] == EVIDENCE
        assert persisted["evidence"] == EVIDENCE
    finally:
        engine.dispose()


def test_prompt_separates_internal_evidence_from_managed_login_credentials():
    platform = load_prompt("platform.md", "cyber_agent.scenarios.investigation")
    assert "不做展示性脱敏" in platform
    assert "平台托管的浏览器登录凭据仅通过已暴露的登录接管能力使用" in platform
    description = tool_description("record_fact")
    assert "不替换为脱敏占位符" in description
    assert "平台托管的登录凭据" in description
