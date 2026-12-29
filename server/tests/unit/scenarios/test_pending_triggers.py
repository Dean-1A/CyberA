from sqlalchemy import Column, Integer, MetaData, String, Table, create_engine, insert

from cyber_agent.scenarios.investigation import repository as repo


def test_pending_triggers_use_revision_scope_and_distinct_order(monkeypatch):
    metadata = MetaData()
    events = Table(
        "planning_events",
        metadata,
        Column("pk_id", Integer, primary_key=True),
        Column("project_id", String),
        Column("frontier_revision", Integer),
        Column("source_kind", String),
        Column("source_id", String),
    )
    monkeypatch.setattr(repo, "planning_events", events)
    engine = create_engine("sqlite://")
    metadata.create_all(engine)
    with engine.begin() as conn:
        for index, (project, kind, identity) in enumerate(
            [
                ("p1", "fact", "f1"),
                ("p1", "fact", "f1"),
                ("p2", "fact", "foreign"),
                ("p1", "hint", "h1"),
                ("p1", "step", "i1"),
            ],
            start=1,
        ):
            conn.execute(
                insert(events).values(
                    pk_id=index,
                    project_id=project,
                    frontier_revision=index,
                    source_kind=kind,
                    source_id=identity,
                )
            )
        assert repo.pending_triggers(conn, "p1", None, limit=2) == [
            {"kind": "origin", "id": "origin"},
            {"kind": "step", "id": "i1"},
        ]
        assert repo.pending_triggers(conn, "p1", 2) == [
            {"kind": "step", "id": "i1"},
            {"kind": "hint", "id": "h1"},
        ]
        assert repo.pending_triggers(conn, "p1", 5) == []
    engine.dispose()


def test_newest_first_orders_by_latest_event_and_keeps_origin_head(monkeypatch):
    metadata = MetaData()
    events = Table(
        "planning_events",
        metadata,
        Column("pk_id", Integer, primary_key=True),
        Column("project_id", String),
        Column("frontier_revision", Integer),
        Column("source_kind", String),
        Column("source_id", String),
    )
    monkeypatch.setattr(repo, "planning_events", events)
    engine = create_engine("sqlite://")
    metadata.create_all(engine)
    with engine.begin() as conn:
        for index, (kind, identity) in enumerate(
            [("fact", "f1"), ("step", "i1"), ("fact", "f2"), ("fact", "f1")], start=1
        ):
            conn.execute(
                insert(events).values(
                    pk_id=index,
                    project_id="p1",
                    frontier_revision=index,
                    source_kind=kind,
                    source_id=identity,
                )
            )
        assert repo.pending_triggers(conn, "p1", None, limit=3) == [
            {"kind": "origin", "id": "origin"},
            {"kind": "fact", "id": "f1"},
            {"kind": "fact", "id": "f2"},
        ]
        assert repo.pending_triggers(conn, "p1", 0) == [
            {"kind": "fact", "id": "f1"},
            {"kind": "fact", "id": "f2"},
            {"kind": "step", "id": "i1"},
        ]
    engine.dispose()
