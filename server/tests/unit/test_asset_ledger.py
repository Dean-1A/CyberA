"""Global ledger HTTP contract using only disposable, in-memory SQL tables."""

from contextlib import nullcontext
from datetime import datetime
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Column, Integer, MetaData, Table, create_engine, event, insert

from cyber_agent.api.dependencies import services
from cyber_agent.api.routes.asset_ledger import router
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.scope import reading_namespace

FIRST = datetime(2026, 1, 1)
LAST = datetime(2026, 1, 5)


@pytest.fixture
def store():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False})
    metadata = MetaData()
    for source in (
        t.projects,
        t.investigation_assets,
        t.investigation_project_assets,
        t.investigation_facts,
        t.investigation_fact_assets,
        t.investigation_asset_relations,
    ):
        columns = []
        for column in source.c:
            kind = Integer() if column.name == "pk_id" else column.type.as_generic()
            if hasattr(kind, "collation"):
                kind.collation = None
            columns.append(
                Column(column.name, kind, primary_key=column.primary_key, nullable=True)
            )
        Table(source.name, metadata, *columns)
    metadata.create_all(engine)
    try:
        with engine.begin() as conn:
            app = FastAPI()
            app.include_router(router)
            app.dependency_overrides[services] = lambda: SimpleNamespace(
                database=SimpleNamespace(connection=lambda: nullcontext(conn))
            )
            with TestClient(app) as client:
                yield SimpleNamespace(conn=conn, client=client)
    finally:
        engine.dispose()


def add_project(store, project_id, *, namespace="default", project_type="dast"):
    store.conn.execute(
        insert(t.projects).values(
            id=project_id,
            namespace=namespace,
            title=f"Title {project_id}",
            project_type=project_type,
        )
    )


def add_asset(
    store,
    asset_id="a",
    *,
    kind="endpoint",
    identity=None,
    label="GET /path",
    namespace="default",
    realm="shared-realm",
):
    store.conn.execute(
        insert(t.investigation_assets).values(
            id=asset_id,
            namespace=namespace,
            realm_id=realm,
            kind=kind,
            identity_json=identity,
            label=label,
            created_at=datetime(2025, 1, 1),
        )
    )


def add_member(
    store,
    project_id="p",
    asset_id="a",
    *,
    host_asset_id=None,
    first=FIRST,
    last=LAST,
):
    store.conn.execute(
        insert(t.investigation_project_assets).values(
            project_id=project_id,
            asset_id=asset_id,
            host_asset_id=host_asset_id,
            scope_status="unknown",
            first_seen_at=first,
            last_seen_at=last,
        )
    )


def add_fact(store, project_id, fact_id, asset_id, *, withdrawn=False):
    store.conn.execute(
        insert(t.investigation_facts).values(
            project_id=project_id,
            id=fact_id,
            claim="Recorded evidence, not a verification verdict",
            withdrawn_at=LAST if withdrawn else None,
        )
    )
    store.conn.execute(
        insert(t.investigation_fact_assets).values(
            project_id=project_id, fact_id=fact_id, asset_id=asset_id
        )
    )


def add_relation(store, project_id, src, dst, kind="HAS_ENDPOINT"):
    store.conn.execute(
        insert(t.investigation_asset_relations).values(
            id=f"r-{src}-{dst}-{kind}-{project_id}"[:64],
            project_id=project_id,
            src_asset_id=src,
            dst_asset_id=dst,
            kind=kind,
            basis="identity_v1",
        )
    )


def fetch(store):
    response = store.client.get("/api/asset-ledger")
    assert response.status_code == 200, response.text
    return response.json()


def test_empty_ledger_and_http_reads_do_not_write(store):
    statements = []

    def record(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    event.listen(store.conn, "before_cursor_execute", record)
    try:
        assert fetch(store) == {
        "total": 0,
        "by_kind": {},
        "tested_any": 0,
        "items": [],
        "relations": [],
    }
        assert store.client.post("/api/asset-ledger", json={}).status_code == 405
    finally:
        event.remove(store.conn, "before_cursor_execute", record)
    assert statements and all(
        sql.lstrip().upper().startswith("SELECT") for sql in statements
    )


def test_same_asset_merges_projects_metadata_identity_and_member_times(store):
    identity = {
        "origin": {"scheme": "https", "host": "API.Example.Test.", "port": 443},
        "method": "GET",
        "path": "/orders",
        "route_kind": "observed",
    }
    add_project(store, "p1", project_type="src_validation")
    add_project(store, "p2")
    add_asset(store, identity=identity)
    add_member(store, "p1", first=datetime(2026, 1, 3))
    add_member(store, "p2", last=datetime(2026, 1, 4))
    add_fact(store, "p1", "f1", "a")
    add_fact(store, "p1", "f2", "a")
    add_fact(store, "p2", "f1", "a")

    body = fetch(store)
    assert body["total"] == 1
    assert body["by_kind"] == {"endpoint": 1}
    assert body["tested_any"] == 1
    item = body["items"][0]
    assert {key: value for key, value in item.items() if key != "projects"} == {
        "id": "a",
        "kind": "endpoint",
        "label": "GET /path",
        "identity": identity,
        "realm_id": "shared-realm",
        "host": "api.example.test",
        "first_seen_at": FIRST.isoformat(),
        "last_seen_at": LAST.isoformat(),
        "tested_projects": 2,
    }
    assert sorted(item["projects"], key=lambda row: row["project_id"]) == [
        {
            "project_id": "p1",
            "project_title": "Title p1",
            "project_type": "src_validation",
            "scope_status": "unknown",
            "tested": True,
            "facts": 2,
        },
        {
            "project_id": "p2",
            "project_title": "Title p2",
            "project_type": "dast",
            "scope_status": "unknown",
            "tested": True,
            "facts": 1,
        },
    ]


def test_members_without_parent_projects_are_retained(store):
    add_asset(store)
    add_member(store)
    add_fact(store, "p", "f", "a")
    item = fetch(store)["items"][0]
    assert item["projects"] == [
        {
            "project_id": "p",
            "project_title": None,
            "project_type": None,
            "scope_status": "unknown",
            "tested": True,
            "facts": 1,
        }
    ]


@pytest.mark.parametrize(
    "identity",
    [
        None,
        {},
        [],
        7,
        "GET https://label.example.test/path",
        {"method": "GET", "path": "/path/host.example.test"},
        {"host": "not-an-endpoint-origin.test"},
        {"origin": "https://origin.example.test"},
        {"origin": []},
        {"origin": {"host": None}},
        {"origin": {"host": ["api.example.test"]}},
        {"origin": {"host": 123}},
        {"origin": {"host": "GET /path"}},
        {"origin": {"host": "/path/host.example.test"}},
        {"origin": {"host": "api.example.test/path"}},
        {"origin": {"host": "https://api.example.test"}},
        {"origin": {"host": "api.example.test:443"}},
        {"origin": {"host": "user@api.example.test"}},
        {"origin": {"host": "bad_host.example.test"}},
        {"origin": {"host": "999.999.999.999"}},
    ],
)
def test_invalid_endpoint_identity_never_guesses_host_from_label_or_path(
    store, identity
):
    add_asset(store, identity=identity, label="GET https://label.example.test/path")
    add_member(store)
    item = fetch(store)["items"][0]
    assert item["identity"] == identity
    assert item["host"] is None


@pytest.mark.parametrize(
    "kind, identity, expected",
    [
        ("domain", {"host": "API.Example.Test."}, "api.example.test"),
        ("ip", {"host": "2001:0db8::1"}, "2001:db8::1"),
        ("service", {"host": "192.0.2.1", "port": 443}, "192.0.2.1"),
        (
            "web_origin",
            {"host": "api.example.test", "scheme": "https"},
            "api.example.test",
        ),
        ("domain", {"host": "192.0.2.1"}, None),
        ("ip", {"host": "api.example.test"}, None),
        ("domain", {"host": "/path"}, None),
        ("unknown", {"host": "api.example.test"}, None),
    ],
)
def test_hosts_come_from_valid_structured_host_fields(store, kind, identity, expected):
    add_asset(store, kind=kind, identity=identity)
    add_member(store)
    assert fetch(store)["items"][0]["host"] == expected


@pytest.mark.parametrize(
    "kind, identity, namespace, realm, expected",
    [
        (
            "domain",
            {"host": "Host.Example.Test."},
            "default",
            "shared-realm",
            "host.example.test",
        ),
        ("ip", {"host": "192.0.2.1"}, "default", "shared-realm", "192.0.2.1"),
        ("domain", {"host": "GET /path"}, "default", "shared-realm", None),
        ("domain", {"host": "192.0.2.1"}, "default", "shared-realm", None),
        ("domain", None, "default", "shared-realm", None),
        ("service", {"host": "host.example.test"}, "default", "shared-realm", None),
        ("domain", {"host": "foreign.test"}, "foreign", "shared-realm", None),
        ("domain", {"host": "other-realm.test"}, "default", "other-realm", None),
        (None, None, "default", "shared-realm", None),
    ],
)
def test_host_reference_requires_a_valid_host_in_the_same_namespace_and_realm(
    store, kind, identity, namespace, realm, expected
):
    if kind is not None:
        add_asset(
            store,
            "host",
            kind=kind,
            identity=identity,
            namespace=namespace,
            realm=realm,
        )
    add_asset(store, identity={"method": "GET", "path": "/path"})
    add_member(store, host_asset_id="host")
    body = fetch(store)
    assert body["total"] == 1  # Referenced host has no project membership of its own.
    assert body["items"][0]["host"] == expected


def test_conflicting_host_references_are_not_arbitrarily_grouped(store):
    add_asset(store)
    for index in (1, 2):
        add_asset(
            store, f"host{index}", kind="domain", identity={"host": f"host{index}.test"}
        )
        add_member(store, f"p{index}", host_asset_id=f"host{index}")
    assert fetch(store)["items"][0]["host"] is None


def test_only_existing_nonwithdrawn_facts_in_the_same_project_count(store):
    for asset_id in ("active", "withdrawn", "dangling"):
        add_asset(store, asset_id)
        add_member(store, asset_id=asset_id)
    add_fact(store, "p", "live", "active")
    add_fact(store, "p", "retired", "withdrawn", withdrawn=True)
    add_fact(store, "other", "retired", "withdrawn")
    store.conn.execute(
        insert(t.investigation_fact_assets),
        [
            {"project_id": "p", "fact_id": "retired", "asset_id": "active"},
            {"project_id": "p", "fact_id": "missing", "asset_id": "dangling"},
        ],
    )
    body = fetch(store)
    items = {item["id"]: item for item in body["items"]}
    assert body["tested_any"] == 1
    for asset_id, expected in (("active", 1), ("withdrawn", 0), ("dangling", 0)):
        assert items[asset_id]["tested_projects"] == expected
        assert items[asset_id]["projects"][0]["facts"] == expected
        assert items[asset_id]["projects"][0]["tested"] is bool(expected)


@pytest.mark.parametrize("read_override", [False, True])
def test_namespace_filters_assets_members_hosts_facts_and_member_times(
    store, read_override
):
    store.conn.info["cyber_agent_namespace"] = "foreign" if read_override else "local"
    add_project(store, "local", namespace="local")
    add_project(store, "FOREIGN", namespace="foreign")
    add_asset(store, "local", namespace="local")
    add_member(store, "local", "local", host_asset_id="FOREIGN-HOST")
    add_member(
        store, "FOREIGN", "local", first=datetime(2020, 1, 1), last=datetime(2030, 1, 1)
    )
    add_fact(store, "FOREIGN", "secret", "local")
    add_asset(
        store,
        "FOREIGN-HOST",
        kind="domain",
        identity={"host": "secret.test"},
        namespace="foreign",
    )
    add_asset(store, "FOREIGN-ASSET", namespace="foreign")
    add_member(store, "local", "FOREIGN-ASSET")
    add_asset(store, "FOREIGN-ONLY-MEMBERSHIP", namespace="local")
    add_member(store, "FOREIGN", "FOREIGN-ONLY-MEMBERSHIP")
    add_asset(store, "orphan", namespace="local")
    add_member(store, "missing-parent", "orphan")

    with reading_namespace("local") if read_override else nullcontext():
        body = fetch(store)
    assert body["total"] == 2 and body["tested_any"] == 0
    assert body["by_kind"] == {"endpoint": 2}
    assert "FOREIGN" not in str(body) and "secret.test" not in str(body)
    items = {item["id"]: item for item in body["items"]}
    assert set(items) == {"local", "orphan"}
    item = items["local"]
    assert item["first_seen_at"] == FIRST.isoformat()
    assert item["last_seen_at"] == LAST.isoformat()
    assert item["host"] is None
    assert item["projects"][0]["project_title"] == "Title local"
    assert item["projects"][0]["facts"] == 0
    assert items["orphan"]["projects"][0]["project_title"] is None


def test_relations_dedupe_across_projects_and_stay_namespace_scoped(store):
    add_project(store, "p1")
    add_project(store, "p2")
    add_project(store, "other", namespace="other-ns")
    for asset in ("domain-a", "service-a", "endpoint-a"):
        add_asset(store, asset, kind="domain", identity={"host": "a.test"})
    # 只存在于另一个 namespace 的资产，其边不可见。
    add_asset(store, "foreign", kind="domain", identity={"host": "x.test"}, namespace="other-ns")
    # Both projects recorded the same topology edge; one is outside the namespace.
    add_relation(store, "p1", "domain-a", "service-a", "EXPOSES")
    add_relation(store, "p2", "domain-a", "service-a", "EXPOSES")
    add_relation(store, "p1", "domain-a", "endpoint-a", "HAS_ENDPOINT")
    add_relation(store, "other", "domain-a", "foreign", "RESOLVES_TO")
    data = fetch(store)
    assert data["relations"] == [
        {"src": "domain-a", "dst": "endpoint-a", "kind": "HAS_ENDPOINT"},
        {"src": "domain-a", "dst": "service-a", "kind": "EXPOSES"},
    ]
