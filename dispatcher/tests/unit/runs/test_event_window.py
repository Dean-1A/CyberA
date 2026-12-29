from datetime import UTC, datetime

import pytest
from sqlalchemy import insert

from agent_dispatcher.persistence.tables import agent_run_events
from agent_dispatcher.runs.event_window import (
    EventSearch,
    EventWindow,
    read_window,
    search_events,
)
from agent_dispatcher.runs.rows import DispatcherNotFound
from agent_dispatcher.runs.service import RunService


def test_snapshot_across_attempts_and_conclusion(database, config, run_spec):
    ids = ["execute-a", "conclude-b"]
    service = RunService(database, config)
    for rid in ids:
        service.create(
            run_spec.model_copy(update={"run_id": rid}), client_id="cyber-agent"
        )
    text = "证据😀\n" * 3500

    def append(conn, rid, attempt, seq):
        conn.execute(
            insert(agent_run_events).values(
                run_id=rid,
                attempt=attempt,
                seq=seq,
                kind="text",
                content=text,
                recorded_at=datetime.now(UTC),
            )
        )

    with database.transaction() as conn:
        for rid, attempt in [(ids[0], 1), (ids[0], 2), (ids[1], 1)]:
            append(conn, rid, attempt, 0)

        def page(**kw):
            return read_window(
                conn, config.namespace, "cyber-agent", EventWindow(run_ids=ids, **kw)
            )

        tail = page(limit=1)
        assert tail["events"][0]["run_id"] == ids[1]
        append(conn, ids[1], 1, 1)
        first = page(snapshot=tail["snapshot"], anchor=tail["older"], limit=20)
        assert [r["attempt"] for r in first["events"]] == [1, 2]
        assert (
            page(direction="newer", snapshot=tail["snapshot"], anchor=first["newer"])[
                "events"
            ]
            == tail["events"]
        )
        latest = page(limit=1)["events"][0]
        assert latest["id"] > tail["snapshot"]
        content = latest["content"]
        offset = latest["next_offset"]
        while offset is not None:
            fragment = page(event_id=latest["id"], offset=offset)
            content += fragment["content"]
            offset = fragment["next_offset"]
        assert content == text
        for namespace, client in [
            ("other", "cyber-agent"),
            (config.namespace, "other"),
        ]:
            with pytest.raises(DispatcherNotFound):
                read_window(
                    conn,
                    namespace,
                    client,
                    EventWindow(run_ids=ids, event_id=latest["id"]),
                )


def test_event_window_exclude_kinds_and_search(database, config, run_spec):
    ids = ["run-1", "run-2"]
    service = RunService(database, config)
    for rid in ids:
        service.create(
            run_spec.model_copy(update={"run_id": rid}), client_id="cyber-agent"
        )
    now = datetime.now(UTC)
    with database.transaction() as conn:
        conn.execute(
            insert(agent_run_events),
            [
                {
                    "run_id": "run-1",
                    "attempt": 1,
                    "seq": 0,
                    "kind": "think",
                    "tool_name": None,
                    "content": "secret_param_xyz hidden in thinking",
                    "recorded_at": now,
                },
                {
                    "run_id": "run-1",
                    "attempt": 1,
                    "seq": 1,
                    "kind": "tool_result",
                    "tool_name": "bash",
                    "content": ("A" * 200)
                    + "Error: unknown field X-Custom_100% header"
                    + ("B" * 200),
                    "recorded_at": now,
                },
                {
                    "run_id": "run-2",
                    "attempt": 1,
                    "seq": 0,
                    "kind": "tool_use",
                    "tool_name": "traffic_search",
                    "content": '{"host":"api.example.com"}',
                    "recorded_at": now,
                },
            ],
        )
        # exclude_kinds filters both page listing and direct event_id lookup
        page = read_window(
            conn,
            config.namespace,
            "cyber-agent",
            EventWindow(run_ids=ids, exclude_kinds=["think"]),
        )
        assert [e["kind"] for e in page["events"]] == ["tool_result", "tool_use"]
        all_events = read_window(
            conn, config.namespace, "cyber-agent", EventWindow(run_ids=ids)
        )["events"]
        think_id = next(e["id"] for e in all_events if e["kind"] == "think")
        with pytest.raises(DispatcherNotFound):
            read_window(
                conn,
                config.namespace,
                "cyber-agent",
                EventWindow(run_ids=ids, event_id=think_id, exclude_kinds=["think"]),
            )

        # search_events excludes think, escapes LIKE wildcards, and centers snippet
        res = search_events(
            conn,
            config.namespace,
            "cyber-agent",
            EventSearch(run_ids=ids, query="secret_param_xyz", exclude_kinds=["think"]),
        )
        assert res["matches"] == []

        res = search_events(
            conn,
            config.namespace,
            "cyber-agent",
            EventSearch(run_ids=ids, query="x-custom_100%", exclude_kinds=["think"]),
        )
        assert len(res["matches"]) == 1
        match = res["matches"][0]
        assert match["run_id"] == "run-1"
        assert "X-Custom_100%" in match["snippet"]
        assert match["snippet"].startswith("…") and match["snippet"].endswith("…")

        # literal % does not act as wildcard matching unrelated rows
        no_wild = search_events(
            conn,
            config.namespace,
            "cyber-agent",
            EventSearch(run_ids=ids, query="%%", exclude_kinds=["think"]),
        )
        assert no_wild["matches"] == []

        # tool_name matches too
        tool_hit = search_events(
            conn,
            config.namespace,
            "cyber-agent",
            EventSearch(run_ids=ids, query="traffic_search", exclude_kinds=["think"]),
        )
        assert [m["run_id"] for m in tool_hit["matches"]] == ["run-2"]

        # namespace / client isolation
        isolated = search_events(
            conn,
            "other-ns",
            "cyber-agent",
            EventSearch(run_ids=ids, query="traffic_search"),
        )
        assert isolated["matches"] == []
