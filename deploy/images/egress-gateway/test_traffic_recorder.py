"""Traffic store layout and the recording addon, without a network."""

import json
import os
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

import traffic_store as store  # noqa: E402

PROJECT = "proj_" + "a" * 32


def item(n, *, req=b"", resp=b"", resp_type="text/html", path="/users/42/profile"):
    return store.Exchange(
        id=f"1700000000-{n:08x}", ts=1_700_000_000 + n, host="app.test", method="GET",
        url=f"https://app.test{path}?q=1", path=path, status=200,
        req_head=f"GET {path}?q=1 HTTP/1.1\nHost: app.test\n", req_body=req,
        req_type="application/json", resp_head="HTTP/1.1 200 OK\nContent-Type: text/html\n",
        resp_body=resp, resp_type=resp_type,
    )


def rows(root, sql, *args):
    with sqlite3.connect(root / PROJECT / "index.sqlite") as conn:
        return conn.execute(sql, args).fetchall()


def fts(root, term):
    return [r[0] for r in rows(root, "SELECT e.id FROM exchanges e WHERE e.rowid IN "
                               "(SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?)", f'"{term}"')]


def test_inline_and_blob_boundary(tmp_path):
    writer = store.TrafficStore(tmp_path)
    inline = b"a" * store.MAX_INLINE_BODY
    spilled = "密".encode() * (store.MAX_INLINE_BODY // 3 + 1)  # >256KiB, multi-byte text
    writer.write(PROJECT, [item(1, resp=inline), item(2, resp=spilled)])
    bodies = dict(rows(tmp_path, "SELECT id, resp_blob FROM exchange_bodies"))
    assert bodies["1700000000-00000001"] is None
    digest = bodies["1700000000-00000002"]
    blob = tmp_path / PROJECT / "blobs" / digest[:2] / digest
    assert blob.read_bytes() == spilled
    (preview,) = rows(tmp_path, "SELECT resp_body FROM exchange_bodies WHERE id=?",
                      "1700000000-00000002")[0]
    assert len(preview) <= store.BLOB_PREVIEW and preview.decode() == "密" * (len(preview) // 3)
    assert rows(tmp_path, "SELECT hash, exchange_id FROM blob_refs") == [
        (digest, "1700000000-00000002")]
    assert rows(tmp_path, "SELECT resp_len, url_template FROM exchanges ORDER BY id") == [
        (len(inline), "/users/{id}/profile"), (len(spilled), "/users/{id}/profile")]


def test_full_text_finds_chinese_substrings_and_skips_binary(tmp_path):
    writer = store.TrafficStore(tmp_path)
    writer.write(PROJECT, [
        item(1, resp="<p>内部测试账号 root:x:0</p>".encode()),
        item(2, resp=b"\x89PNG\r\n\x1a\n secret-in-image", resp_type="image/png"),
        item(3, resp=b"plain\x00binary secret-in-nul", resp_type=""),
        item(4, req=b'{"password":"P@ssw0rd"}'),
    ])
    assert fts(tmp_path, "部测试") == ["1700000000-00000001"]
    assert fts(tmp_path, "root:x:0") == ["1700000000-00000001"]
    assert fts(tmp_path, "secret-in") == []
    assert fts(tmp_path, "ssw0r") == ["1700000000-00000004"]
    (tag,) = rows(tmp_path, "SELECT resp_body FROM exchange_bodies WHERE id=?",
                  "1700000000-00000002")[0]
    assert tag.startswith(b"\x89PNG")  # Small binaries stay inline, unindexed.


def test_index_is_bounded_and_replays_are_ignored(tmp_path):
    writer = store.TrafficStore(tmp_path)
    tail = b"x" * store.MAX_INDEX_BODY + b"beyond-the-index"
    writer.write(PROJECT, [item(1, resp=tail)])
    writer.write(PROJECT, [item(1, resp=b"replayed")])
    assert fts(tmp_path, "beyond-the-index") == []
    assert rows(tmp_path, "SELECT count(*) FROM exchanges") == [(1,)]
    assert rows(tmp_path, "SELECT resp_blob IS NOT NULL FROM exchange_bodies") == [(1,)]


def test_deleted_project_directory_is_recreated_and_names_are_checked(tmp_path):
    import shutil

    writer = store.TrafficStore(tmp_path)
    writer.write(PROJECT, [item(1, resp=b"before")])
    shutil.rmtree(tmp_path / PROJECT)
    writer.write(PROJECT, [item(2, resp=b"after")])
    assert rows(tmp_path, "SELECT id FROM exchanges") == [("1700000000-00000002",)]
    with pytest.raises(ValueError):
        writer.write("../escape", [item(3)])


def test_utf8_preview_cut():
    assert store.truncate_utf8("ab密".encode(), 4) == b"ab"
    assert store.truncate_utf8(b"\xffabc", 3) == b"\xffab"


# ---- addon ---------------------------------------------------------------

mitmproxy = pytest.importorskip("mitmproxy")
import traffic_recorder as recorder  # noqa: E402
from mitmproxy.test import taddons, tflow  # noqa: E402


def control(root, mapping, hosts=(), bump=0):
    path = root / "_control.json"
    path.write_text(json.dumps({"ip_to_project": mapping, "ignore_hosts": list(hosts)}))
    stamp = path.stat().st_mtime_ns + bump * 1_000_000_000
    os.utime(path, ns=(stamp, stamp))


def flow(ip, path="/a", body=b"ok"):
    f = tflow.tflow(resp=True)
    f.client_conn.peername = (ip, 40000)
    f.request.path = path
    f.response.content = body
    return f


def drain(addon):
    addon.done()
    addon.thread = None


def test_addon_attributes_by_source_ip_and_ignores_llm_hosts(tmp_path):
    addon = recorder.TrafficRecorder()
    with taddons.context(addon) as tctx:
        control(tmp_path, {"172.30.247.5": PROJECT}, ["LLM.example.com", "10.0.0.9"])
        tctx.configure(addon, traffic_dir=str(tmp_path))
        assert tctx.options.ignore_hosts == [r"^10\.0\.0\.9:\d+$", r"^llm\.example\.com:\d+$"]
        addon.response(flow("172.30.247.5", "/mine"))
        addon.response(flow("172.30.247.99", "/stranger"))
        err = tflow.tflow(err=True)
        err.client_conn.peername = ("172.30.247.5", 1)
        addon.error(err)
        drain(addon)
    mine = rows(tmp_path, "SELECT status FROM exchanges ORDER BY status")
    assert mine == [(0,), (200,)]
    with sqlite3.connect(tmp_path / "_unattributed" / "index.sqlite") as conn:
        assert conn.execute("SELECT url FROM exchanges").fetchall() == [
            ("http://address:22/stranger",)]
    (head,) = rows(tmp_path, "SELECT req_head FROM exchange_bodies b JOIN exchanges e "
                   "ON e.id=b.id WHERE e.status=200")[0]
    assert head.startswith("GET /mine HTTP/1.1\n") and "header: qvalue" in head


def test_addon_keeps_the_last_mapping_when_the_file_breaks_or_disappears(tmp_path):
    addon = recorder.TrafficRecorder()
    with taddons.context(addon) as tctx:
        tctx.configure(addon, traffic_dir=str(tmp_path))  # No file yet: nothing mapped.
        assert addon.ip_to_project == {}
        control(tmp_path, {"172.30.247.5": PROJECT}, ["llm.test"])
        addon.reload()
        assert addon.ip_to_project == {"172.30.247.5": PROJECT}
        (tmp_path / "_control.json").write_text("{not json")
        addon.reload()
        assert addon.ip_to_project == {"172.30.247.5": PROJECT}
        (tmp_path / "_control.json").unlink()
        addon.reload()
        assert addon.ip_to_project == {"172.30.247.5": PROJECT}
        assert tctx.options.ignore_hosts == [r"^llm\.test:\d+$"]
        control(tmp_path, {"172.30.247.6": PROJECT}, [], bump=5)
        addon.reload()
        assert addon.ip_to_project == {"172.30.247.6": PROJECT}
        assert tctx.options.ignore_hosts == []
        drain(addon)
