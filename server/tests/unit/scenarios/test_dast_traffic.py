"""DAST traffic tools read real stores written by the gateway's own writer."""

import importlib.util
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from cyber_agent.scenarios.investigation import repository as repo
from cyber_agent.scenarios.investigation import traffic
from cyber_agent.scenarios.investigation.dast.adapter import DastBinding
from cyber_agent.scenarios.investigation.live_tools import tool_specs

ROOT = Path(__file__).resolve().parents[3]
A = "proj_" + "a" * 32
B = "proj_" + "b" * 32


@pytest.mark.parametrize("kind", ["decide", "execute", "execute_conclude"])
@pytest.mark.parametrize("browser_access", ["none", "project"])
def test_recorded_dast_tools_fit_run_spec(monkeypatch, kind, browser_access):
    from dispatcher_contracts import AgentRunSpecV1

    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", "/traffic-data")
    tools = tool_specs(kind, DastBinding(), browser_access=browser_access)
    spec = AgentRunSpecV1.create(
        run_id=f"{A}/g001/{kind}/initial",
        correlation={"project_id": A, "scenario": "dast", "task_kind": kind},
        worker_profile="pi-browser",
        llm_model_id="test-model",
        runtime={
            "kind": "docker",
            "profile": "dast-project-browser",
            "environment_key": f"cyber-agent/{A}",
        },
        prompt={"text": "Investigate the authorized entry."},
        result_tools=[{
            "name": "complete_stage",
            "description": "Complete the current investigation stage.",
            "input_schema": {"type": "object"},
        }],
        live_tools=tools,
    )
    restored = AgentRunSpecV1.model_validate(spec.model_dump(mode="json"))
    assert {tool.name for tool in restored.live_tools} == {tool["name"] for tool in tools}
    assert {"traffic_search", "traffic_get", "traffic_blob", "traffic_messages"} <= {
        tool.name for tool in restored.live_tools
    }


def gateway_store():
    path = ROOT.parent / "deploy/images/egress-gateway/traffic_store.py"
    spec = importlib.util.spec_from_file_location("gateway_traffic_store", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


store = gateway_store()


def exchange(n, url, *, method="GET", status=200, req=b"", resp=b"", resp_type="text/html"):
    host = url.split("://", 1)[1].split("/", 1)[0].split(":")[0]
    path = "/" + url.split("://", 1)[1].split("/", 1)[1].split("?")[0] if "/" in url.split("://", 1)[1] else "/"
    return store.Exchange(
        id=f"17000000{n:02d}-{n:08x}", ts=1_700_000_000 + n, host=host, method=method,
        url=url, path=path, status=status,
        req_head=f"{method} {path} HTTP/1.1\nHost: {host}\nContent-Type: application/json\n",
        req_body=req, req_type="application/json",
        resp_head=f"HTTP/1.1 {status} OK\nContent-Type: {resp_type}\n",
        resp_body=resp, resp_type=resp_type,
    )


def eid(n):
    return f"17000000{n:02d}-{n:08x}"


@pytest.fixture
def recorded(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))
    writer = store.TrafficStore(tmp_path)
    big = ("内部测试账号 " + "x" * 300_000 + " tail-marker").encode()
    writer.write(A, [
        exchange(1, "https://app.test/login", method="POST", req=b'{"user":"alice","password":"P@ssw0rd"}',
                 resp=b"<p>welcome alice</p>"),
        exchange(2, "https://app.test/api/users/7?x=1", resp=b'{"id":7,"role":"admin"}',
                 resp_type="application/json"),
        exchange(3, "https://app.test:8443/admin", status=403, resp=b"denied"),
        exchange(4, "http://app.test/backup.sql", resp=big, resp_type="text/plain"),
        exchange(5, "https://app.test/logo.png", resp=b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 4,
                 resp_type="image/png"),
        exchange(6, "https://other.test/", resp=b"other host"),
    ])
    writer.write(B, [exchange(7, "https://app.test/b-only", resp=b"project b")])
    writer.close()
    return tmp_path


def search(project=A, **kwargs):
    return traffic.search(project, traffic.TrafficSearch(**kwargs))


def ids(result):
    return [row["id"] for row in result["results"]]


def test_search_filters_by_host_port_url_and_body(recorded):
    assert ids(search(host="app.test", limit=10)) == [eid(5), eid(4), eid(3), eid(2), eid(1)]
    assert ids(search(host="https://APP.test:8443/anything")) == [eid(3)]
    assert ids(search(host="app.test:443", limit=10)) == [eid(5), eid(2), eid(1)]
    assert ids(search(host="app.test:80")) == [eid(4)]
    assert ids(search(host="app.test", url_contains="/api/")) == [eid(2)]
    assert ids(search(host="app.test", url_contains="100%")) == []
    assert ids(search(host="app.test", body_contains="ssw0r")) == [eid(1)]
    assert ids(search(host="app.test", body_contains="部测试账")) == [eid(4)]
    assert ids(search(host="app.test", body_contains="tail-marker")) == [eid(4)]  # Spilled body.
    assert search(host="app.test", body_contains="nothing-like-this") == {
        "results": [], "message": "没有匹配的流量。"}
    assert search(host="app.test")["results"][0] == {
        "id": eid(5), "method": "GET", "url": "https://app.test/logo.png", "status": 200,
        "resp_len": 8 + 1024}


def test_search_pages_and_isolates_projects(recorded):
    pages = [ids(search(host="app.test", page=n, limit=2)) for n in range(3)]
    assert pages == [[eid(5), eid(4)], [eid(3), eid(2)], [eid(1)]]
    assert ids(search(host="app.test", url_contains="b-only")) == []
    assert ids(search(B, host="app.test")) == [eid(7)]
    with pytest.raises(repo.SolvingConflict):
        traffic.get(B, eid(1))
    assert search("proj_" + "c" * 32, host="app.test") == {
        "results": [], "message": "本项目尚无录制流量。"}


def test_search_arguments_are_bounded():
    with pytest.raises(ValueError):
        traffic.TrafficSearch(host="app.test", limit=11)
    with pytest.raises(ValueError):
        traffic.TrafficSearch(host="app.test", body_contains="ab")
    with pytest.raises(repo.SolvingConflict):
        traffic.normalize_host("app.test:99999")


def test_get_shows_raw_http_and_points_at_the_rest(recorded):
    login = traffic.get(A, eid(1))
    assert login["request"].startswith("POST /login HTTP/1.1\nHost: app.test\n")
    assert login["request"].endswith('\n\n{"user":"alice","password":"P@ssw0rd"}')
    assert login["response"].endswith("\n\n<p>welcome alice</p>")
    backup = traffic.get(A, eid(4))["response"]
    assert backup.split("\n\n", 1)[1].startswith("内部测试账号 xxx")
    assert f"traffic_blob(id='{eid(4)}', side='response', offset=4096)" in backup
    logo = traffic.get(A, eid(5))["response"]
    assert "[binary image/png, 1032 bytes, magic=89504e47]" in logo
    assert "offset=0" in logo


def test_blob_pages_inline_and_spilled_bodies(recorded):
    first = traffic.blob(A, eid(4), "response", 0, 8192)
    assert first["encoding"] == "text" and first["total"] > 300_000
    assert first["content"].startswith("内部测试账号") and first["next_offset"] == first["length"]
    last = traffic.blob(A, eid(4), "response", first["total"] - 11, 8192)
    assert last["content"] == "tail-marker" and "next_offset" not in last
    request = traffic.blob(A, eid(1), "request", 9, 5)
    assert request["content"] == "alice"
    image = traffic.blob(A, eid(5), "response", 0, 8192)
    assert image["encoding"] == "hex" and image["length"] == 512
    assert image["content"].startswith("89504e47")
    beyond = traffic.blob(A, eid(1), "response", 10_000, 10)
    assert beyond["content"] == "" and beyond["total"] == len(b"<p>welcome alice</p>")


def test_corrupted_blob_is_reported_not_served(recorded):
    item = traffic.exchange(A, eid(4))
    path = recorded / A / "blobs" / item["resp_blob"][:2] / item["resp_blob"]
    path.write_bytes(b"truncated")
    with pytest.raises(repo.SolvingConflict, match="损坏"):
        traffic.exchange(A, eid(4), full=True)
    path.unlink()
    with pytest.raises(repo.SolvingConflict, match="缺失"):
        traffic.blob(A, eid(4), "response", 0, 10)


def test_tools_exist_only_where_recording_is_enabled(monkeypatch):
    binding = DastBinding()
    names = lambda kind: {spec["name"] for spec in binding.live_tool_specs(kind)}  # noqa: E731
    monkeypatch.delenv("CYBER_AGENT_TRAFFIC_DIR", raising=False)
    assert not set(traffic.TOOLS) & names("execute")
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", "/traffic-data")
    for kind in ("execute", "execute_conclude", "decide"):
        assert set(traffic.TOOLS) <= names(kind)
    search_spec = next(s for s in binding.live_tool_specs("decide") if s["name"] == "traffic_search")
    assert search_spec["input_schema"]["required"] == ["host"]
    assert "traffic_get" in search_spec["description"]


def test_binding_dispatches_tools_and_deletion_removes_the_store(recorded, monkeypatch):
    binding = DastBinding()
    project = SimpleNamespace(id=A)
    call = SimpleNamespace(tool_name="traffic_search", arguments={"host": "other.test"})
    assert binding.handle_live_tool(None, project, None, call, None) == {"results": [{
        "id": eid(6), "method": "GET", "url": "https://other.test/", "status": 200,
        "resp_len": 10}]}
    monkeypatch.setattr(repo, "scope", lambda conn, project_id: (None, {"workspace_url": None}))
    cleanup = binding.deletion_cleanup(None, project)
    assert (recorded / A).exists()
    cleanup()
    assert not (recorded / A).exists() and (recorded / B).exists()


def test_report_finding_cites_traffic_only_for_dast_with_recording(monkeypatch):

    def report_schema(binding):
        spec = next(
            s for s in binding.product_tool_specs("execute") if s["name"] == "report_finding"
        )
        return spec["input_schema"]

    monkeypatch.delenv("CYBER_AGENT_TRAFFIC_DIR", raising=False)
    assert "traffic_refs" not in report_schema(DastBinding())["properties"]
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", "/traffic-data")
    schema = report_schema(DastBinding())
    assert "traffic_refs" in schema["properties"] and "traffic_refs" not in schema["required"]
    binding = DastBinding()
    assert "bind_finding_traffic" in {s["name"] for s in binding.live_tool_specs("execute")}
    assert "bind_finding_traffic" in {s["name"] for s in binding.live_tool_specs("execute_conclude")}
    assert "bind_finding_traffic" not in {s["name"] for s in binding.live_tool_specs("decide")}


def test_traffic_refs_are_bounded_and_distinct():
    from cyber_agent.scenarios.investigation.traffic_evidence import (
        BindFindingTraffic,
    )

    ref = {"traffic_id": eid(1), "role": "proof", "note": "越权读取"}
    assert BindFindingTraffic(finding_id=1, traffic_refs=[ref]).traffic_refs[0].role == "proof"
    for refs in ([ref, ref], [], [{**ref, "role": "guess"}], [{**ref, "traffic_id": "../x"}]):
        with pytest.raises(ValueError):
            BindFindingTraffic(finding_id=1, traffic_refs=refs)


def test_websocket_messages_and_blob_disk_quota_pruning(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))
    # Tiny 350 KiB blob quota: writing two 300 KiB responses evicts the older blob
    writer = store.TrafficStore(tmp_path, max_project_blob_bytes=350 * 1024)
    big_a = b"A" * (300 * 1024)
    big_b = b"B" * (300 * 1024)
    writer.write(A, [exchange(10, "https://app.test/ws", status=101, resp=b"")])
    writer.write(A, [exchange(11, "https://app.test/blob-old", resp=big_a, resp_type="text/plain")])
    writer.write(A, [exchange(12, "https://app.test/blob-new", resp=big_b, resp_type="text/plain")])
    writer.write_messages(
        A,
        [
            store.StreamMessage(eid(10), 0, 1_700_000_010, "client", "text", b'{"action":"sub"}'),
            store.StreamMessage(eid(10), 1, 1_700_000_011, "server", "text", b'{"role":"admin"}'),
            store.StreamMessage(eid(10), 2, 1_700_000_012, "server", "binary", b"\x00\x01\x02\xff"),
        ],
    )
    writer.close()

    # Only 1 blob file remains on disk after quota pruning, yet inline preview still works
    blob_files = list((tmp_path / A / "blobs").rglob("*"))
    blob_files = [p for p in blob_files if p.is_file()]
    assert len(blob_files) == 1
    assert "AAAA" in traffic.get(A, eid(11))["response"]

    # traffic_messages pages & filters direction cleanly
    page1 = traffic.messages(A, traffic.TrafficMessages(id=eid(10), limit=2))
    assert page1["total"] == 3
    assert [m["seq"] for m in page1["messages"]] == [0, 1]
    assert page1["next_offset"] == 2
    server_only = traffic.messages(A, traffic.TrafficMessages(id=eid(10), direction="server"))
    assert [m["seq"] for m in server_only["messages"]] == [1, 2]
    assert server_only["messages"][1]["encoding"] == "hex"
    assert server_only["messages"][1]["content"] == "000102ff"


def test_traffic_view_redacts_credential_headers_while_preserving_raw_evidence(tmp_path, monkeypatch):
    from cyber_agent.scenarios.investigation.finding_verification import check_quotes

    monkeypatch.setenv("CYBER_AGENT_TRAFFIC_DIR", str(tmp_path))
    writer = store.TrafficStore(tmp_path)
    ex = store.Exchange(
        id=eid(20),
        ts=1_700_000_020,
        host="app.test",
        method="POST",
        url="https://app.test/v1/graphql",
        path="/v1/graphql",
        status=200,
        req_head=(
            "POST /v1/graphql HTTP/1.1\n"
            "Host: app.test\n"
            "Cookie: sid=super-secret-cookie-a; csrf=csrf-token-value\n"
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secretpayload.sig\n"
            "X-Api-Key: raw-api-key-value\n"
            "X-CyberAgent-Identity-Injected: A v1\n"
        ),
        req_body=b'{"query":"{ me { id } }"}',
        req_type="application/json",
        resp_head=(
            "HTTP/1.1 200 OK\n"
            "Content-Type: application/json\n"
            "Set-Cookie: sid=rotated-secret-cookie; Path=/; HttpOnly; Secure; SameSite=Lax\n"
        ),
        resp_body=b'{"data":{"me":{"id":"u1"}}}',
        resp_type="application/json",
    )
    writer.write(A, [ex])
    writer.close()

    view = traffic.get(A, eid(20))
    for leaked in (
        "super-secret-cookie-a",
        "csrf-token-value",
        "eyJhbGciOiJIUzI1NiJ9.secretpayload.sig",
        "raw-api-key-value",
        "rotated-secret-cookie",
    ):
        assert leaked not in view["request"]
        assert leaked not in view["response"]
        assert ids(search(host="app.test", body_contains=leaked)) == []

    assert "Cookie: sid=<redacted>; csrf=<redacted>" in view["request"]
    assert "Authorization: Bearer <redacted>" in view["request"]
    assert "X-Api-Key: <redacted>" in view["request"]
    assert "X-CyberAgent-Identity-Injected: A v1" in view["request"]
    assert "Set-Cookie: sid=<redacted>; Path=/; HttpOnly; Secure; SameSite=Lax" in view["response"]
    assert ids(search(host="app.test", body_contains="SameSite=Lax")) == [eid(20)]

    # Underlying snapshot and quote verification remain intact.
    raw = traffic.exchange(A, eid(20), full=True)
    assert "super-secret-cookie-a" in raw["req_head"]
    assert "rotated-secret-cookie" in raw["resp_head"]
    checked = check_quotes(
        A,
        [
            {"source": "traffic", "ref": eid(20), "quote": '{"data":{"me":{"id":"u1"}}}'},
            {"source": "traffic", "ref": eid(20), "quote": "Set-Cookie: sid=<redacted>; Path=/; HttpOnly"},
            {"source": "traffic", "ref": eid(20), "quote": "<redacted>"},
        ],
        {},
        {},
    )
    assert [c["matched"] for c in checked] == [True, True, False]
