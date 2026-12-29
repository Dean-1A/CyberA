import errno
import io
import json
import stat
import tarfile
import zipfile
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import Column, Integer, MetaData, Table, create_engine, insert

from cyber_agent.api.middleware import BodyLimitMiddleware
from cyber_agent.api.routes.projects import router
from cyber_agent.core.errors import (
    DependencyUnavailable,
    DomainError,
    InvalidInput,
    PayloadTooLarge,
    StorageExhausted,
)
from cyber_agent.core.projects.models import ProjectType
from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import scenario as scenario_module
from cyber_agent.scenarios.investigation import scenario_drafting
from cyber_agent.scenarios.investigation.dast import materials
from cyber_agent.scenarios.investigation.dast.routes import router as dast_router


def zip_bytes(items, compression=zipfile.ZIP_STORED):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", compression=compression) as archive:
        for name, value in items:
            archive.writestr(name, value)
    data.seek(0)
    return data


@pytest.fixture
def storage(monkeypatch, tmp_path):
    monkeypatch.setenv("CYBER_AGENT_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("CYBER_AGENT_PUBLIC_URL", "https://agent.example")
    monkeypatch.setattr(
        "cyber_agent.scenarios.investigation.dast.materials.shutil.disk_usage",
        lambda path: SimpleNamespace(free=110 * 1024**3),
    )
    return tmp_path


def test_regular_files_are_staged_without_host_extraction(storage):
    token, url = materials.save(
        zip_bytes(
            [("src/app.py", b"print('untrusted')"), ("images/disk.img", b"\x00\xff")]
        )
    )
    assert token in url
    with tarfile.open(materials.path_for(token)) as archive:
        assert archive.getnames() == [
            "materials/src/app.py",
            "materials/images/disk.img",
        ]
        assert all(m.isfile() and m.mode == 0o600 for m in archive)
        assert archive.extractfile("materials/images/disk.img").read() == b"\x00\xff"
    assert not (storage / "src").exists()
    materials.discard(token)
    assert not materials.path_for(token).exists()


@pytest.mark.parametrize(
    "name",
    [
        "../escape",
        "/absolute",
        "C:/drive",
        "a\\b",
        "a/../b",
        "a//b",
        "./a",
        "a\nb",
        "a/" * 33 + "b",
    ],
)
def test_unsafe_paths_rejected(storage, name):
    with pytest.raises(InvalidInput):
        materials.save(zip_bytes([(name, b"data")]))
    assert list(materials.root().iterdir()) == []


@pytest.mark.parametrize(
    "kind", [stat.S_IFLNK, stat.S_IFIFO, stat.S_IFCHR, stat.S_IFBLK, stat.S_IFSOCK]
)
def test_links_and_special_files_rejected(storage, kind):
    info = zipfile.ZipInfo("link")
    info.external_attr = (kind | 0o777) << 16
    with pytest.raises(DomainError):
        materials.save(zip_bytes([(info, b"/etc/passwd")]))


@pytest.mark.parametrize(
    "entries",
    [[("a", b"1"), ("a", b"2")], [("a", b"1"), ("a/b", b"2")], [("folder/", b"")], []],
)
def test_duplicates_conflicts_and_empty_rejected(storage, entries):
    with pytest.raises(DomainError):
        materials.save(zip_bytes(entries))


def test_bombs_size_count_and_bad_crc_rejected(storage, monkeypatch):
    with pytest.raises(DomainError, match="compression ratio"):
        materials.save(zip_bytes([("bomb", b"0" * 1000000)], zipfile.ZIP_DEFLATED))
    monkeypatch.setattr(materials, "MAX_EXPANDED_BYTES", 2)
    with pytest.raises(DomainError):
        materials.save(zip_bytes([("large", b"123")]))
    monkeypatch.setattr(materials, "MAX_ENTRIES", 1)
    with pytest.raises(DomainError):
        materials.save(zip_bytes([("a", b"1"), ("b", b"2")]))
    # Change the stored body (a marker no header field can contain), not
    # whichever byte happens to come first: zip headers carry the time.
    bad = zip_bytes([("a", b"CRC-PAYLOAD")]).getvalue().replace(b"CRC-PAYLOAD", b"crc-payload")
    with pytest.raises(DomainError):
        materials.save(io.BytesIO(bad))
    monkeypatch.setattr(materials, "MAX_ZIP_BYTES", 1)
    with pytest.raises(PayloadTooLarge):
        materials.save(io.BytesIO(bad))


def test_invalid_deflate_is_validation_error(storage):
    data = bytearray(
        zip_bytes([("a", b"hello world")], zipfile.ZIP_DEFLATED).getvalue()
    )
    data[31:34] = b"\xff\xff\xff"
    with pytest.raises(InvalidInput):
        materials.save(io.BytesIO(data))


def test_missing_public_origin_fails_closed(storage, monkeypatch):
    monkeypatch.delenv("CYBER_AGENT_PUBLIC_URL")
    with pytest.raises(DependencyUnavailable):
        materials.save(zip_bytes([("a", b"1")]))


@pytest.fixture
def app(storage):
    app = FastAPI()
    app.add_middleware(BodyLimitMiddleware)
    app.include_router(router)
    app.include_router(dast_router)
    app.state.services = SimpleNamespace(
        projects=SimpleNamespace(create=Mock(return_value={"project": {"id": "p"}})),
        scenarios=SimpleNamespace(project_types={ProjectType.DAST}),
    )
    return app


def test_multipart_contract_and_existing_json(app):
    request = {
        "project_type": "dast",
        "title": "audit",
        "entry_url": "https://example.com",
    }
    with TestClient(app) as client:
        result = client.post(
            "/api/projects/dast",
            data={"request": json.dumps(request)},
            files={
                "material": (
                    "code.zip",
                    zip_bytes([("app.py", b"code")]),
                    "application/zip",
                )
            },
        )
        assert result.status_code == 201, result.text
        stored = app.state.services.projects.create.call_args.args[0]
        assert materials.token_from_url(stored["workspace_url"])
        assert client.post("/api/projects", json=request).status_code == 201
        assert (
            client.post(
                "/api/projects/dast", data={"request": json.dumps(request)}
            ).status_code
            == 201
        )
        assert (
            client.post("/api/projects/dast", data={"request": "bad"}).status_code
            == 422
        )
        assert (
            client.post(
                "/api/projects/dast",
                data={
                    "request": json.dumps(
                        {**request, "workspace_url": "https://old.example/ws"}
                    )
                },
                files={"material": ("a.zip", b"bad")},
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/projects/dast",
                data={"request": json.dumps(request)},
                files={"material": ("a.zip", b"bad")},
            ).status_code
            == 422
        )


def test_creation_failure_removes_archive(app):
    app.state.services.projects.create.side_effect = HTTPException(
        409, "not configured"
    )
    with TestClient(app) as client:
        result = client.post(
            "/api/projects/dast",
            data={
                "request": json.dumps(
                    {"project_type": "dast", "entry_url": "https://example.com"}
                )
            },
            files={"material": ("code.zip", zip_bytes([("a", b"x")]))},
        )
    assert result.status_code == 409
    assert list(materials.root().iterdir()) == []


def test_upload_rejects_an_unknown_runtime_profile_before_saving(app):
    capabilities = SimpleNamespace(
        runtime_profiles=["dast-project-browser"],
        browser_service_runtime_profiles=None,
    )
    app.state.services.coordinator = SimpleNamespace(
        client=SimpleNamespace(capabilities=lambda: capabilities)
    )
    request = {
        "project_type": "dast",
        "entry_url": "https://example.com",
        "runtime_profile": "missing",
    }
    with TestClient(app) as client:
        result = client.post(
            "/api/projects/dast",
            data={"request": json.dumps(request)},
            files={"material": ("code.zip", zip_bytes([("a", b"x")]))},
        )
    assert result.status_code == 422
    assert "unknown runtime profile" in result.json()["detail"]
    app.state.services.projects.create.assert_not_called()
    assert not materials.root().exists() or list(materials.root().iterdir()) == []


def test_download_capability_requires_live_namespace_owner(storage):
    engine = create_engine("sqlite://")
    metadata = MetaData()
    for source in (t.projects, t.investigation_projects):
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
    token, url = materials.save(zip_bytes([("a", b"content")]))
    with engine.begin() as conn:
        with pytest.raises(DomainError):
            materials.owned_path(conn, token)
        conn.execute(
            insert(t.projects).values(id="p", namespace="default", project_type="dast")
        )
        conn.execute(
            insert(t.investigation_projects).values(project_id="p", workspace_url=url)
        )
        assert materials.owned_path(conn, token).is_file()
        conn.info["cyber_agent_namespace"] = "other"
        with pytest.raises(DomainError):
            materials.owned_path(conn, token)
        conn.info["cyber_agent_namespace"] = "default"
        # A link in place of the archive is never served, even to a regular file.
        path = materials.path_for(token)
        other = path.with_name("other.tgz")
        path.rename(other)
        path.symlink_to(other)
        with pytest.raises(DomainError):
            materials.owned_path(conn, token)
        path.unlink()
        other.rename(path)
        assert materials.owned_path(conn, token).is_file()
        conn.execute(t.projects.delete())
        with pytest.raises(DomainError):
            materials.owned_path(conn, token)


def test_managed_url_cannot_be_reused_by_json_or_multipart(app):
    token = "a" * 64
    request = {
        "project_type": "dast",
        "entry_url": "https://example.com",
        "workspace_url": "https://other.example" + materials.URL_PREFIX + token,
    }
    with TestClient(app) as client:
        assert client.post("/api/projects", json=request).status_code == 422
        assert (
            client.post(
                "/api/projects/dast", data={"request": json.dumps(request)}
            ).status_code
            == 422
        )
    app.state.services.projects.create.assert_not_called()


def test_pause_and_rollback_keep_material_until_postcommit(storage, monkeypatch):
    from cyber_agent.core.runs.client import DispatcherServerConfig
    from cyber_agent.scenarios.investigation import scenario as module
    from cyber_agent.scenarios.investigation.dast.adapter import DastScenario

    token, url = materials.save(zip_bytes([("a", b"content")]))
    scene = DastScenario(
        object(), DispatcherServerConfig(base_url="", token="", callback_token="")
    )
    project = SimpleNamespace(id="p")
    monkeypatch.setattr(
        module.repo, "scope", lambda *a: (project, {"workspace_url": url})
    )
    monkeypatch.setattr(module.repo, "delete_project", Mock())
    postcommit = scene.delete_project(None, project)
    # A failed/rolled-back transaction never calls this callback.
    assert materials.path_for(token).is_file()
    postcommit()
    assert not materials.path_for(token).exists()
    postcommit()  # idempotent cleanup


def test_material_workspace_reaches_existing_rea_spec(storage, monkeypatch):
    from cyber_agent.core.model_settings import SettingsView
    from cyber_agent.core.runs.client import DispatcherServerConfig
    from cyber_agent.scenarios.investigation import browser_policy
    from cyber_agent.scenarios.investigation.dast.adapter import (
        DastBinding,
        DastScenario,
    )
    from cyber_agent.scenarios.investigation.fgs.kinds import DECIDE

    token, url = materials.save(zip_bytes([("a", b"content")]))
    scene = DastScenario(
        object(), DispatcherServerConfig(base_url="", token="", callback_token="")
    )
    scene.binding = DastBinding(None)
    monkeypatch.setattr(scenario_drafting, "stage_models", lambda *a, **k: ["m1"])
    monkeypatch.setattr(scenario_drafting, "load_settings", lambda conn: SettingsView())
    monkeypatch.setattr(scenario_module, "load_settings", lambda conn: SettingsView())
    monkeypatch.setattr(scene, "project_limit", lambda conn: 2)
    monkeypatch.setattr(scene, "_prompt", lambda *a: "audit")
    project = SimpleNamespace(
        id="proj_" + "a" * 32, preferred_worker=None, elapsed_execution_seconds=lambda now: 0
    )
    pin = browser_policy.default_runtime(project.id, scene.config, url)
    state = {"active_goal_id": "g001", "frontier_revision": 1, "workspace_url": url,
             "runtime_spec_json": pin.model_dump(mode="json")}
    draft = scene.draft_run(None, project, state, [], DECIDE, None)
    assert str(draft.spec.runtime.workspace.source_url) == url
    assert draft.spec.runtime.workspace.identity == url


@pytest.mark.parametrize("rollback", [True, False])
def test_service_runs_material_cleanup_only_after_commit(
    storage, monkeypatch, rollback
):
    from contextlib import contextmanager
    from functools import partial

    from cyber_agent.core.projects import service as module

    token, _ = materials.save(zip_bytes([("a", b"content")]))
    project = SimpleNamespace(id="p", project_type=ProjectType.DAST)
    conn = Mock()

    @contextmanager
    def connection():
        yield conn

    @contextmanager
    def mutation(*args):
        yield conn, project
        if rollback:
            raise RuntimeError("commit failed")

    scene = SimpleNamespace(delete_project=lambda *a: partial(materials.discard, token))
    registry = SimpleNamespace(
        get=lambda kind: scene
    )
    service = module.ProjectService(SimpleNamespace(connection=connection), registry)
    monkeypatch.setattr(module, "get_project", lambda *a: project)
    monkeypatch.setattr(module, "list_runs", lambda *a: [])
    monkeypatch.setattr(service, "mutation", mutation)
    if rollback:
        with pytest.raises(RuntimeError, match="commit failed"):
            service.delete("p")
    else:
        service.delete("p")
    assert materials.path_for(token).exists() is rollback


def test_upload_body_limit_is_separate_from_json_limit(app):
    with TestClient(app) as client:
        assert (
            client.post(
                "/api/projects/dast",
                content=b"",
                headers={"Content-Length": str(materials.MAX_BODY_BYTES + 1)},
            ).status_code
            == 413
        )
        request = {"project_type": "dast", "entry_url": "https://example.com"}
        response = client.post(
            "/api/projects/dast",
            data={"request": json.dumps(request)},
            files={
                "material": (
                    "large.zip",
                    zip_bytes([("image.bin", b"x" * (9 * 1024 * 1024))]),
                )
            },
        )
        assert response.status_code == 201, response.text


def test_real_zip64_records_and_crc(storage, monkeypatch):
    # Force the stdlib writer down the actual ZIP64 path with tiny payloads.
    monkeypatch.setattr(zipfile, "ZIP64_LIMIT", 10)
    source = zip_bytes([("image.bin", b"0123456789abcdef")])
    assert b"PK\x06\x06" in source.getvalue()
    token, _ = materials.save(source)
    with tarfile.open(materials.path_for(token)) as archive:
        assert archive.extractfile("materials/image.bin").read() == b"0123456789abcdef"
    bad = source.getvalue().replace(b"0123456789abcdef", b"x123456789abcdef")
    with pytest.raises(DomainError, match="CRC"):
        materials.save(io.BytesIO(bad))


class VirtualZip64:
    """Only a bounded tail exists; offsets/lengths really cross 32-bit limits."""

    def __init__(self, size):
        import struct

        self.size, self.position = size, 0
        offset = size - 98
        self.tail = (
            struct.pack("<4sQ2H2L4Q", b"PK\x06\x06", 44, 45, 45, 0, 0, 1, 1, 0, offset)
            + struct.pack("<4sLQL", b"PK\x06\x07", 0, offset, 1)
            + struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 1, 1, 0, 0xFFFFFFFF, 0)
        )

    def tell(self):
        return self.position

    def seek(self, offset, whence=0):
        self.position = offset + (self.size if whence == 2 else 0)

    def read(self, count):
        assert 0 <= count <= 65557
        start = self.position
        end = min(self.size, start + count)
        self.position = end
        return (
            b"\0" * max(0, min(end, self.size - len(self.tail)) - start)
            + self.tail[
                max(0, start - (self.size - len(self.tail))) : max(
                    0, end - (self.size - len(self.tail))
                )
            ]
        )


@pytest.mark.parametrize("size", [4 * 1024**3 + 1, 20 * 1024**3])
def test_zip64_large_offset_and_exact_compressed_limit(monkeypatch, size):
    # Header gate must pass and reach ZipFile, without allocating large fixtures.
    class ReachedDirectory(Exception):
        pass

    def opened(source):
        raise ReachedDirectory

    monkeypatch.setattr(zipfile, "ZipFile", opened)
    with pytest.raises(ReachedDirectory):
        materials.normalize_zip(VirtualZip64(size), io.BytesIO())


def test_compressed_limit_plus_one_fails_before_parsing():
    with pytest.raises(PayloadTooLarge):
        materials.normalize_zip(VirtualZip64(20 * 1024**3 + 1), io.BytesIO())


@pytest.mark.parametrize(
    "expanded,accepted", [(40 * 1024**3, True), (40 * 1024**3 + 1, False)]
)
def test_expanded_64bit_boundary(monkeypatch, expanded, accepted):
    source = zip_bytes([("image.bin", b"x")])
    member = zipfile.ZipInfo("image.bin")
    member.file_size, member.compress_size = expanded, 20 * 1024**3
    archive = Mock()
    archive.__enter__ = Mock(return_value=archive)
    archive.__exit__ = Mock(return_value=False)
    archive.infolist.return_value = [member]
    archive.open.return_value = io.BytesIO()
    output = Mock()
    output.__enter__ = Mock(return_value=output)
    output.__exit__ = Mock(return_value=False)
    monkeypatch.setattr(zipfile, "ZipFile", lambda source: archive)
    monkeypatch.setattr(tarfile, "open", lambda **kwargs: output)
    if accepted:
        materials.normalize_zip(source, io.BytesIO())
        assert output.addfile.call_args.args[0].size == expanded
    else:
        with pytest.raises(DomainError, match="expanded size"):
            materials.normalize_zip(source, io.BytesIO())
        output.addfile.assert_not_called()


def test_spools_closed_before_project_can_schedule_worker(app, monkeypatch):
    from cyber_agent.api import middleware

    spools = []
    original_spool = middleware.SpooledTemporaryFile
    original_save = materials.save

    def spool(**kwargs):
        result = original_spool(**kwargs)
        spools.append(result)
        return result

    def save(source):
        assert spools[0].closed
        spools.append(source)
        return original_save(source)

    def create(body):
        assert all(spool.closed for spool in spools)
        return {"project": {"id": "p"}}

    monkeypatch.setattr(middleware, "SpooledTemporaryFile", spool)
    monkeypatch.setattr(materials, "save", save)
    app.state.services.projects.create.side_effect = create
    with TestClient(app) as client:
        response = client.post(
            "/api/projects/dast",
            data={
                "request": json.dumps(
                    {"project_type": "dast", "entry_url": "https://example.com"}
                )
            },
            files={"material": ("a.zip", zip_bytes([("a", b"x")]))},
        )
    assert response.status_code == 201


def test_chunked_body_64bit_limit_and_disconnect_cleanup(storage):
    import asyncio

    class HugeChunk(bytes):
        def __len__(self):
            return materials.MAX_BODY_BYTES + 1

    async def exercise(message):
        sent = []

        async def receive():
            return message

        async def send(value):
            sent.append(value)

        async def app(*args):
            pytest.fail("oversized/disconnected body reached parser")

        await BodyLimitMiddleware(app)(
            {
                "type": "http",
                "path": "/api/projects/dast",
                "method": "POST",
                "headers": [],
            },
            receive,
            send,
        )
        return sent

    result = asyncio.run(
        exercise({"type": "http.request", "body": HugeChunk(b"x"), "more_body": True})
    )
    assert result[0]["status"] == 413
    assert asyncio.run(exercise({"type": "http.disconnect"})) == []


def test_zip64_invalid_locator_and_directory_budget(storage, monkeypatch):
    import struct

    monkeypatch.setattr(zipfile, "ZIP64_LIMIT", 10)
    original = zip_bytes([("a", b"0123456789abcdef")]).getvalue()
    for position, value in [
        (original.index(b"PK\x06\x07") + 16, 2),
        (original.index(b"PK\x06\x06") + 40, 4 * 1024 * 1024 + 1),
    ]:
        data = bytearray(original)
        struct.pack_into("<L", data, position, value)
        with pytest.raises(DomainError):
            materials.save(io.BytesIO(data))


@pytest.mark.parametrize("extra_free,accepted", [(-1, False), (0, True), (1, True)])
def test_disk_headroom_boundary_uses_additional_bytes(
    storage, monkeypatch, extra_free, accepted
):
    additional = 7 * 1024**2
    monkeypatch.setattr(
        materials.shutil,
        "disk_usage",
        lambda path: SimpleNamespace(
            free=additional + materials.DISK_HEADROOM_BYTES + extra_free
        ),
    )
    if accepted:
        materials.ensure_disk_space(storage, additional)
    else:
        with pytest.raises(StorageExhausted):
            materials.ensure_disk_space(storage, additional)


def test_small_upload_does_not_require_maximum_archive_budget(app, monkeypatch):
    monkeypatch.setattr(
        materials.shutil, "disk_usage", lambda path: SimpleNamespace(free=2 * 1024**3)
    )
    with TestClient(app) as client:
        response = client.post(
            "/api/projects/dast",
            data={
                "request": json.dumps(
                    {"project_type": "dast", "entry_url": "https://example.com"}
                )
            },
            files={"material": ("small.zip", zip_bytes([("a", b"content")]))},
        )
    assert response.status_code == 201, response.text


def _exercise_upload(messages, *, headers=()):
    import asyncio

    sent, entered = [], []

    async def exercise():
        iterator = iter(messages)

        async def receive():
            return next(iterator)

        async def send(message):
            sent.append(message)

        async def application(scope, receive, send):
            entered.append(True)
            await send({"type": "http.response.start", "status": 204, "headers": []})
            await send({"type": "http.response.body", "body": b""})

        await BodyLimitMiddleware(application)(
            {
                "type": "http",
                "path": "/api/projects/dast",
                "method": "POST",
                "headers": list(headers),
            },
            receive,
            send,
        )

    asyncio.run(exercise())
    return sent, entered


@pytest.mark.parametrize("declared", [None, 10, 1])
def test_small_body_accepts_known_unknown_or_understated_length(
    storage, monkeypatch, declared
):
    monkeypatch.setattr(
        materials.shutil, "disk_usage", lambda path: SimpleNamespace(free=2 * 1024**3)
    )
    headers = [] if declared is None else [(b"content-length", str(declared).encode())]
    sent, entered = _exercise_upload(
        [
            {"type": "http.request", "body": b"abcd", "more_body": True},
            {"type": "http.request", "body": b"efghij", "more_body": False},
        ],
        headers=headers,
    )
    assert entered and sent[0]["status"] == 204


@pytest.mark.parametrize("declared", [None, 1])
def test_actual_body_copy_cannot_fit_rejects_before_parser_and_closes_spool(
    storage, monkeypatch, declared
):
    from cyber_agent.api import middleware

    created = []
    original = middleware.SpooledTemporaryFile

    def spool(**kwargs):
        file = original(**kwargs)
        created.append(file)
        return file

    monkeypatch.setattr(middleware, "SpooledTemporaryFile", spool)
    monkeypatch.setattr(
        materials.shutil,
        "disk_usage",
        lambda path: SimpleNamespace(free=materials.DISK_HEADROOM_BYTES + 9),
    )
    headers = [] if declared is None else [(b"content-length", str(declared).encode())]
    sent, entered = _exercise_upload(
        [
            {"type": "http.request", "body": b"1234", "more_body": True},
            {"type": "http.request", "body": b"567890", "more_body": False},
        ],
        headers=headers,
    )
    assert sent[0]["status"] == 507 and not entered
    assert len(created) == 1 and created[0].closed


def test_conversion_checks_actual_output_before_writing_tar(storage, monkeypatch):
    payload = b"x" * 1000
    budget = len(payload) + len(payload) // 100 + 4096 + 1024**2
    checks = []

    def usage(path):
        checks.append(path)
        return SimpleNamespace(free=budget + materials.DISK_HEADROOM_BYTES - 1)

    monkeypatch.setattr(materials.shutil, "disk_usage", usage)
    opened = Mock(side_effect=AssertionError("tar output must not begin"))
    monkeypatch.setattr(tarfile, "open", opened)
    with pytest.raises(StorageExhausted):
        materials.save(zip_bytes([("image.bin", payload)]))
    assert checks == [materials.root()]
    opened.assert_not_called()
    assert list(materials.root().iterdir()) == []


def test_conversion_does_not_budget_already_staged_zip_again(storage, monkeypatch):
    payload = b"x" * 1000
    budget = len(payload) + len(payload) // 100 + 4096 + 1024**2
    monkeypatch.setattr(
        materials.shutil,
        "disk_usage",
        lambda path: SimpleNamespace(free=budget + materials.DISK_HEADROOM_BYTES),
    )
    token, _ = materials.save(zip_bytes([("image.bin", payload)]))
    with tarfile.open(materials.path_for(token)) as archive:
        assert archive.extractfile("materials/image.bin").read() == payload


@pytest.mark.parametrize("code", [errno.ENOSPC, errno.EDQUOT])
def test_upload_disk_write_errors_return_507_and_close_spool(
    storage, monkeypatch, code
):
    from cyber_agent.api import middleware

    class FailedSpool(io.BytesIO):
        def write(self, data):
            raise OSError(code, "disk exhausted")

    spool = FailedSpool()
    monkeypatch.setattr(middleware, "SpooledTemporaryFile", lambda **kwargs: spool)
    sent, entered = _exercise_upload(
        [{"type": "http.request", "body": b"data", "more_body": False}]
    )
    assert sent[0]["status"] == 507 and not entered
    assert spool.closed


@pytest.mark.parametrize("code", [errno.ENOSPC, errno.EDQUOT])
def test_conversion_disk_errors_remove_partial_archive(storage, monkeypatch, code):
    def fail(source, destination, **kwargs):
        destination.write(b"partial output")
        raise OSError(code, "disk exhausted")

    monkeypatch.setattr(materials, "normalize_zip", fail)
    with pytest.raises(StorageExhausted):
        materials.save(zip_bytes([("a", b"x")]))
    assert list(materials.root().iterdir()) == []


def test_unrelated_io_error_is_not_reported_as_disk_full(storage, monkeypatch):
    def fail(source, destination, **kwargs):
        raise OSError(errno.EACCES, "permission denied")

    monkeypatch.setattr(materials, "normalize_zip", fail)
    with pytest.raises(OSError) as error:
        materials.save(zip_bytes([("a", b"x")]))
    assert error.value.errno == errno.EACCES
    assert list(materials.root().iterdir()) == []


def test_credentialed_entry_url_is_rejected_with_a_clear_422(app):
    request = {"project_type": "dast", "entry_url": "https://user:pw@example.com/app"}
    with TestClient(app) as client:
        result = client.post("/api/projects/dast", data={"request": json.dumps(request)})
    assert result.status_code == 422
    assert "username or password" in result.json()["detail"]
    app.state.services.projects.create.assert_not_called()
