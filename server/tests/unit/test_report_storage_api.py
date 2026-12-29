import io
import json
import zipfile
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from fastapi import HTTPException

from cyber_agent.api.routes import reports
from cyber_agent.reports import artifacts, storage

REPORT = "# Report\n## Findings\n" + "Evidence confirms the tested endpoint lacks authorization. " * 4 + "\n## Fix\nRequire authorization and repeat the negative control.\n"


@pytest.fixture
def local(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBER_AGENT_DATA_DIR", str(tmp_path))
    return tmp_path


@pytest.fixture
def container(monkeypatch, local):
    @contextmanager
    def connection():
        yield SimpleNamespace(info={"cyber_agent_namespace": "local"})
    monkeypatch.setattr(reports, "get_project", lambda *_: object())
    return SimpleNamespace(database=SimpleNamespace(connection=connection, snapshot=connection, namespace="local"), coordinator=SimpleNamespace(client=SimpleNamespace()))


def test_sync_save_failure_and_reopen(container, monkeypatch):
    from cyber_agent.reports import pi_report
    old = storage.save_report("p", REPORT, "m", namespace="local")
    monkeypatch.setattr(pi_report, "start_report", Mock(side_effect=OSError("private")))
    with pytest.raises(HTTPException) as exc:
        reports.create_report_run("p", reports.ReportRequest(model_id="m"), container)
    assert exc.value.status_code == 502 and "private" not in str(exc.value.detail)
    assert storage.load_report("p", namespace="local") == old


def test_invalid_legacy_snapshot_is_explicit_and_retained(container):
    old = storage.save_report("p", "> @@FINDING 14\n> @@FINDING 15\n> @@FINDING 26\n> @@FINDING 27", "m", namespace="local")
    with pytest.raises(HTTPException) as exc:
        reports.saved_report("p", container)
    assert exc.value.status_code == 422
    assert storage.load_report("p", namespace="local") == old
    assert storage.load_report("p", namespace="local") == old


def test_get_authorizes_and_distinguishes_missing_corrupt(container, monkeypatch):
    assert reports.saved_report("p", container).status_code == 204
    storage.save_report("p", "old", "m", namespace="local")
    path = storage._directory("p", "local", None)
    (path / "latest").write_text("../../private")
    with pytest.raises(HTTPException) as exc:
        reports.saved_report("p", container)
    assert exc.value.status_code == 500 and "private" not in exc.value.detail
    monkeypatch.setattr(reports, "get_project", Mock(side_effect=LookupError("private")))
    with pytest.raises(HTTPException) as exc:
        reports.saved_report("p", container)
    assert exc.value.status_code == 404


def test_history_reads_owner_reports_but_never_generates(container, monkeypatch):
    from cyber_agent.persistence.scope import reading_namespace
    from cyber_agent.reports import pi_report
    storage.save_report("p", REPORT, "local-model", namespace="local")
    with reading_namespace("foreign"):
        # The local server's own report is never served for a foreign project.
        assert reports.saved_report("p", container).status_code == 204
        storage.save_report("p", REPORT, "owner-model", namespace="foreign")
        assert b"owner-model" in reports.saved_report("p", container).body
        start = Mock()
        monkeypatch.setattr(pi_report, "start_report", start)
        with pytest.raises(HTTPException) as exc:
            reports.create_report_run("p", reports.ReportRequest(model_id="m"), container)
        assert exc.value.status_code == 403
        start.assert_not_called()


def test_freeze_report_manifest_updates_metadata_and_distinguishes_missing_vs_tampered(local, container, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from cyber_agent.api.dependencies import services
    from cyber_agent.scenarios.investigation import traffic_evidence

    saved = storage.save_report("p", REPORT, "m1", namespace="local", root=local)
    assert "frozen_manifest_sha256" not in saved
    assert not storage.has_frozen_manifest("p", saved["revision"], namespace="local", root=local)

    manifest = storage.freeze_report_manifest(
        "p",
        saved["revision"],
        outcome_version=4,
        artifact_files=[("poc/repro.py", b"print('ok')\n")],
        traffic_files=[("evidence/1/1/request.http", b"GET /ok HTTP/1.1\r\nHost: target\r\n\r\n")],
        namespace="local",
        root=local,
    )
    assert storage.has_frozen_manifest("p", saved["revision"], namespace="local", root=local)

    reloaded_latest = storage.load_report("p", namespace="local", root=local)
    reloaded_rev = storage.load_report_revision("p", saved["revision"], namespace="local", root=local)
    for item in (reloaded_latest, reloaded_rev):
        assert item["outcome_version"] == 4
        assert item["frozen_file_count"] == 2
        assert len(item["frozen_manifest_sha256"]) == 64
        assert item["revision"] == manifest["report_revision"]

    # Missing revision vs invalid syntax vs existing unfrozen revision
    with pytest.raises(FileNotFoundError):
        storage.verify_frozen_manifest("p", revision="0" * 32, namespace="local", root=local)
    with pytest.raises(FileNotFoundError):
        storage.freeze_report_manifest("p", "0" * 32, namespace="local", root=local)
    with pytest.raises(ValueError, match="invalid report revision"):
        storage.verify_frozen_manifest("p", revision="not-a-hex-rev", namespace="local", root=local)

    unfrozen = storage.save_report("p", REPORT, "m2", namespace="local", root=local)
    with pytest.raises(storage.ManifestIntegrityError, match="manifest is missing"):
        storage.verify_frozen_manifest("p", revision=unfrozen["revision"], namespace="local", root=local)

    app = FastAPI()
    app.include_router(reports.router)
    app.dependency_overrides[services] = lambda: container
    with TestClient(app) as client:
        # Invalid revision format -> 404 (not 409)
        assert client.get("/api/projects/p/report/revisions/not-a-valid-rev/bundle").status_code == 404
        # Nonexistent valid-format revision -> 404 (not 409)
        assert client.get(f"/api/projects/p/report/revisions/{'0' * 32}/bundle").status_code == 404
        # Existing unfrozen revision -> 409 without leaking OS paths
        unfrozen_resp = client.get(f"/api/projects/p/report/revisions/{unfrozen['revision']}/bundle")
        assert unfrozen_resp.status_code == 409
        assert str(local) not in unfrozen_resp.json()["detail"]
        # Existing frozen revision -> 200
        frozen_resp = client.get(f"/api/projects/p/report/revisions/{saved['revision']}/bundle")
        assert frozen_resp.status_code == 200
        assert frozen_resp.headers["content-type"] == "application/zip"

        # Legacy downloads must never attach the project's current evidence.
        export = Mock(side_effect=AssertionError("current data must not be consulted"))
        monkeypatch.setattr(traffic_evidence, "export_files", export)
        response = client.get("/api/projects/p/report/final/bundle")
        assert response.status_code == 200
        with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
            assert json.loads(archive.read("manifest.json"))["legacy"] is True
            assert "没有冻结清单" in archive.read("README.md").decode()
            assert set(archive.namelist()) == {"README.md", "report.md", "manifest.json"}

        pinned = client.get("/api/projects/p/report/final/bundle", params={"revision": saved["revision"]})
        assert pinned.content == frozen_resp.content
        assert client.get("/api/projects/p/report/final/bundle?revision=invalid").status_code == 404
        assert client.get("/api/projects/p/report/final/bundle?revision=" + "0" * 32).status_code == 404
        export.assert_not_called()


def test_missing_frozen_manifest_never_takes_legacy_path(local, container, monkeypatch):
    saved = storage.save_report("p", REPORT, "m", namespace="local", artifact_files=[])
    snapshot = storage._directory("p", "local", local) / saved["revision"]
    (snapshot / "bundle_manifest.json").unlink()
    (snapshot / "frozen_bundle").rmdir()
    monkeypatch.setattr(artifacts, "_items", Mock(side_effect=AssertionError("no fallback")))
    with pytest.raises(HTTPException) as exc:
        reports.download_report_bundle("p", container)
    assert exc.value.status_code == 409
    with pytest.raises(storage.ManifestIntegrityError):
        storage.freeze_report_manifest("p", saved["revision"], namespace="local")
