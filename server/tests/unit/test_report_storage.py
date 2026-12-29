import hashlib
import json
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from unittest.mock import Mock

import pytest

from cyber_agent.reports import storage

REPORT = "# Report\n## Findings\n" + "Evidence confirms the tested endpoint lacks authorization. " * 4 + "\n## Fix\nRequire authorization and repeat the negative control.\n"


@pytest.fixture
def local(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBER_AGENT_DATA_DIR", str(tmp_path))
    return tmp_path


def test_save_reopen_retention_and_namespace(local):
    assert storage.load_report("p") is None
    assert list(local.iterdir()) == []
    for i in range(9):
        stored = storage.save_report("p", f"# Report {i}", f"m{i}")
    assert storage.load_report("p") == stored
    assert (storage._directory("p", "default", local) / stored["revision"] / "report.md").stat().st_mode & 0o777 == 0o600
    assert storage.load_report("p", namespace="other") is None
    path = storage._directory("p", "default", local)
    assert len(list(path.glob("*/report.md"))) == 5
    assert storage.load_report("p", data_dir=local)["markdown"] == "# Report 8"


@pytest.mark.parametrize("project", ["../x", "/tmp/x", "a/b", "a\\b", ".", "", "a%2fb", "x" * 129])
def test_illegal_paths(local, project):
    with pytest.raises(ValueError):
        storage.save_report(project, "report", "m")
    with pytest.raises(ValueError):
        storage.load_report(project)


@pytest.mark.parametrize("text", ["", "  \n", "x" * (storage.MAX_BYTES + 1)])
def test_invalid_content_never_replaces_complete(local, text):
    old = storage.save_report("p", "old", "m")
    with pytest.raises(ValueError):
        storage.save_report("p", text, "m")
    assert storage.load_report("p") == old


def test_crlf_round_trip(local):
    saved = storage.save_report("p", "# Heading\r\nBody\r\n", "m")
    assert storage.load_report("p") == saved


def test_pair_validation_and_symlink(local):
    stored = storage.save_report("p", "report", "m")
    path = storage._directory("p", "default", local)
    (path / stored["revision"] / "report.md").write_text("tampered")
    with pytest.raises(storage.CorruptReport):
        storage.load_report("p")
    other = local / "elsewhere"
    other.mkdir()
    storage._directory("q", "default", local).symlink_to(other)
    with pytest.raises(ValueError):
        storage.save_report("q", "report", "m")
    assert list(other.iterdir()) == []


def test_concurrent_reads_and_writes_are_paired(local):
    def task(i):
        storage.save_report("p", f"report-{i}", str(i))
        result = storage.load_report("p")
        assert result["markdown"] == "report-" + result["model_id"]
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(task, range(40)))


def _process_save(args):
    directory, i = args
    storage.save_report("p", f"report-{i}", str(i), data_dir=directory)
    result = storage.load_report("p", data_dir=directory)
    return result["markdown"] == "report-" + result["model_id"]


def test_multiple_processes_share_publication_lock(local):
    with ProcessPoolExecutor(max_workers=3) as pool:
        assert all(pool.map(_process_save, [(str(local), i) for i in range(12)]))


def test_failed_publication_keeps_previous(local, monkeypatch):
    old = storage.save_report("p", "old", "m")
    monkeypatch.setattr(storage.os, "replace", Mock(side_effect=OSError("private-path")))
    with pytest.raises(OSError):
        storage.save_report("p", "new", "m")
    assert storage.load_report("p") == old


def test_load_report_revision_and_outcome_version_metadata(local):
    v1 = storage.save_report(
        "p",
        "# Report V1\nInitial findings",
        "m1",
        outcome_version=1,
        root=local,
    )
    v2 = storage.save_report(
        "p",
        "# Report V2\nUpdated findings after reopen",
        "m2",
        outcome_version=2,
        root=local,
    )
    assert storage.load_report("p", root=local) == v2
    assert storage.load_report_revision("p", v1["revision"], root=local) == v1
    assert storage.load_report_revision("p", v2["revision"], root=local) == v2
    assert v1["outcome_version"] == 1
    assert v2["outcome_version"] == 2
    assert storage.load_report_revision("p", "0" * 32, root=local) is None
    with pytest.raises(ValueError):
        storage.load_report_revision("p", "../bad", root=local)


def test_freeze_report_manifest_idempotency_immutability_and_tamper_detection(local):
    assert issubclass(storage.ManifestIntegrityError, storage.CorruptReport)
    assert issubclass(storage.ManifestIntegrityError, RuntimeError)

    v1 = storage.save_report("p", "# Report V1\nEvidence A", "m1", outcome_version=1, root=local)
    manifest = storage.freeze_report_manifest(
        "p",
        v1["revision"],
        outcome_version=1,
        artifact_files=[("poc/repro.py", b"print('poc v1')\n")],
        traffic_files=[("evidence/1/1/request.http", b"GET /v1 HTTP/1.1\r\nHost: target\r\n\r\n")],
        root=local,
    )
    assert manifest["report_revision"] == v1["revision"]
    assert manifest["report_sha256"] == v1["sha256"]
    assert manifest["outcome_version"] == 1
    assert len(manifest["files"]) == 2

    # Idempotent re-freeze with identical inputs returns the existing manifest
    again = storage.freeze_report_manifest(
        "p",
        v1["revision"],
        outcome_version=1,
        artifact_files=[("poc/repro.py", b"print('poc v1')\n")],
        traffic_files=[("evidence/1/1/request.http", b"GET /v1 HTTP/1.1\r\nHost: target\r\n\r\n")],
        root=local,
    )
    assert again == manifest

    # Conflicting re-freeze is rejected
    with pytest.raises(ValueError, match="different content"):
        storage.freeze_report_manifest(
            "p",
            v1["revision"],
            outcome_version=1,
            artifact_files=[("poc/repro.py", b"print('mutated')\n")],
            traffic_files=[],
            root=local,
        )

    # Path traversal in frozen bundle inputs is rejected
    v2 = storage.save_report("p", "# Report V2\nEvidence B", "m2", root=local)
    with pytest.raises(ValueError, match="invalid frozen bundle path"):
        storage.freeze_report_manifest(
            "p",
            v2["revision"],
            outcome_version=2,
            artifact_files=[("../escape.txt", b"bad")],
            traffic_files=[],
            root=local,
        )

    # Tampering a frozen file raises ManifestIntegrityError explicitly
    rev_dir = storage._directory("p", "default", local) / v1["revision"]
    (rev_dir / "frozen_bundle" / "evidence/1/1/request.http").write_bytes(b"TAMPERED")
    with pytest.raises(storage.ManifestIntegrityError, match="checksum mismatch"):
        storage.verify_frozen_manifest("p", revision=v1["revision"], root=local)


def test_save_report_can_freeze_manifest_inline_with_metadata(local):
    saved = storage.save_report(
        "p",
        "# Inline Frozen Report\nFinding 1",
        "m1",
        outcome_version=3,
        artifact_files=[("poc/exploit.py", b"print(1)\n")],
        traffic_files=[("evidence/1/1/response.http", b"HTTP/1.1 200 OK\r\n\r\nok")],
        root=local,
    )
    assert saved["outcome_version"] == 3
    assert saved["frozen_file_count"] == 2
    assert len(saved["frozen_manifest_sha256"]) == 64
    _, manifest, _, files = storage.verify_frozen_manifest("p", revision=saved["revision"], root=local)
    assert manifest["outcome_version"] == 3
    assert len(files) == 2


@pytest.mark.parametrize("field", ["outcome_version", "submissions", "source"])
def test_manifest_metadata_is_bound_to_snapshot(local, field):
    files = [({"name": "附件.txt", "submissions": [1], "source": "第一版"}, b"first")]
    saved = storage.save_report("p", REPORT, "m", outcome_version=1, artifact_files=files)
    snapshot = storage._directory("p", "default", local) / saved["revision"]
    manifest_file = snapshot / "bundle_manifest.json"
    manifest = json.loads(manifest_file.read_bytes())
    if field == "outcome_version":
        manifest[field] = 2
    else:
        manifest["files"][0][field] = [2] if field == "submissions" else "第二版"
    manifest_file.write_text(json.dumps(manifest))
    assert hashlib.sha256(manifest_file.read_bytes()).hexdigest() != saved["frozen_manifest_sha256"]
    with pytest.raises(storage.ManifestIntegrityError, match="checksum"):
        storage.verify_frozen_manifest("p")
    with pytest.raises(storage.ManifestIntegrityError):
        storage.freeze_report_manifest("p", saved["revision"], artifact_files=files)


def test_freeze_inherits_result_version_and_compares_document_index_on_retry(local):
    files = [({"name": "附件.txt", "submissions": [1]}, b"first")]
    saved = storage.save_report("p", REPORT, "m", outcome_version=1)
    manifest = storage.freeze_report_manifest("p", saved["revision"], artifact_files=files)
    assert manifest["outcome_version"] == 1
    files[0][0]["submissions"] = [2]
    with pytest.raises(ValueError, match="different content"):
        storage.freeze_report_manifest("p", saved["revision"], artifact_files=files)
    with pytest.raises(ValueError, match="different outcome"):
        storage.freeze_report_manifest("p", saved["revision"], outcome_version=2)


def test_inline_retry_verifies_static_document_index_before_reusing_revision(local):
    kwargs = {"generation_id": "a" * 32, "completion_summary": {"reported_count": 0}}
    files = [({"name": "附录.txt", "submissions": (2, 1)}, b"appendix")]
    saved = storage.save_report("p", REPORT, "m", artifact_files=files, **kwargs)
    assert storage.save_report("p", REPORT, "m", artifact_files=files, **kwargs) == saved
    changed = [({"name": "附录.txt", "submissions": [1]}, b"appendix")]
    with pytest.raises(ValueError, match="different attachments"):
        storage.save_report("p", REPORT, "m", artifact_files=changed, **kwargs)
    with pytest.raises(ValueError, match="duplicate frozen bundle path"):
        storage.save_report("p", REPORT, "m", artifact_files=files + changed)
    assert storage.load_report("p") == saved


def test_conflicting_summary_and_oversized_metadata_do_not_replace_valid_report(local):
    original = storage.save_report("p", REPORT, "m", artifact_files=[], completion_summary={"reported_count": 1})
    with pytest.raises(ValueError, match="metadata too large"):
        storage.save_report("p", REPORT, "m", completion_summary={"note": "x" * 65536})
    assert storage.load_report("p") == original
    snapshot = storage._directory("p", "default", local) / original["revision"]
    metadata = json.loads((snapshot / "metadata.json").read_bytes())
    metadata["completion_summary"] = {"reported_count": 2}
    (snapshot / "metadata.json").write_text(json.dumps(metadata))
    with pytest.raises(storage.ManifestIntegrityError, match="does not match"):
        storage.verify_frozen_manifest("p")


@pytest.mark.parametrize("invalid", ["", "a" * 63, "A" * 64, "0" * 65, 123])
def test_submission_digest_validated_before_publication(local, invalid):
    with pytest.raises(ValueError, match="invalid submission_sha256"):
        storage.save_report("p", REPORT, "m", submission_sha256=invalid)
    assert storage.load_report("p") is None


def test_submission_digest_matches_revision_and_frozen_manifest_on_retry(local):
    digest = hashlib.sha256(b"draft selection").hexdigest()
    args = {"generation_id": "d" * 32, "submission_sha256": digest}
    saved = storage.save_report("p", REPORT, "m", artifact_files=[], **args)
    assert storage.save_report("p", REPORT, "m", **args) == saved
    _, manifest, _, _ = storage.verify_frozen_manifest("p")
    assert saved["submission_sha256"] == manifest["submission_sha256"] == digest
    for other in [None, "f" * 64]:
        with pytest.raises(ValueError, match="different content"):
            storage.save_report("p", REPORT, "m", generation_id=saved["revision"], submission_sha256=other)
    metadata = storage._directory("p", "default", local) / saved["revision"] / "metadata.json"
    changed = json.loads(metadata.read_bytes())
    changed["submission_sha256"] = "f" * 64
    metadata.write_text(json.dumps(changed))
    with pytest.raises(storage.ManifestIntegrityError, match="does not match"):
        storage.verify_frozen_manifest("p")


@pytest.mark.parametrize("target", ["bundle_manifest.json", "metadata.json"])
def test_two_phase_freeze_can_retry_after_interruption_without_sweeping_unrelated_files(local, monkeypatch, target):
    saved = storage.save_report("p", REPORT, "m")
    snapshot = storage._directory("p", "default", local) / saved["revision"]
    unrelated = snapshot / ".pending-manifest-unrelated"
    unrelated.write_bytes(b"other operation")
    documents = [("docs/notes.txt", b"notes")]
    replace = storage.os.replace

    def interrupt(source, destination):
        if destination.name == target:
            raise OSError("interrupted")
        return replace(source, destination)

    with monkeypatch.context() as m:
        m.setattr(storage.os, "replace", interrupt)
        with pytest.raises(OSError, match="interrupted"):
            storage.freeze_report_manifest("p", saved["revision"], artifact_files=documents)
    assert list(snapshot.glob(".pending-*")) == [unrelated]
    assert unrelated.read_bytes() == b"other operation"
    assert (snapshot / "frozen_bundle").exists() == (target == "metadata.json")
    assert storage.load_report("p") == saved
    manifest = storage.freeze_report_manifest("p", saved["revision"], artifact_files=documents)
    assert storage.verify_frozen_manifest("p")[1] == manifest
    assert storage.freeze_report_manifest("p", saved["revision"], artifact_files=documents) == manifest
    assert unrelated.read_bytes() == b"other operation"


def test_interrupted_freeze_reuses_only_identical_preexisting_document_tree(local):
    saved = storage.save_report("p", REPORT, "m")
    snapshot = storage._directory("p", "default", local) / saved["revision"]
    orphan = snapshot / "frozen_bundle" / "docs" / "notes.txt"
    orphan.parent.mkdir(parents=True)
    orphan.write_bytes(b"previous")
    inode = orphan.stat().st_ino
    with pytest.raises(storage.ManifestIntegrityError):
        storage.freeze_report_manifest("p", saved["revision"], artifact_files=[("docs/notes.txt", b"different")])
    assert not (snapshot / "bundle_manifest.json").exists()
    assert orphan.read_bytes() == b"previous"
    storage.freeze_report_manifest("p", saved["revision"], artifact_files=[("docs/notes.txt", b"previous")])
    assert storage.verify_frozen_manifest("p")[3][0][1] == b"previous"
    assert orphan.stat().st_ino == inode


def test_unpublished_write_failures_leave_no_staged_copies_or_unkeyed_revisions(local, monkeypatch):
    prior = storage.save_report("p", REPORT, "m", artifact_files=[])
    path = storage._directory("p", "default", local)
    unrelated = path / ".pending-external"
    unrelated.mkdir()
    (unrelated / "notes.txt").write_bytes(b"external")
    original = set(path.iterdir())
    with monkeypatch.context() as m:
        m.setattr(storage.os, "replace", Mock(side_effect=OSError("interrupted")))
        for _ in range(2):
            with pytest.raises(OSError, match="interrupted"):
                storage.save_report("p", REPORT, "m", generation_id="a" * 32, artifact_files=[("docs/index.txt", b"notes")])
            with pytest.raises(OSError, match="interrupted"):
                storage.save_report("p", REPORT, "m")
    assert set(path.iterdir()) == original
    assert (unrelated / "notes.txt").read_bytes() == b"external"
    assert storage.load_report("p") == prior
    saved = storage.save_report("p", REPORT, "m", generation_id="a" * 32, artifact_files=[("docs/index.txt", b"notes")])
    assert storage.load_report("p") == saved


def test_named_publication_pointer_failure_preserves_single_recoverable_snapshot(local, monkeypatch):
    prior = storage.save_report("p", REPORT, "m")
    path = storage._directory("p", "default", local)
    generation = "e" * 32
    kwargs = {"generation_id": generation, "submission_sha256": "1" * 64}
    replace = storage.os.replace

    def interrupt(source, destination):
        if destination.name == "latest":
            raise OSError("pointer interrupted")
        return replace(source, destination)

    with monkeypatch.context() as m:
        m.setattr(storage.os, "replace", interrupt)
        with pytest.raises(OSError):
            storage.save_report("p", REPORT, "m", artifact_files=[], **kwargs)
    assert not list(path.glob(".pending-*"))
    assert storage.load_report("p") == prior
    original = storage.load_report_revision("p", generation)
    assert storage.save_report("p", REPORT, "m", **kwargs) == original == storage.load_report("p")
    assert len(list(path.glob("*/report.md"))) == 2
