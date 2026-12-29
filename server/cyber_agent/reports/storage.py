"""Local POSIX report snapshots. No database writes or remote storage operations."""
import fcntl
import hashlib
import json
import os
import re
import shutil
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

KEEP_SNAPSHOTS = 5
MAX_BYTES = 12 * 1024 * 1024


class CorruptReport(ValueError):
    pass


class ManifestIntegrityError(CorruptReport, RuntimeError):
    """Raised when a frozen report bundle manifest or any frozen file fails integrity verification."""


def _resolve_root(root, data_dir):
    if root is not None and data_dir is not None and Path(root).resolve() != Path(data_dir).resolve():
        raise ValueError("specify either root or data_dir, not both")
    return root if root is not None else data_dir


_RESERVED_BUNDLE_PATHS = frozenset({"report.md", "manifest.json", "bundle_manifest.json", "README.md"})
MAX_FROZEN_FILES = 256
MAX_FROZEN_TOTAL_BYTES = 64 * 1024 * 1024


def _validate_relative_bundle_path(rel_path):
    if (
        not isinstance(rel_path, str)
        or not rel_path
        or len(rel_path) > 512
        or rel_path.startswith("/")
        or rel_path.endswith("/")
        or "\\" in rel_path
        or any(ord(c) < 32 for c in rel_path)
    ):
        raise ValueError(f"invalid frozen bundle path: {rel_path!r}")
    parts = rel_path.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ValueError(f"invalid frozen bundle path: {rel_path!r}")
    if rel_path in _RESERVED_BUNDLE_PATHS:
        raise ValueError(f"frozen bundle path collides with reserved file: {rel_path!r}")
    return rel_path


def _normalize_bundle_inputs(artifact_files, traffic_files):
    items = []
    seen = {}

    def _consume(entries, category):
        if entries is None:
            return
        iterable = entries.items() if isinstance(entries, dict) else entries
        for entry in iterable:
            if not isinstance(entry, tuple) or len(entry) != 2:
                raise ValueError(f"invalid {category} bundle entry; expected (path, bytes)")
            key, content = entry
            extra_meta = {}
            if isinstance(key, dict):
                name = key.get("name")
                if not isinstance(name, str) or not name:
                    raise ValueError("artifact metadata dict missing 'name'")
                rel_path = f"poc/{name}"
                for meta_key in ("source", "submissions", "poc", "saved_at"):
                    if meta_key in key:
                        extra_meta[meta_key] = key[meta_key]
                if "submissions" in extra_meta:
                    submissions = extra_meta["submissions"]
                    if not isinstance(submissions, (list, tuple)) or any(
                        type(number) is not int or number < 1 for number in submissions
                    ):
                        raise ValueError("attachment submissions must be positive integers")
                    extra_meta["submissions"] = sorted(set(submissions))
            else:
                rel_path = key
            rel_path = _validate_relative_bundle_path(rel_path)
            if not isinstance(content, bytes):
                raise ValueError(f"frozen bundle content for {rel_path!r} must be bytes")
            if len(content) > MAX_BYTES:
                raise ValueError(f"frozen bundle file too large: {rel_path!r}")
            digest = hashlib.sha256(content).hexdigest()
            signature = (category, digest, extra_meta)
            if rel_path in seen:
                if seen[rel_path] != signature:
                    raise ValueError(f"duplicate frozen bundle path with different content: {rel_path!r}")
                continue
            seen[rel_path] = signature
            items.append((rel_path, category, content, digest, extra_meta))

    _consume(artifact_files, "artifact")
    _consume(traffic_files, "traffic")

    if len(items) > MAX_FROZEN_FILES or sum(len(c) for _, _, c, _, _ in items) > MAX_FROZEN_TOTAL_BYTES:
        raise ValueError("frozen bundle limit exceeded")
    items.sort(key=lambda item: (item[1], item[0]))
    return items


def _ensure_no_symlinks_under(base, rel_path):
    current = base
    for part in rel_path.split("/"):
        current = current / part
        if current.is_symlink():
            raise ManifestIntegrityError(f"symlink not allowed in frozen bundle: {rel_path}")
    return current


def _manifest_entries(items):
    return [
        {
            "path": rel_path,
            "category": category,
            "bytes": len(content),
            "sha256": digest,
            **extra_meta,
        }
        for rel_path, category, content, digest, extra_meta in items
    ]


def _write_frozen_bundle_files(snapshot, project_id, namespace, revision, saved_sha256,
                               saved_bytes, outcome_version, items, *, metadata):
    frozen_dir = snapshot / "frozen_bundle"
    manifest_path = snapshot / "bundle_manifest.json"
    manifest = {
        "schema_version": 1,
        "project_id": project_id,
        "namespace": namespace,
        "report_revision": revision,
        "report_sha256": saved_sha256,
        "report_bytes": saved_bytes,
        "outcome_version": outcome_version,
        "frozen_at": datetime.now(timezone.utc).isoformat(),
        "files": _manifest_entries(items),
        "report_format": (metadata.get("report_profile") or {}).get("format"),
    }
    if "completion_summary" in metadata:
        manifest["completion_summary"] = metadata["completion_summary"]
    if "submission_sha256" in metadata:
        manifest["submission_sha256"] = metadata["submission_sha256"]

    serialized = json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")
    with _staging(snapshot) as staging:
        pending_manifest = staging / "bundle_manifest.json"
        _write(pending_manifest, serialized)
        staged_bundle = staging / "frozen_bundle"
        if os.path.lexists(frozen_dir):
            # An interrupted two-step freeze can leave only its files. An
            # explicit retry may bind identical data, never replace that tree.
            _verified_files(frozen_dir, manifest["files"])
            os.replace(pending_manifest, manifest_path)
        else:
            staged_bundle.mkdir(mode=0o700)
            for rel_path, _, content, _, _ in items:
                target = staged_bundle / rel_path
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                _write(target, content)
            _sync(staged_bundle)
            identity = staged_bundle.stat()
            os.rename(staged_bundle, frozen_dir)
            try:
                os.replace(pending_manifest, manifest_path)
            except BaseException:
                # Only roll back our own newly moved directory, and only if
                # the manifest has not become visible. A crash can be retried.
                if not os.path.lexists(manifest_path) and os.path.samestat(identity, frozen_dir.lstat()):
                    os.rename(frozen_dir, staged_bundle)
                raise
        _sync(snapshot)
    return manifest


def _read_snapshot(path, project_id, namespace, revision):
    if not re.fullmatch(r"[a-f0-9]{32}", revision):
        raise CorruptReport("invalid report revision")
    snapshot = path / revision
    md, meta = snapshot / "report.md", snapshot / "metadata.json"
    if (
        not snapshot.exists()
        or snapshot.is_symlink()
        or not md.exists()
        or md.is_symlink()
        or not meta.exists()
        or meta.is_symlink()
        or md.stat().st_size > MAX_BYTES
        or meta.stat().st_size > 65536
    ):
        raise CorruptReport("invalid saved report")
    metadata = json.loads(meta.read_text(encoding="utf-8"))
    markdown = md.read_bytes().decode("utf-8")
    if (
        metadata["project_id"] != project_id
        or metadata["namespace"] != namespace
        or metadata["revision"] != revision
        or metadata["chars"] != len(markdown)
        or metadata["sha256"] != hashlib.sha256(markdown.encode()).hexdigest()
        or not markdown.strip()
        or not isinstance(metadata["model_id"], str)
        or not isinstance(metadata["saved_at"], str)
        or ("report_profile" in metadata and not isinstance(metadata["report_profile"], dict))
        or ("completion_summary" in metadata and not isinstance(metadata["completion_summary"], dict))
        or ("submission_sha256" in metadata and (
            not isinstance(metadata["submission_sha256"], str)
            or not re.fullmatch(r"[a-f0-9]{64}", metadata["submission_sha256"])
        ))
    ):
        raise CorruptReport("invalid saved report")
    return {**metadata, "markdown": markdown}


def _snapshot_has_bundle(snapshot, saved):
    """Any frozen state, including a partial write, rules out the legacy path."""
    return (
        "frozen_manifest_sha256" in saved or "frozen_file_count" in saved
        or any(os.path.lexists(snapshot / name) for name in ("bundle_manifest.json", "frozen_bundle"))
    )


def _verify_frozen_bundle_unlocked(path, project_id, namespace, revision, *, recovering=False):
    if not isinstance(revision, str) or not re.fullmatch(r"[a-f0-9]{32}", revision):
        raise ValueError("invalid report revision")
    snapshot = path / revision
    if not snapshot.exists() and not snapshot.is_symlink():
        raise FileNotFoundError(f"report revision {revision} does not exist")
    try:
        saved = _read_snapshot(path, project_id, namespace, revision)
    except (CorruptReport, OSError, ValueError, KeyError, TypeError) as exc:
        raise ManifestIntegrityError(f"report snapshot {revision} is corrupt") from exc

    manifest_path = snapshot / "bundle_manifest.json"
    frozen_dir = snapshot / "frozen_bundle"

    if manifest_path.is_symlink() or not manifest_path.exists():
        raise ManifestIntegrityError(f"frozen bundle manifest is missing for revision {revision}")
    if frozen_dir.is_symlink() or not frozen_dir.is_dir():
        raise ManifestIntegrityError(f"frozen bundle directory is missing for revision {revision}")

    try:
        manifest_raw = manifest_path.read_bytes()
        manifest = json.loads(manifest_raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ManifestIntegrityError(f"frozen bundle manifest is unreadable for revision {revision}") from exc

    if not isinstance(manifest, dict):
        raise ManifestIntegrityError("frozen bundle manifest must be a JSON object")

    # An interrupted two-step freeze may have written the manifest just before
    # the metadata update. Only an explicit retry with matching inputs may bind it.
    pending = recovering and "frozen_manifest_sha256" not in saved and "frozen_file_count" not in saved
    if not pending and (
        saved.get("frozen_manifest_sha256") != hashlib.sha256(manifest_raw).hexdigest()
        or type(saved.get("frozen_file_count")) is not int
        or not isinstance(manifest.get("files"), list)
        or saved["frozen_file_count"] != len(manifest["files"])
    ):
        raise ManifestIntegrityError("frozen bundle manifest checksum or file count mismatch")

    report_bytes = len(saved["markdown"].encode("utf-8"))
    if (
        manifest.get("schema_version") != 1
        or manifest.get("project_id") != project_id
        or manifest.get("namespace") != namespace
        or manifest.get("report_revision") != revision
        or manifest.get("report_sha256") != saved["sha256"]
        or manifest.get("report_bytes") != report_bytes
        or (not pending and manifest.get("outcome_version") != saved.get("outcome_version"))
        or manifest.get("completion_summary") != saved.get("completion_summary")
        or manifest.get("submission_sha256") != saved.get("submission_sha256")
        or ("report_format" in manifest
            and manifest["report_format"] != (saved.get("report_profile") or {}).get("format"))
        or not isinstance(manifest.get("files"), list)
    ):
        raise ManifestIntegrityError("frozen bundle manifest header does not match report snapshot")

    return saved, manifest, manifest_raw, _verified_files(frozen_dir, manifest["files"])


def _verified_files(frozen_dir, entries):
    if frozen_dir.is_symlink() or not frozen_dir.is_dir():
        raise ManifestIntegrityError("invalid frozen bundle directory")
    expected_paths = set()
    verified_files = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ManifestIntegrityError("invalid frozen bundle manifest file entry")
        try:
            rel_path = _validate_relative_bundle_path(entry.get("path"))
        except ValueError as exc:
            raise ManifestIntegrityError(str(exc)) from exc
        expected_bytes = entry.get("bytes")
        expected_sha256 = entry.get("sha256")
        if type(expected_bytes) is not int or expected_bytes < 0 or not isinstance(expected_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", expected_sha256):
            raise ManifestIntegrityError(f"invalid frozen bundle manifest metadata for {rel_path}")
        if rel_path in expected_paths:
            raise ManifestIntegrityError(f"duplicate frozen bundle manifest entry for {rel_path}")
        expected_paths.add(rel_path)

        file_path = _ensure_no_symlinks_under(frozen_dir, rel_path)
        if not file_path.exists() or not file_path.is_file():
            raise ManifestIntegrityError(f"frozen bundle file missing: {rel_path}")
        try:
            data = file_path.read_bytes()
        except OSError as exc:
            raise ManifestIntegrityError(f"frozen bundle file unreadable: {rel_path}") from exc
        if len(data) != expected_bytes or hashlib.sha256(data).hexdigest() != expected_sha256:
            raise ManifestIntegrityError(f"frozen bundle checksum mismatch for {rel_path}")
        verified_files.append((entry, data))

    # Reject any injected/unlisted files or symlinks inside frozen_bundle/.
    actual_paths = set()
    for root_dir, dirnames, filenames in os.walk(frozen_dir, followlinks=False):
        root_path = Path(root_dir)
        for dirname in dirnames:
            if (root_path / dirname).is_symlink():
                raise ManifestIntegrityError("symlink detected inside frozen bundle")
        for filename in filenames:
            candidate = root_path / filename
            if candidate.is_symlink():
                raise ManifestIntegrityError("symlink detected inside frozen bundle")
            actual_paths.add(candidate.relative_to(frozen_dir).as_posix())
    if actual_paths != expected_paths:
        raise ManifestIntegrityError("frozen bundle files do not match manifest file set")

    return verified_files


def validate_project_id(project_id):
    if not isinstance(project_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}", project_id):
        raise ValueError("invalid project id")
    return project_id


def _directory(project_id, namespace, data_dir):
    validate_project_id(project_id)
    root = Path(data_dir if data_dir is not None else os.environ.get("CYBER_AGENT_DATA_DIR") or "data").resolve()
    owner = hashlib.sha256(namespace.encode()).hexdigest()
    path = root / "reports" / owner / project_id
    # Do not traverse operator-created symlinks either.
    for child in (root / "reports", root / "reports" / owner, path):
        if child.is_symlink():
            raise ValueError("invalid report path")
    return path


@contextmanager
def _lock(path, write=False):
    flags = os.O_RDWR | os.O_CREAT if write else os.O_RDONLY
    fd = os.open(path / ".lock", flags | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX if write else fcntl.LOCK_SH)
        yield
    finally:
        os.close(fd)


@contextmanager
def _staging(parent):
    """Own one private workspace per write. Never sweep other pending writes."""
    with TemporaryDirectory(dir=parent, prefix=".pending-", ignore_cleanup_errors=True) as folder:
        yield Path(folder)


def _replace_bytes(target, data):
    with _staging(target.parent) as pending:
        source = pending / target.name
        _write(source, data)
        os.replace(source, target)
        _sync(target.parent)


def _write(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def _sync(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _latest_revision(path):
    pointer = path / "latest"
    if pointer.is_symlink():
        raise CorruptReport("invalid report pointer")
    if not pointer.exists():
        return None
    revision = pointer.read_text()
    if not re.fullmatch(r"[a-f0-9]{32}", revision):
        raise CorruptReport("invalid report revision")
    return revision


def _publish_revision(path, revision, parent):
    # Recover a crash between the immutable file and its pointer without
    # rolling a newer publication back during callback/tool-call retries.
    if _latest_revision(path) != parent:
        return
    _replace_bytes(path / "latest", revision.encode())


def save_report(
    project_id,
    markdown,
    model_id,
    *,
    namespace="default",
    data_dir=None,
    root=None,
    profile=None,
    generation_id=None,
    outcome_version=None,
    completion_summary=None,
    submission_sha256=None,
    artifact_files=None,
    traffic_files=None,
):
    if not isinstance(markdown, str) or not markdown.strip() or len(markdown.encode()) > MAX_BYTES:
        raise ValueError("invalid report content")
    if outcome_version is not None and (type(outcome_version) is not int or outcome_version < 1):
        raise ValueError("invalid outcome_version")
    if completion_summary is not None and not isinstance(completion_summary, dict):
        raise ValueError("invalid completion_summary")
    if submission_sha256 is not None and (
        not isinstance(submission_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", submission_sha256)
    ):
        raise ValueError("invalid submission_sha256")
    if profile is not None and not isinstance(profile, dict):
        raise ValueError("invalid report_profile")
    freeze_inline = artifact_files is not None or traffic_files is not None
    normalized_items = _normalize_bundle_inputs(artifact_files, traffic_files) if freeze_inline else None
    effective_root = _resolve_root(root, data_dir)
    path = _directory(project_id, namespace, effective_root)
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    with _lock(path, write=True):
        if generation_id is not None and not re.fullmatch(r"[a-f0-9]{32}", generation_id):
            raise ValueError("invalid report generation id")
        revision = generation_id or uuid.uuid4().hex
        published = path / revision
        if generation_id and published.exists():
            # Callback recovery after publication must not create another revision
            # or move latest backwards past a later report.
            if published.is_symlink():
                raise ValueError("invalid report path")
            metadata = _read_snapshot(path, project_id, namespace, revision)
            if (
                metadata.get("sha256") != hashlib.sha256(markdown.encode()).hexdigest()
                or metadata.get("model_id") != model_id
                or metadata.get("report_profile") != profile
                or metadata.get("outcome_version") != outcome_version
                or metadata.get("completion_summary") != completion_summary
                or metadata.get("submission_sha256") != submission_sha256
            ):
                raise ValueError("report generation already has different content")
            if freeze_inline or _snapshot_has_bundle(published, metadata):
                _, existing, _, _ = _verify_frozen_bundle_unlocked(path, project_id, namespace, revision)
                if freeze_inline and existing["files"] != _manifest_entries(normalized_items):
                    raise ValueError("report generation already has different attachments")
            _publish_revision(path, revision, metadata.get("parent_revision"))
            return metadata
        encoded_md = markdown.encode("utf-8")
        md_sha256 = hashlib.sha256(encoded_md).hexdigest()
        metadata = {
            "project_id": project_id,
            "namespace": namespace,
            "revision": revision,
            "parent_revision": _latest_revision(path),
            "saved_at": datetime.now(timezone.utc).isoformat(),
            "model_id": model_id,
            "chars": len(markdown),
            "sha256": md_sha256,
        }
        if profile is not None:
            metadata["report_profile"] = profile
        if outcome_version is not None:
            metadata["outcome_version"] = outcome_version
        if completion_summary is not None:
            metadata["completion_summary"] = completion_summary
        if submission_sha256 is not None:
            metadata["submission_sha256"] = submission_sha256
        with _staging(path) as staging:
            snapshot = staging / revision
            snapshot.mkdir(mode=0o700)
            _write(snapshot / "report.md", encoded_md)
            if freeze_inline:
                manifest = _write_frozen_bundle_files(
                    snapshot,
                    project_id,
                    namespace,
                    revision,
                    md_sha256,
                    len(encoded_md),
                    outcome_version,
                    normalized_items,
                    metadata=metadata,
                )
                metadata["frozen_manifest_sha256"] = hashlib.sha256(
                    (snapshot / "bundle_manifest.json").read_bytes()
                ).hexdigest()
                metadata["frozen_file_count"] = len(manifest["files"])
            metadata_bytes = json.dumps(metadata, ensure_ascii=False).encode()
            if len(metadata_bytes) > 65536:
                raise ValueError("report metadata too large")
            _write(snapshot / "metadata.json", metadata_bytes)
            _sync(snapshot)
            identity = snapshot.stat()
            os.rename(snapshot, published)
            try:
                _publish_revision(path, revision, metadata["parent_revision"])
            except BaseException:
                # Named generations need their completed files for callback
                # recovery. An anonymous unpublished save has no retry key.
                if (generation_id is None and _latest_revision(path) != revision
                        and os.path.samestat(identity, published.lstat())):
                    os.rename(published, snapshot)
                raise
            snapshot = published
        # Retention is best effort after publication; never report a published save as failed.
        try:
            older = sorted(
                (
                    p
                    for p in path.iterdir()
                    if re.fullmatch(r"[0-9a-f]{32}", p.name)
                    and p.is_dir()
                    and not p.is_symlink()
                    and p != snapshot
                ),
                key=lambda p: p.stat().st_mtime_ns,
                reverse=True,
            )
            for old in older[KEEP_SNAPSHOTS - 1 :]:
                if old.parent == path and old.resolve().parent == path.resolve():
                    shutil.rmtree(old)
        except OSError:
            pass
        return {**metadata, "markdown": markdown}


def load_report(project_id, *, namespace="default", data_dir=None, root=None):
    path = _directory(project_id, namespace, _resolve_root(root, data_dir))
    if not path.exists():
        return None
    try:
        with _lock(path):
            revision = _latest_revision(path)
            if revision is None:
                return None
            return _read_snapshot(path, project_id, namespace, revision)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise CorruptReport("saved report is unreadable") from exc


def load_report_revision(project_id, revision, *, namespace="default", root=None, data_dir=None):
    """Load any specific historical report revision verbatim by its immutable revision ID."""
    if not isinstance(revision, str) or not re.fullmatch(r"[a-f0-9]{32}", revision):
        raise ValueError("invalid report revision")
    path = _directory(project_id, namespace, _resolve_root(root, data_dir))
    if not path.exists():
        return None
    try:
        with _lock(path):
            snapshot = path / revision
            if not snapshot.exists() and not snapshot.is_symlink():
                return None
            return _read_snapshot(path, project_id, namespace, revision)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise CorruptReport("saved report revision is unreadable") from exc


def _update_snapshot_metadata_for_manifest(snapshot, manifest, manifest_raw, outcome_version):
    meta_path = snapshot / "metadata.json"
    metadata = json.loads(meta_path.read_text(encoding="utf-8"))
    manifest_sha256 = hashlib.sha256(manifest_raw).hexdigest()
    file_count = len(manifest["files"])
    changed = (
        metadata.get("frozen_manifest_sha256") != manifest_sha256
        or metadata.get("frozen_file_count") != file_count
        or (outcome_version is not None and metadata.get("outcome_version") != outcome_version)
    )
    if not changed:
        return
    if outcome_version is not None:
        metadata["outcome_version"] = outcome_version
    metadata["frozen_manifest_sha256"] = manifest_sha256
    metadata["frozen_file_count"] = file_count
    encoded = json.dumps(metadata, ensure_ascii=False).encode("utf-8")
    if len(encoded) > 65536:
        raise ValueError("report metadata too large")
    _replace_bytes(meta_path, encoded)


def has_frozen_manifest(project_id, revision, *, namespace="default", data_dir=None, root=None):
    """Return True if the specified revision has a bundle_manifest.json (or symlink)."""
    if not isinstance(revision, str) or not re.fullmatch(r"[a-f0-9]{32}", revision):
        return False
    path = _directory(project_id, namespace, _resolve_root(root, data_dir))
    if not path.exists():
        return False
    with _lock(path):
        manifest_path = path / revision / "bundle_manifest.json"
        return manifest_path.exists() or manifest_path.is_symlink()


def freeze_report_manifest(
    project_id,
    revision,
    *,
    outcome_version=None,
    artifact_files=(),
    traffic_files=(),
    namespace="default",
    root=None,
    data_dir=None,
):
    """Snapshot all attachment and traffic evidence files into an immutable per-revision frozen bundle.

    Writes `<revision>/frozen_bundle/...`, `<revision>/bundle_manifest.json`, and
    atomically updates `<revision>/metadata.json` with frozen manifest metadata.
    Re-freezing with identical inputs is idempotent; conflicting re-freeze is refused.
    """
    if not isinstance(revision, str) or not re.fullmatch(r"[a-f0-9]{32}", revision):
        raise ValueError("invalid report revision")
    if outcome_version is not None and (type(outcome_version) is not int or outcome_version < 1):
        raise ValueError("invalid outcome_version")
    items = _normalize_bundle_inputs(artifact_files, traffic_files)
    path = _directory(project_id, namespace, _resolve_root(root, data_dir))
    if not path.exists():
        raise FileNotFoundError(f"report project directory not found for {project_id}")
    with _lock(path, write=True):
        snapshot = path / revision
        if not snapshot.exists() and not snapshot.is_symlink():
            raise FileNotFoundError(f"report revision {revision} does not exist")
        try:
            saved = _read_snapshot(path, project_id, namespace, revision)
        except (CorruptReport, OSError, ValueError, KeyError, TypeError) as exc:
            raise ManifestIntegrityError(f"cannot freeze corrupt revision {revision}") from exc
        if outcome_version is None:
            outcome_version = saved.get("outcome_version")
        elif "outcome_version" in saved and saved["outcome_version"] != outcome_version:
            raise ValueError("report revision already belongs to a different outcome version")
        manifest_path = snapshot / "bundle_manifest.json"
        if manifest_path.exists() or manifest_path.is_symlink():
            _, existing_manifest, existing_manifest_raw, _ = _verify_frozen_bundle_unlocked(
                path, project_id, namespace, revision, recovering=True
            )
            if (
                existing_manifest.get("outcome_version") == outcome_version
                and existing_manifest["files"] == _manifest_entries(items)
            ):
                _update_snapshot_metadata_for_manifest(
                    snapshot, existing_manifest, existing_manifest_raw, outcome_version
                )
                return existing_manifest
            raise ValueError("frozen report manifest already exists with different content")
        if "frozen_manifest_sha256" in saved or "frozen_file_count" in saved:
            raise ManifestIntegrityError("previously frozen bundle manifest is missing")
        encoded_md = saved["markdown"].encode("utf-8")
        manifest = _write_frozen_bundle_files(
            snapshot,
            project_id,
            namespace,
            revision,
            saved["sha256"],
            len(encoded_md),
            outcome_version,
            items,
            metadata=saved,
        )
        _update_snapshot_metadata_for_manifest(
            snapshot, manifest, manifest_path.read_bytes(), outcome_version
        )
        return manifest


def verify_frozen_manifest(
    project_id,
    *,
    revision=None,
    namespace="default",
    root=None,
    data_dir=None,
):
    """Load and cryptographically verify `<revision>/bundle_manifest.json` and every frozen file.

    Raises `FileNotFoundError` when the project or requested revision does not exist,
    `ValueError` for syntactically invalid revisions, and `ManifestIntegrityError`
    on any missing, corrupt, or tampered manifest or frozen file inside an existing revision.
    """
    if revision is not None and (not isinstance(revision, str) or not re.fullmatch(r"[a-f0-9]{32}", revision)):
        raise ValueError("invalid report revision")
    path = _directory(project_id, namespace, _resolve_root(root, data_dir))
    if not path.exists():
        raise FileNotFoundError(f"no saved reports found for project {project_id}")
    with _lock(path):
        if revision is None:
            try:
                revision = _latest_revision(path)
            except CorruptReport as exc:
                raise ManifestIntegrityError(str(exc)) from exc
            if revision is None:
                raise FileNotFoundError(f"no published report revision for project {project_id}")
        return _verify_frozen_bundle_unlocked(path, project_id, namespace, revision)


def export_frozen_bundle(
    project_id,
    *,
    revision=None,
    delivery_mode="external_delivery",
    namespace="default",
    root=None,
    data_dir=None,
):
    """Export a hash-verified frozen report revision ZIP bundle (delegates to artifacts)."""
    from cyber_agent.reports.artifacts import export_frozen_bundle as _export

    return _export(
        project_id,
        revision=revision,
        delivery_mode=delivery_mode,
        namespace=namespace,
        root=root,
        data_dir=data_dir,
    )


def _draft_directory(project_id, run_id, namespace, data_dir):
    prefix = f"{project_id}/report/"
    generation = run_id.removeprefix(prefix)
    if not run_id.startswith(prefix) or not re.fullmatch(r"[a-f0-9]{32}", generation):
        raise ValueError("invalid report Run identity")
    project = _directory(project_id, namespace, data_dir)
    path = project / "drafts" / generation
    if (project / "drafts").is_symlink() or path.is_symlink():
        raise ValueError("invalid draft path")
    return project, path


def _read_draft(path, revision=None):
    if revision is None:
        revision = _latest_revision(path)
        if revision is None:
            return None
    elif not re.fullmatch(r"[a-f0-9]{32}", revision):
        raise CorruptReport("invalid draft revision")
    file = path / (revision + ".json")
    if not file.exists() or file.is_symlink() or file.stat().st_size > MAX_BYTES:
        raise CorruptReport("invalid draft file")
    value = json.loads(file.read_text(encoding="utf-8"))
    if value.get("revision") != revision:
        raise CorruptReport("draft revision mismatch")
    if hashlib.sha256(value.get("markdown", "").encode()).hexdigest() != value.get("sha256"):
        raise CorruptReport("draft checksum mismatch")
    return value


def load_report_draft(project_id, run_id, *, revision=None, namespace="default", data_dir=None):
    project, path = _draft_directory(project_id, run_id, namespace, data_dir)
    if not path.exists():
        return None
    with _lock(project):
        value = _read_draft(path, revision)
        if value and (value.get("project_id") != project_id or value.get("run_id") != run_id or value.get("namespace") != namespace):
            raise CorruptReport("draft owner mismatch")
        return value


def save_report_draft(project_id, run_id, section, order, markdown, *, call_id, attempt, namespace="default", data_dir=None):
    """Publish an immutable draft revision; retrying a call never appends twice."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", section) or not markdown.strip():
        raise ValueError("invalid draft section")
    project, path = _draft_directory(project_id, run_id, namespace, data_dir)
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    payload_hash = hashlib.sha256(json.dumps([section, order, markdown], ensure_ascii=False).encode()).hexdigest()
    revision = hashlib.sha256(f"{run_id}/{attempt}/{call_id}".encode()).hexdigest()[:32]
    with _lock(project, write=True):
        if (path / (revision + ".json")).exists():
            value = _read_draft(path, revision)
            if value.get("payload_hash") != payload_hash:
                raise ValueError("draft tool call already has another payload")
            _publish_revision(path, revision, value.get("parent_revision"))
            return value
        previous = _read_draft(path)
        sections = {s["id"]: s for s in (previous or {}).get("sections", [])}
        sections[section] = {"id": section, "order": order, "markdown": markdown}
        ordered = sorted(sections.values(), key=lambda s: (s["order"], s["id"]))
        document = "\n\n".join(s["markdown"].strip() for s in ordered) + "\n"
        value = {"project_id": project_id, "run_id": run_id, "namespace": namespace,
                 "parent_revision": (previous or {}).get("revision"),
                 "revision": revision, "payload_hash": payload_hash, "sections": ordered,
                 "markdown": document, "sha256": hashlib.sha256(document.encode()).hexdigest(),
                 "saved_at": datetime.now(timezone.utc).isoformat()}
        encoded = json.dumps(value, ensure_ascii=False).encode()
        if len(encoded) > MAX_BYTES:
            raise ValueError("draft too large")
        with _staging(path) as staging:
            staged = staging / (revision + ".json")
            _write(staged, encoded)
            os.rename(staged, path / staged.name)
            _sync(path)
        _publish_revision(path, revision, value["parent_revision"])
        return value
