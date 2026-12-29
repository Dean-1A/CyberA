"""Bounded ZIP ingestion; emit only regular files for REA archive staging.

No archive member is extracted or executed on the API host. Downloads use an
unguessable capability and require a live, namespace-local owning project.
"""

import errno
import os
import re
import secrets
import shutil
import stat
import struct
import tarfile
import zipfile
import zlib
from pathlib import Path
from urllib.parse import urlsplit

from sqlalchemy import select

from cyber_agent.core.errors import (
    DependencyUnavailable,
    InvalidInput,
    PayloadTooLarge,
    ResourceMissing,
    StorageExhausted,
)
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.scope import namespace

MAX_ZIP_BYTES = 20 * 1024**3
MAX_EXPANDED_BYTES = 40 * 1024**3
MAX_BODY_BYTES = MAX_ZIP_BYTES + 64 * 1024
MAX_ENTRIES = 2000
MAX_RATIO = 200
DISK_HEADROOM_BYTES = 1024**3
MATERIAL_PATH = "/home/user/materials"
URL_PREFIX = "/api/dast/materials/"
TOKEN = re.compile(r"^[a-f0-9]{64}$")


def root():
    return Path(os.getenv("CYBER_AGENT_DATA_DIR", "datas")) / "dast-materials"


def path_for(token):
    if not TOKEN.fullmatch(token):
        raise ResourceMissing("material not found")
    return root() / (token + ".tgz")


def token_from_url(url):
    parsed = urlsplit(url or "")
    token = parsed.path.removeprefix(URL_PREFIX)
    return (
        token if parsed.path.startswith(URL_PREFIX) and TOKEN.fullmatch(token) else None
    )


def public_base():
    value = os.getenv("CYBER_AGENT_PUBLIC_URL", "").rstrip("/")
    parsed = urlsplit(value)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        raise DependencyUnavailable("CYBER_AGENT_PUBLIC_URL must be a worker-reachable HTTP(S) origin for material uploads")
    return value


def discard(token):
    path = path_for(token)
    # Only server-generated fixed-format basenames beneath our storage root.
    if path.resolve().parent != root().resolve():
        raise RuntimeError("invalid material storage path")
    path.unlink(missing_ok=True)


def ensure_disk_space(path, additional_bytes):
    """Check the next write on its destination filesystem; no global reservation."""
    if shutil.disk_usage(path).free < additional_bytes + DISK_HEADROOM_BYTES:
        raise StorageExhausted("Insufficient disk space for material processing")


def normalize_zip(source, destination, *, storage_path=None):
    """Validate all metadata before streaming bounded, CRC-checked member data."""
    source.seek(0, 2)
    if source.tell() > MAX_ZIP_BYTES:
        raise PayloadTooLarge("ZIP exceeds 20 GiB")
    size = source.tell()
    source.seek(max(0, size - 65557))
    tail = source.read(65557)
    eocd = tail.rfind(b"PK\x05\x06")
    if eocd < 0 or len(tail) - eocd < 22:
        raise InvalidInput("Invalid material ZIP")
    _, disk, cd_disk, disk_entries, entries, cd_size, cd_offset, comment = (
        struct.unpack("<4s4H2LH", tail[eocd : eocd + 22])
    )
    directory_end = size - len(tail) + eocd
    # Read only fixed-size ZIP64 records before ZipFile allocates its directory.
    # Extensible ZIP64 EOCD records and split archives are deliberately unsupported.
    source.seek(max(0, directory_end - 20))
    locator = source.read(20)
    if locator[:4] == b"PK\x06\x07":
        _, locator_disk, offset64, disks = struct.unpack("<4sLQL", locator)
        if locator_disk or disks != 1 or offset64 + 56 != directory_end - 20:
            raise InvalidInput("Invalid ZIP64 locator")
        source.seek(offset64)
        record = source.read(56)
        if len(record) != 56:
            raise InvalidInput("Invalid ZIP64 directory")
        (
            signature,
            record_size,
            _,
            _,
            disk64,
            cd_disk64,
            disk_entries64,
            entries64,
            cd_size64,
            cd_offset64,
        ) = struct.unpack("<4sQ2H2L4Q", record)
        if signature != b"PK\x06\x06" or record_size != 44:
            raise InvalidInput("Unsupported ZIP64 directory")
        for legacy, actual, sentinel in (
            (disk, disk64, 0xFFFF),
            (cd_disk, cd_disk64, 0xFFFF),
            (disk_entries, disk_entries64, 0xFFFF),
            (entries, entries64, 0xFFFF),
            (cd_size, cd_size64, 0xFFFFFFFF),
            (cd_offset, cd_offset64, 0xFFFFFFFF),
        ):
            if legacy not in (actual, sentinel):
                raise InvalidInput("Inconsistent ZIP64 directory")
        disk, cd_disk, disk_entries, entries = (
            disk64,
            cd_disk64,
            disk_entries64,
            entries64,
        )
        cd_size, cd_offset = cd_size64, cd_offset64
        directory_end = offset64
    if (
        disk
        or cd_disk
        or disk_entries != entries
        or not 0 < entries <= MAX_ENTRIES
        or cd_size > 4 * 1024 * 1024
        or cd_offset + cd_size != directory_end
        or len(tail) - eocd != 22 + comment
    ):
        raise InvalidInput("ZIP central directory exceeds limits or uses unsupported multi-disk format")
    source.seek(0)
    try:
        with zipfile.ZipFile(source) as archive:
            members = archive.infolist()
            if not members or len(members) > MAX_ENTRIES:
                raise ValueError("ZIP must contain 1..2000 entries")
            names = set()
            files = set()
            total = 0
            for member in members:
                name = member.orig_filename
                parts = name.rstrip("/").split("/")
                mode = member.external_attr >> 16
                kind = stat.S_IFMT(mode)
                if (
                    not name
                    or len(name.encode("utf-8")) > 1024
                    or len(parts) > 32
                    or any(p in {"", ".", ".."} for p in parts)
                    or any(ord(c) < 32 or c in "\\:" for c in name)
                    or kind not in {0, stat.S_IFREG, stat.S_IFDIR}
                    or member.flag_bits & 1
                    or member.compress_type
                    not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
                ):
                    raise ValueError(
                        "ZIP contains an unsafe path, link, special file or unsupported encoding"
                    )
                canonical = "/".join(parts)
                if canonical in names:
                    raise ValueError("ZIP contains duplicate paths")
                names.add(canonical)
                if not member.is_dir():
                    files.add(canonical)
                total += member.file_size
                if total > MAX_EXPANDED_BYTES or member.file_size > MAX_RATIO * max(
                    member.compress_size, 1
                ):
                    raise ValueError(
                        "ZIP exceeds expanded size or compression ratio limits"
                    )
            if not files:
                raise ValueError("ZIP must contain at least one regular file")
            for name in names:
                parts = name.split("/")
                if any("/".join(parts[:i]) in files for i in range(1, len(parts))):
                    raise ValueError("ZIP has conflicting file and directory paths")
            if storage_path is not None:
                # ZIP is already staged. Budget only the new output, using its
                # validated expanded size plus gzip/tar metadata overhead.
                output_budget = total + total // 100 + len(members) * 4096 + 1024**2
                ensure_disk_space(storage_path, output_budget)
            with tarfile.open(fileobj=destination, mode="w:gz") as output:
                for member in members:
                    if member.is_dir():
                        continue
                    info = tarfile.TarInfo("materials/" + member.filename)
                    info.size = member.file_size
                    info.mode = 0o600
                    with archive.open(member) as data:
                        output.addfile(info, data)
                        # Force EOF/CRC verification including zero-length entries.
                        if data.read(1):
                            raise ValueError("ZIP member size mismatch")
    except (
        ValueError,
        zipfile.BadZipFile,
        NotImplementedError,
        RuntimeError,
        EOFError,
        zlib.error,
    ) as exc:
        raise InvalidInput(f"Invalid material ZIP: {exc}") from None


def save(source):
    base = public_base()
    token = secrets.token_hex(32)
    path = path_for(token)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        with path.open("xb") as output:
            os.chmod(path, 0o600)
            normalize_zip(source, output, storage_path=path.parent)
    except BaseException as exc:
        discard(token)
        if isinstance(exc, OSError) and exc.errno in {errno.ENOSPC, errno.EDQUOT}:
            raise StorageExhausted("Insufficient disk space for material conversion") from None
        raise
    return token, base + URL_PREFIX + token


def owned_path(conn, token):
    path = path_for(token)
    owner = conn.execute(
        select(t.projects.c.id)
        .join(
            t.investigation_projects,
            t.investigation_projects.c.project_id == t.projects.c.id,
        )
        .where(
            t.projects.c.namespace == namespace(conn),
            t.projects.c.project_type == "dast",
            t.investigation_projects.c.workspace_url.endswith(URL_PREFIX + token),
        )
    ).first()
    # is_file() follows links; a planted link must not serve another file.
    if owner is None or path.is_symlink() or not path.is_file():
        raise ResourceMissing("material not found")
    return path
