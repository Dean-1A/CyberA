#!/usr/bin/env python3
"""Deterministic inventory and safe layer extractor for DAST uploaded materials.

Scans /home/user/materials (and unpacked container rootfs / archives) to produce
a compact JSON map of container images, ExposedPorts, gateway/service configs,
native binaries, bytecode packages and JS bundles for REA static analysis.
Zero third-party dependencies (Python 3.10+ stdlib only).
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import struct
import sys
import tarfile
import zipfile
from pathlib import Path

MAX_SCAN_FILES = 5000
MAX_EXTRACT_BYTES = 8 * 1024**3
MAX_LAYER_ENTRIES = 25_000
ELF_MACHINES = {3: "x86", 40: "arm", 62: "x86_64", 183: "aarch64", 243: "riscv"}
CONFIG_PATTERNS = re.compile(
    r"(?:nginx|openresty|envoy|traefik|gateway|ingress|haproxy|httpd|lighttpd|uhttpd|"
    r"supervisord|application(?:-[\w-]+)?|bootstrap|routes?|openapi|swagger)"
    r"\.(?:conf|cfg|ya?ml|json|properties|toml|xml)$|\.proto$|Dockerfile$",
    re.IGNORECASE,
)
_HIGH_PRIORITY_DIRS = {
    "app", "apps", "opt", "srv", "www", "etc", "home", "root", "local",
    "service", "services", "workspace", "bin", "sbin", "boot-inf", "web-inf",
}
_LOW_PRIORITY_DIRS = {
    "lib", "lib64", "lib32", "share", "include", "dpkg", "cache", "man",
    "doc", "locale", "locales", "terminfo", "zoneinfo", "node_modules", "__pycache__",
}
_APP_ROOTFS_PREFIXES = ("app/", "opt/", "srv/", "var/", "usr/local/", "home/", "root/")


def _dir_priority(name: str) -> tuple[int, str]:
    low = name.lower()
    if low in _HIGH_PRIORITY_DIRS:
        return (0, low)
    if low in _LOW_PRIORITY_DIRS:
        return (2, low)
    return (1, low)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_rel(name: str) -> Path | None:
    cleaned = name.lstrip("/").replace("\\", "/")
    parts = [p for p in cleaned.split("/") if p and p != "."]
    if not parts or any(p == ".." for p in parts) or len(parts) > 48:
        return None
    return Path(*parts)


def _elf_info(head: bytes, path: Path) -> dict | None:
    if len(head) < 20 or head[:4] != b"\x7fELF":
        return None
    bits = 64 if head[4] == 2 else 32
    endian = "<" if head[5] == 1 else ">"
    _, machine = struct.unpack(f"{endian}HH", head[16:20])
    return {
        "format": "elf",
        "bits": bits,
        "arch": ELF_MACHINES.get(machine, f"machine_{machine}"),
        "size": path.stat().st_size,
        "sha256": _sha256(path),
    }


def _is_macho_magic(head: bytes) -> bool:
    if head[:4] in {b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"}:
        return True
    # 0xCAFEBABE is shared by Mach-O fat binaries (nfat_arch < 30) and Java .class
    # bytecode (minor:2 + major:2 where major >= 45).
    if head[:4] == b"\xca\xfe\xba\xbe" and len(head) >= 8:
        nfat_arch = int.from_bytes(head[4:8], "big")
        return 1 <= nfat_arch < 30
    return False


def _inspect_zip(path: Path) -> dict | None:
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()[:4000]
    except (OSError, zipfile.BadZipFile):
        return None
    name_set = set(names)
    suffix = path.suffix.lower()
    if "AndroidManifest.xml" in name_set or suffix == ".apk":
        kind = "apk"
    elif any(n.startswith("Payload/") and ".app/" in n for n in names) or suffix == ".ipa":
        kind = "ipa"
    elif any(n.startswith("BOOT-INF/") for n in names):
        kind = "spring_fatjar"
    elif any(n.startswith("WEB-INF/") for n in names) or suffix == ".war":
        kind = "war"
    elif suffix in {".jar", ".hap"}:
        kind = suffix.lstrip(".")
    else:
        return None
    return {"format": kind, "entries": len(names), "size": path.stat().st_size, "sha256": _sha256(path)}


def _extract_jar_configs(
    path: Path,
    dest: Path,
    budget: list[int],
    max_extract_bytes: int = MAX_EXTRACT_BYTES,
) -> list[str]:
    extracted: list[str] = []
    dest_root = dest.resolve()
    max_file_bytes = 32 * 1024**2
    try:
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist()[:MAX_LAYER_ENTRIES]:
                if info.is_dir():
                    continue
                if budget[0] >= max_extract_bytes:
                    break
                rel = _safe_rel(info.filename)
                if rel is None:
                    continue
                rel_str = rel.as_posix()
                if not (
                    rel_str.startswith(("BOOT-INF/classes/", "WEB-INF/"))
                    or CONFIG_PATTERNS.search(rel.name)
                ):
                    continue
                target = (dest_root / rel).resolve()
                if not target.is_relative_to(dest_root):
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                remaining_total = max_extract_bytes - budget[0]
                file_limit = min(max_file_bytes, remaining_total)
                written = 0
                exceeded_total = False
                exceeded_file = False
                with zf.open(info) as src, target.open("wb") as out:
                    while True:
                        chunk = src.read(65536)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > file_limit:
                            exceeded_total = written > remaining_total
                            exceeded_file = True
                            break
                        out.write(chunk)
                if exceeded_file:
                    target.unlink(missing_ok=True)
                    if exceeded_total:
                        break
                    continue
                budget[0] += written
                extracted.append(str(target))
    except (OSError, zipfile.BadZipFile):
        return extracted
    return extracted


def _ensure_parent_dirs(root_resolved: Path, target: Path) -> None:
    rel_parent = target.parent.relative_to(root_resolved)
    cur = root_resolved
    for part in rel_parent.parts:
        cur = cur / part
        if cur.is_symlink() or (cur.exists() and not cur.is_dir()):
            cur.unlink()
        cur.mkdir(exist_ok=True)


def _safe_extractfile(tf: tarfile.TarFile, member: tarfile.TarInfo):
    try:
        return tf.extractfile(member)
    except (KeyError, OSError, tarfile.TarError):
        return None


def _apply_layer_tar(
    layer_obj: io.BufferedReader | tarfile.ExFileObject,
    rootfs: Path,
    budget: list[int],
    warnings: list[str],
    max_extract_bytes: int = MAX_EXTRACT_BYTES,
) -> int:
    count = 0
    root_resolved = rootfs.resolve()
    with tarfile.open(fileobj=layer_obj, mode="r:*") as layer:
        for member in layer:
            count += 1
            if count > MAX_LAYER_ENTRIES:
                warnings.append("layer entry cap reached")
                break
            rel = _safe_rel(member.name)
            if rel is None:
                continue
            base = rel.name
            parent = (root_resolved / rel.parent).resolve()
            if not parent.is_relative_to(root_resolved):
                continue
            # OCI opaque whiteout clears inherited lower-layer siblings in parent.
            if base == ".wh..wh..opq":
                if parent.is_dir() and parent != root_resolved:
                    for child in list(parent.iterdir()):
                        if child.is_dir() and not child.is_symlink():
                            shutil.rmtree(child, ignore_errors=True)
                        else:
                            child.unlink(missing_ok=True)
                continue
            if base.startswith(".wh."):
                victim = (parent / base.removeprefix(".wh.")).resolve()
                if victim.is_relative_to(root_resolved) and victim != root_resolved:
                    if victim.is_dir() and not victim.is_symlink():
                        shutil.rmtree(victim, ignore_errors=True)
                    else:
                        victim.unlink(missing_ok=True)
                continue
            target = (root_resolved / rel).resolve()
            if not target.is_relative_to(root_resolved):
                continue
            if member.isdir():
                _ensure_parent_dirs(root_resolved, target)
                if target.is_symlink() or (target.exists() and not target.is_dir()):
                    target.unlink()
                target.mkdir(parents=True, exist_ok=True)
                continue
            if not member.isfile():
                continue  # Skip symlinks, hardlinks and device nodes for host/worker safety.
            if budget[0] + member.size > max_extract_bytes:
                warnings.append(f"extract byte budget reached at {rel.as_posix()}")
                break
            _ensure_parent_dirs(root_resolved, target)
            if target.is_symlink():
                target.unlink()
            elif target.is_dir():
                shutil.rmtree(target)
            src = layer.extractfile(member)
            if src is None:
                continue
            with src, target.open("wb") as out:
                shutil.copyfileobj(src, out)
            os.chmod(target, 0o600)
            budget[0] += member.size
    return count


def _collect_oci_leaf_manifests(
    tf: tarfile.TarFile,
    members: dict[str, tarfile.TarInfo],
    descriptors: list[dict],
    depth: int = 0,
) -> list[dict]:
    if depth > 3:
        return []
    leaves: list[dict] = []
    for desc in descriptors:
        if not isinstance(desc, dict):
            continue
        digest = str(desc.get("digest") or "").replace(":", "/")
        m_key = f"blobs/{digest}"
        if m_key not in members:
            continue
        m_file = _safe_extractfile(tf, members[m_key])
        if m_file is None:
            continue
        try:
            m_json = json.loads(m_file.read().decode("utf-8", errors="replace"))
        except ValueError:
            continue
        if not isinstance(m_json, dict):
            continue
        nested = m_json.get("manifests")
        if isinstance(nested, list) and nested:
            leaves.extend(_collect_oci_leaf_manifests(tf, members, nested, depth + 1))
        elif isinstance(m_json.get("layers"), list):
            leaves.append({"manifest": m_json, "platform": desc.get("platform") or {}})
    return leaves


def _build_image_record(
    path: Path,
    image_format: str,
    config_data: dict,
    layer_names: list[str],
    tf: tarfile.TarFile,
    members: dict[str, tarfile.TarInfo],
    extract_dir: Path | None,
    budget: list[int],
    warnings: list[str],
    *,
    index_suffix: str = "",
    file_sha256: str,
    repo_tags: list[str] | None = None,
    platform: dict | None = None,
    max_extract_bytes: int = MAX_EXTRACT_BYTES,
) -> dict:
    cfg = config_data.get("config") if isinstance(config_data.get("config"), dict) else {}
    exposed = sorted((cfg.get("ExposedPorts") or {}).keys()) if isinstance(cfg.get("ExposedPorts"), dict) else []
    env_list = cfg.get("Env") if isinstance(cfg.get("Env"), list) else []
    env_keys = sorted({str(item).split("=", 1)[0] for item in env_list if "=" in str(item)})[:64]
    info: dict = {
        "path": str(path),
        "format": image_format,
        "layers": len(layer_names),
        "exposed_ports": exposed,
        "entrypoint": cfg.get("Entrypoint") or [],
        "cmd": cfg.get("Cmd") or [],
        "working_dir": cfg.get("WorkingDir") or "",
        "env_keys": env_keys,
        "sha256": file_sha256,
    }
    if repo_tags:
        info["repo_tags"] = repo_tags
    if platform:
        info["platform"] = {k: v for k, v in platform.items() if k in {"os", "architecture", "variant"} and v}
    if extract_dir is not None and layer_names:
        slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", path.stem) + index_suffix
        rootfs = extract_dir / "images" / f"{file_sha256[:8]}_{slug}" / "rootfs"
        rootfs.mkdir(parents=True, exist_ok=True)
        for layer_name in layer_names:
            member = members.get(layer_name)
            if member is None:
                warnings.append(f"missing image layer: {layer_name}")
                continue
            layer_stream = _safe_extractfile(tf, member)
            if layer_stream is not None:
                with layer_stream:
                    _apply_layer_tar(
                        layer_stream, rootfs, budget, warnings, max_extract_bytes=max_extract_bytes
                    )
        info["extracted_rootfs"] = str(rootfs)
    return info


def _inspect_container_tar(
    path: Path,
    extract_dir: Path | None,
    budget: list[int],
    warnings: list[str],
    max_extract_bytes: int = MAX_EXTRACT_BYTES,
) -> list[dict]:
    if path.suffix.lower() not in {".tar", ".tgz", ".gz"} and "image" not in path.name.lower():
        return []
    try:
        tf = tarfile.open(path, mode="r:*")
    except (OSError, tarfile.TarError):
        return []
    results: list[dict] = []
    with tf:
        members = {m.name.lstrip("./"): m for m in tf.getmembers() if m.isfile() or m.islnk()}
        if "manifest.json" in members:
            raw = _safe_extractfile(tf, members["manifest.json"])
            try:
                manifest = json.loads(raw.read().decode("utf-8", errors="replace")) if raw else []
            except ValueError:
                manifest = []
            entries = [e for e in manifest if isinstance(e, dict)] if isinstance(manifest, list) else []
            if not entries:
                return []
            file_sha = _sha256(path)
            for idx, entry in enumerate(entries):
                cfg_name = str(entry.get("Config") or "").lstrip("./")
                layer_names = [str(x).lstrip("./") for x in (entry.get("Layers") or [])]
                config_data: dict = {}
                if cfg_name in members and (cfg_file := _safe_extractfile(tf, members[cfg_name])):
                    try:
                        config_data = json.loads(cfg_file.read().decode("utf-8", errors="replace"))
                    except ValueError:
                        config_data = {}
                suffix = "" if len(entries) == 1 else f"_{idx}"
                tags = [str(t) for t in (entry.get("RepoTags") or []) if isinstance(t, str)]
                results.append(
                    _build_image_record(
                        path,
                        "docker_save",
                        config_data,
                        layer_names,
                        tf,
                        members,
                        extract_dir,
                        budget,
                        warnings,
                        index_suffix=suffix,
                        file_sha256=file_sha,
                        repo_tags=tags or None,
                        max_extract_bytes=max_extract_bytes,
                    )
                )
        elif "index.json" in members and "oci-layout" in members:
            raw = _safe_extractfile(tf, members["index.json"])
            try:
                index = json.loads(raw.read().decode("utf-8", errors="replace")) if raw else {}
            except ValueError:
                index = {}
            top_manifests = index.get("manifests") if isinstance(index, dict) else None
            if not isinstance(top_manifests, list) or not top_manifests:
                return []
            leaves = _collect_oci_leaf_manifests(tf, members, top_manifests)
            if not leaves:
                return []
            file_sha = _sha256(path)
            for idx, leaf in enumerate(leaves):
                m_json = leaf["manifest"]
                c_digest = str((m_json.get("config") or {}).get("digest") or "").replace(":", "/")
                config_data = {}
                if f"blobs/{c_digest}" in members and (c_file := _safe_extractfile(tf, members[f"blobs/{c_digest}"])):
                    try:
                        config_data = json.loads(c_file.read().decode("utf-8", errors="replace"))
                    except ValueError:
                        config_data = {}
                layer_names = [
                    "blobs/" + str(layer.get("digest") or "").replace(":", "/")
                    for layer in (m_json.get("layers") or [])
                    if isinstance(layer, dict)
                ]
                suffix = "" if len(leaves) == 1 else f"_{idx}"
                results.append(
                    _build_image_record(
                        path,
                        "oci_archive",
                        config_data,
                        layer_names,
                        tf,
                        members,
                        extract_dir,
                        budget,
                        warnings,
                        index_suffix=suffix,
                        file_sha256=file_sha,
                        platform=leaf.get("platform") or None,
                        max_extract_bytes=max_extract_bytes,
                    )
                )
    return results


def _should_extract_nested_jar(fpath: Path, root: Path, *, is_rootfs: bool) -> bool:
    if not is_rootfs:
        return True
    try:
        rel = fpath.relative_to(root).as_posix().lower()
    except ValueError:
        return False
    return rel.startswith(_APP_ROOTFS_PREFIXES) or "/" not in rel


def scan_materials(input_dir: Path, extract_dir: Path | None = None, *, max_extract_bytes: int = MAX_EXTRACT_BYTES) -> dict:
    if not input_dir.is_dir():
        raise ValueError(f"input directory does not exist: {input_dir}")
    if extract_dir is not None:
        extract_dir.mkdir(parents=True, exist_ok=True)
    budget = [0]
    images: list[dict] = []
    binaries: list[dict] = []
    packages: list[dict] = []
    configs: list[str] = []
    frontend_bundles: list[str] = []
    warnings: list[str] = []
    scanned = 0

    def walk_tree(root: Path, *, allow_container_extract: bool, is_rootfs: bool = False) -> None:
        nonlocal scanned
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames.sort(key=_dir_priority)
            for fname in sorted(filenames):
                if scanned >= MAX_SCAN_FILES:
                    if "scan file cap reached" not in warnings:
                        warnings.append("scan file cap reached")
                    return
                fpath = Path(dirpath) / fname
                if fpath.is_symlink() or not fpath.is_file():
                    continue
                scanned += 1
                if allow_container_extract:
                    imgs = _inspect_container_tar(
                        fpath, extract_dir, budget, warnings, max_extract_bytes=max_extract_bytes
                    )
                    if imgs:
                        images.extend(imgs)
                        for img in imgs:
                            if img.get("extracted_rootfs"):
                                walk_tree(Path(img["extracted_rootfs"]), allow_container_extract=False, is_rootfs=True)
                        continue
                try:
                    with fpath.open("rb") as fh:
                        head = fh.read(32)
                except OSError:
                    continue
                if elf := _elf_info(head, fpath):
                    binaries.append({"path": str(fpath), **elf})
                    continue
                if head[:2] == b"MZ":
                    binaries.append({"path": str(fpath), "format": "pe", "size": fpath.stat().st_size, "sha256": _sha256(fpath)})
                    continue
                if _is_macho_magic(head):
                    binaries.append({"path": str(fpath), "format": "macho", "size": fpath.stat().st_size, "sha256": _sha256(fpath)})
                    continue
                if head[:4] == b"\x00asm":
                    binaries.append({"path": str(fpath), "format": "wasm", "size": fpath.stat().st_size, "sha256": _sha256(fpath)})
                    continue
                if head[:4] in {b"hsqs", b"sqsh"}:
                    packages.append({"path": str(fpath), "format": "squashfs", "size": fpath.stat().st_size, "sha256": _sha256(fpath)})
                    continue
                if head[:6] in {b"070701", b"070702"}:
                    packages.append({"path": str(fpath), "format": "cpio", "size": fpath.stat().st_size, "sha256": _sha256(fpath)})
                    continue
                if fpath.suffix.lower() == ".asar":
                    packages.append({"path": str(fpath), "format": "asar", "size": fpath.stat().st_size, "sha256": _sha256(fpath)})
                    continue
                if head[:4] == b"PK\x03\x04" and (pkg := _inspect_zip(fpath)):
                    item = {"path": str(fpath), **pkg}
                    if (
                        extract_dir is not None
                        and pkg["format"] in {"spring_fatjar", "war"}
                        and _should_extract_nested_jar(fpath, root, is_rootfs=is_rootfs)
                    ):
                        jar_slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", fpath.name)
                        jar_out = extract_dir / "packages" / f"{pkg['sha256'][:8]}_{jar_slug}"
                        extracted = _extract_jar_configs(
                            fpath, jar_out, budget, max_extract_bytes=max_extract_bytes
                        )
                        if extracted:
                            item["extracted_dir"] = str(jar_out)
                            configs.extend(extracted[:100])
                    packages.append(item)
                    continue
                if CONFIG_PATTERNS.search(fname):
                    configs.append(str(fpath))
                elif fpath.suffix.lower() in {".js", ".mjs", ".cjs"} or fname.endswith(".js.map"):
                    frontend_bundles.append(str(fpath))

    walk_tree(input_dir, allow_container_extract=True, is_rootfs=False)
    return {
        "input_dir": str(input_dir),
        "extract_dir": str(extract_dir) if extract_dir else None,
        "scanned_files": scanned,
        "extracted_bytes": budget[0],
        "summary_counts": {
            "images": len(images),
            "binaries": len(binaries),
            "packages": len(packages),
            "configs": len(configs),
            "frontend_bundles": len(frontend_bundles),
        },
        "images": images[:50],
        "binaries": binaries[:200],
        "packages": packages[:200],
        "configs": sorted(dict.fromkeys(configs))[:200],
        "frontend_bundles": frontend_bundles[:200],
        "warnings": warnings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inventory and unpack DAST material archives for REA.")
    parser.add_argument("--input", default="/home/user/materials", type=Path)
    parser.add_argument("--extract-dir", default=None, type=Path)
    parser.add_argument("--output", default=None, type=Path)
    parser.add_argument("--max-extract-bytes", type=int, default=MAX_EXTRACT_BYTES)
    args = parser.parse_args(argv)
    try:
        report = scan_materials(args.input, args.extract_dir, max_extract_bytes=max(1024**2, args.max_extract_bytes))
    except (OSError, ValueError) as exc:
        print(f"inventory_materials: {exc}", file=sys.stderr)
        return 2
    payload = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload, encoding="utf-8")
    else:
        sys.stdout.write(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
