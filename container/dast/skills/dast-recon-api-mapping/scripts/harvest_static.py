#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""CyberA DAST Recon — Static SPA Bundle Harvester.

Downloads an entry HTML document, recursively expands webpack and Vite chunk
manifests (including multi-micro-frontend publicPath setups without local
filename collisions), and statically extracts candidate API endpoints and
frontend routes.

Usage:
    harvest_static.py <BASE_URL> <OUTDIR>

Standard library only. TLS verification is intentionally relaxed for internal
and self-signed authorized test targets.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import ssl
import threading
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

_SSL_CONTEXT = ssl.create_default_context()
_SSL_CONTEXT.check_hostname = False
_SSL_CONTEXT.verify_mode = ssl.CERT_NONE
_USER_AGENT = "Mozilla/5.0 (compatible; CyberA-Recon/1.0)"

_PUBLIC_PATH_RE = re.compile(r'(?:\.p|publicPath)\s*=\s*"([^"]*)"')
_WEBPACK_MAP_TAIL_RE = re.compile(r'\}\[[A-Za-z_$]\]\s*\+\s*"\.js"')
_WEBPACK_PAIR_RE = re.compile(r'(\d+)\s*:\s*"([0-9a-fA-F]{6,16})"')
_VITE_ASSET_RE = re.compile(r'"(assets/[^"]+\.js)"')

_API_HINT_RE = re.compile(
    r"/(?:api|rest|service|services|gateway|graphql|v\d|web|admin|backend|open)\b",
    re.IGNORECASE,
)
_STATIC_ASSET_RE = re.compile(
    r"\.(?:js|css|png|jpe?g|svg|gif|woff2?|ttf|ico|map|json|mp4|webp)(?:\?|$)",
    re.IGNORECASE,
)
_QUOTED_PATH_RE = re.compile(r"""["'`](/[A-Za-z0-9_\-./{}$:]+)["'`]""")
_CONCAT_PATH_RE = re.compile(r"""["'](/[A-Za-z0-9_\-./]+/)["']\s*\+""")
_ROUTE_PROP_RE = re.compile(
    r"""(?:path|to|redirect|href)\s*:\s*["'](/[A-Za-z0-9_\-/:]*)["']"""
)


def fetch(url: str, binary: bool = False) -> tuple[bytes | str, int]:
    """Fetch a URL and return ``(payload, http_status)`` without raising on HTTP errors."""
    request = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    try:
        with urllib.request.urlopen(request, context=_SSL_CONTEXT, timeout=25) as resp:
            raw = resp.read()
            payload: bytes | str = raw if binary else raw.decode("utf-8", errors="ignore")
            return payload, getattr(resp, "status", 200)
    except Exception as exc:
        status = int(getattr(exc, "code", 0) or 0)
        return (b"" if binary else ""), status


def origin_of(url: str) -> str:
    """Return ``scheme://netloc`` for an absolute URL."""
    parts = urllib.parse.urlparse(url)
    return f"{parts.scheme}://{parts.netloc}"


def local_chunk_path(jsdir: str, url: str, used_names: dict[str, str]) -> str | None:
    """Compute a collision-free local file path for a downloaded JS asset."""
    filename = os.path.basename(urllib.parse.urlparse(url).path)
    if not filename.endswith(".js"):
        return None
    if filename not in used_names or used_names[filename] == url:
        used_names[filename] = url
        return os.path.join(jsdir, filename)
    digest = hashlib.sha1(url.encode("utf-8")).hexdigest()[:8]
    disambiguated = f"{digest}_{filename}"
    used_names[disambiguated] = url
    return os.path.join(jsdir, disambiguated)


def _reverse_braced_block(text: str, closing_pos: int) -> str:
    """Walk backward from a ``}`` to its matching ``{``."""
    depth = 0
    cursor = closing_pos
    while cursor >= 0:
        ch = text[cursor]
        if ch == "}":
            depth += 1
        elif ch == "{":
            depth -= 1
            if depth == 0:
                return text[cursor : closing_pos + 1]
        cursor -= 1
    return ""


def parse_chunk_maps(js_text: str) -> list[tuple[list[str], dict[str, str]]]:
    """Discover webpack hash maps and Vite asset paths embedded in a JS bundle."""
    discovered: list[tuple[list[str], dict[str, str]]] = []
    public_paths = _PUBLIC_PATH_RE.findall(js_text)
    for match in _WEBPACK_MAP_TAIL_RE.finditer(js_text):
        body = _reverse_braced_block(js_text, match.start())
        pairs = _WEBPACK_PAIR_RE.findall(body)
        if pairs:
            discovered.append((public_paths, dict(pairs)))
    for vite_asset in _VITE_ASSET_RE.findall(js_text):
        discovered.append((["/"], {"__vite__": vite_asset}))
    return discovered


def chunk_urls(base: str, js_text: str) -> set[str]:
    """Reconstruct candidate absolute chunk URLs referenced by ``js_text``."""
    base_origin = origin_of(base)
    urls: set[str] = set()
    for public_paths, mapping in parse_chunk_maps(js_text):
        prefixes = public_paths or ["/assets/", "/"]
        for chunk_id, chunk_hash in mapping.items():
            if chunk_id == "__vite__":
                urls.add(urllib.parse.urljoin(base_origin + "/", chunk_hash))
                continue
            for raw_prefix in prefixes:
                if raw_prefix.startswith(("http://", "https://")):
                    prefix = raw_prefix
                    root = ""
                else:
                    prefix = raw_prefix if raw_prefix.startswith("/") else f"/{raw_prefix}"
                    root = base_origin
                if not prefix.endswith("/"):
                    prefix += "/"
                urls.add(f"{root}{prefix}{chunk_id}.{chunk_hash}.js")
    return urls


def extract_endpoints(js_text: str) -> tuple[set[str], set[str]]:
    """Split candidate path literals into API-like endpoints and other paths."""
    candidates = set(_QUOTED_PATH_RE.findall(js_text)) | set(_CONCAT_PATH_RE.findall(js_text))
    api_paths: set[str] = set()
    other_paths: set[str] = set()
    for path in candidates:
        if _STATIC_ASSET_RE.search(path):
            continue
        is_api = bool(_API_HINT_RE.search(path))
        if path.count("/") < 2 and not is_api:
            continue
        (api_paths if is_api else other_paths).add(path)
    return api_paths, other_paths


def extract_routes(js_text: str) -> set[str]:
    """Extract candidate SPA route definitions from JS object properties."""
    return {
        route
        for route in _ROUTE_PROP_RE.findall(js_text)
        if not _STATIC_ASSET_RE.search(route) and not _API_HINT_RE.search(route)
    }


def _collect_html_scripts(base_url: str, html: str) -> set[str]:
    refs = set(re.findall(r'<script[^>]+src="([^"]+\.js[^"]*)"', html))
    refs |= set(re.findall(r'(?:src|href)="([^"]*\.js)"', html))
    return {
        ref if ref.startswith(("http://", "https://")) else urllib.parse.urljoin(base_url, ref)
        for ref in refs
    }


def _write_lines(target: Path, items: set[str] | list[str]) -> None:
    target.write_text("\n".join(sorted(items)), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Harvest SPA JS bundles and extract static API endpoints and routes."
    )
    parser.add_argument("base_url", help="Entry URL of the authorized target")
    parser.add_argument("outdir", help="Output directory for JS bundles and text reports")
    args = parser.parse_args(argv)

    base = args.base_url
    if not base.startswith(("http://", "https://")):
        base = f"https://{base}"

    out_dir = Path(args.outdir)
    js_dir = out_dir / "js"
    js_dir.mkdir(parents=True, exist_ok=True)

    print(f"[*] Entry URL: {base}")
    html_text, _ = fetch(base, binary=False)
    assert isinstance(html_text, str)
    (out_dir / "index.html").write_text(html_text, encoding="utf-8")

    seed_urls = _collect_html_scripts(base, html_text)
    print(f"[*] Seed scripts referenced in HTML: {len(seed_urls)}")

    downloaded: dict[str, str] = {}
    used_names: dict[str, str] = {}
    guard = threading.Lock()

    def download_one(url: str) -> str | None:
        with guard:
            if url in downloaded:
                return downloaded[url]
        raw, status = fetch(url, binary=True)
        if status != 200 or not isinstance(raw, bytes) or not raw:
            return None
        if raw[:16].lstrip().startswith(b"<"):
            return None
        with guard:
            dest = local_chunk_path(str(js_dir), url, used_names)
            if not dest:
                return None
            Path(dest).write_bytes(raw)
            downloaded[url] = dest
            return dest

    with ThreadPoolExecutor(max_workers=20) as pool:
        list(pool.map(download_one, seed_urls))

    visited_urls = set(downloaded.keys())
    frontier = list(downloaded.values())
    for wave in range(1, 7):
        if not frontier:
            break
        pending: set[str] = set()
        for local_path in frontier:
            try:
                src = Path(local_path).read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for candidate in chunk_urls(base, src):
                if candidate not in visited_urls:
                    pending.add(candidate)
        visited_urls |= pending
        if not pending:
            break
        print(f"[*] Wave {wave}: discovered {len(pending)} manifest chunks")
        prev_paths = set(downloaded.values())
        with ThreadPoolExecutor(max_workers=24) as pool:
            list(pool.map(download_one, pending))
        frontier = [p for p in downloaded.values() if p not in prev_paths]

    manifest_urls: set[str] = set()
    for local_path in list(downloaded.values()):
        try:
            manifest_urls |= chunk_urls(base, Path(local_path).read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            continue

    missing_urls = [u for u in manifest_urls if u not in downloaded]
    if missing_urls:
        with ThreadPoolExecutor(max_workers=24) as pool:
            list(pool.map(download_one, missing_urls))
        unresolved = [u for u in manifest_urls if u not in downloaded]
        print(
            f"[*] Manifest summary: total={len(manifest_urls)} "
            f"downloaded={len(downloaded)} unreachable={len(unresolved)}"
        )

    print(f"[+] Total JS bundles saved: {len(downloaded)}")

    api_paths: set[str] = set()
    other_paths: set[str] = set()
    routes: set[str] = set()
    for local_path in downloaded.values():
        try:
            src = Path(local_path).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        api_hits, other_hits = extract_endpoints(src)
        api_paths |= api_hits
        other_paths |= other_hits
        routes |= extract_routes(src)

    _write_lines(out_dir / "api_static.txt", api_paths)
    _write_lines(out_dir / "paths_other.txt", other_paths)
    _write_lines(out_dir / "routes.txt", routes)
    _write_lines(out_dir / "chunkmap.txt", {os.path.basename(u) for u in manifest_urls})

    print(f"[+] API endpoints: {len(api_paths)} (api_static.txt)")
    print(f"[+] Other paths:   {len(other_paths)} (paths_other.txt)")
    print(f"[+] Route paths:   {len(routes)} (routes.txt)")
    print(f"[+] Output dir:    {out_dir}")
    print(
        "\n[next] Inspect the three client gates (references/three-gates.md), "
        "populate config.json, then run: node runtime_harvest.js config.json"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
