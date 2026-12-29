#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""CyberA DAST Recon — Route Table Extractor.

Scans downloaded JavaScript bundles for static route-table literals of the form
``KEY:{name:"...",link:"/path"}`` and emits ``route_map.json`` for downstream
permission-tree reconstruction.

Usage:
    extract_route_map.py <JSDIR> <OUTDIR>
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

_ROUTE_ENTRY_PATTERN = re.compile(
    r'([A-Z_][A-Z0-9_]*)\s*:\s*\{\s*name\s*:\s*"([^"]*)"\s*,\s*link\s*:\s*"([^"]+)"'
)


def scan_route_tables(js_dir: Path) -> tuple[Path | None, dict[str, dict[str, str]]]:
    """Return the JS bundle with the largest route table using sorted deterministic tie-break."""
    selected_path: Path | None = None
    selected_map: dict[str, dict[str, str]] = {}

    for bundle_path in sorted(js_dir.glob("*.js")):
        try:
            content = bundle_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        matches = _ROUTE_ENTRY_PATTERN.findall(content)
        if len(matches) > len(selected_map):
            selected_map = {
                key: {"name": title, "link": link}
                for key, title, link in matches
            }
            selected_path = bundle_path

    return selected_path, selected_map


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Extract route-map tables from static JS bundles into route_map.json."
    )
    parser.add_argument("jsdir", help="Directory containing downloaded .js bundles")
    parser.add_argument("outdir", help="Output directory for route_map.json")
    args = parser.parse_args(argv)

    js_dir = Path(args.jsdir)
    out_dir = Path(args.outdir)
    out_dir.mkdir(parents=True, exist_ok=True)

    source_file, route_map = scan_route_tables(js_dir)
    if not route_map or source_file is None:
        print("[!] No routeMap pattern found in JS bundles; adjust regex or inspect manually.")
        return 1

    output_path = out_dir / "route_map.json"
    output_path.write_text(
        json.dumps(route_map, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(f"[+] Extracted {len(route_map)} routes from {source_file.name} -> {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
