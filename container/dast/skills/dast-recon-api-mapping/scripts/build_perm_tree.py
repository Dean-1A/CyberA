#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""CyberA DAST Recon — Permission Tree & Stub Builder.

Locates frontend ``userRouteAuth`` declarations in bundled JS, resolves bundler
symbol aliases against ``route_map.json``, infers parent-child permission
hierarchies from code prefixes, emits permissive stub payloads, and optionally
merges generated stubs and routes into ``config.json``.

Usage:
    build_perm_tree.py <JSDIR> <OUTDIR> [--config recon/config.json] [--role SUPER_ADMIN]
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

# Optional site-specific overrides when editing a task-local copy of this script.
DEFAULT_ROOTS: list[str] = []
DEFAULT_PREFIX_PARENT: dict[str, str] = {}
DEFAULT_EXTRA_PARENT: dict[str, str] = {}

_AUTH_ASSIGN_RE = re.compile(r"(?:\b[\w$]+\.)?userRouteAuth\s*=\s*\{")
_ALIAS_BINDING_RE = re.compile(
    r"\b([A-Za-z_$][\w$]*)\s*=\s*[A-Za-z_$][\w$]*\.([A-Z_0-9]+)\b"
)
_AUTH_ITEM_RE = re.compile(
    r"([A-Z_][A-Z_0-9]*)\s*:\s*\{[^{}]*?url\s*:\s*([^,}]+)"
    r"(?:[^{}]*?control\s*:\s*(\[[^\]]*\]|[^,}]+))?[^{}]*\}"
)
_PERM_STUB_RE = re.compile(r"permissions/all|role_permissions")


def _scan_braced_object(source: str, open_index: int) -> str:
    """Slice a balanced ``{...}`` literal starting at ``open_index``, ignoring quoted braces."""
    if open_index < 0 or open_index >= len(source) or source[open_index] != "{":
        return ""
    nesting = 0
    quote_char: str | None = None
    escaped = False
    for pos in range(open_index, len(source)):
        ch = source[pos]
        if quote_char is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote_char:
                quote_char = None
            continue
        if ch in ('"', "'", "`"):
            quote_char = ch
        elif ch == "{":
            nesting += 1
        elif ch == "}":
            nesting -= 1
            if nesting == 0:
                return source[open_index : pos + 1]
    return ""


def find_auth_file(jsdir: str) -> str | None:
    """Return the JS bundle path containing the largest ``userRouteAuth`` object."""
    best_path: Path | None = None
    best_size = 0
    for candidate in sorted(Path(jsdir).glob("*.js")):
        try:
            text = candidate.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        match = _AUTH_ASSIGN_RE.search(text)
        if not match:
            continue
        block = _scan_braced_object(text, match.end() - 1)
        weight = len(block) if block else len(text)
        if weight > best_size:
            best_path = candidate
            best_size = weight
    return str(best_path) if best_path is not None else None


def parse_aliases(window: str) -> dict[str, str]:
    """Collect short bundler variable bindings such as ``r1=o.DASHBOARD``."""
    return {m.group(1): m.group(2) for m in _ALIAS_BINDING_RE.finditer(window)}


def resolve_ref(token: str, aliases: dict[str, str], route_map: dict[str, Any]) -> str:
    """Resolve a literal string, bundler alias, or dotted constant against ``route_map``."""
    cleaned = token.strip()
    if len(cleaned) >= 2 and cleaned[0] == '"' and cleaned[-1] == '"':
        try:
            return str(json.loads(cleaned))
        except ValueError:
            return cleaned[1:-1]
    if len(cleaned) >= 2 and cleaned[0] == "'" and cleaned[-1] == "'":
        return cleaned[1:-1]
    if cleaned in aliases:
        symbol = aliases[cleaned]
        entry = route_map.get(symbol)
        return entry.get("link", symbol) if isinstance(entry, dict) else symbol
    if "." in cleaned:
        symbol = cleaned.rsplit(".", 1)[-1]
        if symbol in route_map and isinstance(route_map[symbol], dict):
            return route_map[symbol].get("link", symbol)
    return cleaned


def parse_user_route_auth(
    source: str,
    route_map: dict[str, Any],
) -> tuple[str | None, dict[str, dict[str, Any]]]:
    """Extract ``userRouteAuth`` entries and resolve route links + control permissions."""
    match = _AUTH_ASSIGN_RE.search(source)
    if not match:
        return None, {}
    block = _scan_braced_object(source, match.end() - 1)
    if not block:
        return None, {}

    context_lo = max(0, match.start() - 8192)
    context_hi = min(len(source), match.end() + len(block) + 4096)
    aliases = parse_aliases(source[context_lo:context_hi])

    parsed: dict[str, dict[str, Any]] = {}
    for item in _AUTH_ITEM_RE.finditer(block):
        code = item.group(1)
        resolved_url = resolve_ref(item.group(2), aliases, route_map)
        controls: list[str] = []
        raw_ctrl = item.group(3)
        if raw_ctrl:
            stripped = raw_ctrl.strip()
            symbols = (
                re.findall(r"[A-Za-z_$][\w$]*", stripped)
                if stripped.startswith("[")
                else [stripped]
            )
            controls = [aliases.get(sym, sym) for sym in symbols]
        parsed[code] = {"code": code, "url": resolved_url, "control": controls}
    return block, parsed


def _derive_hierarchy(
    entries: dict[str, dict[str, Any]],
    roots: list[str],
    prefix_parent: dict[str, str],
    extra_parent: dict[str, str],
) -> tuple[list[str], dict[str, str]]:
    derived_prefixes = dict(prefix_parent)
    ordered_codes = sorted(entries.keys(), key=len)
    for child in ordered_codes:
        for parent in ordered_codes:
            if parent != child and child.startswith(f"{parent}_"):
                derived_prefixes.setdefault(f"{parent}_", parent)

    derived_roots = list(roots)
    if not derived_roots:
        for code in sorted(entries.keys()):
            if code in extra_parent:
                continue
            has_parent = any(
                code.startswith(prefix) and prefix != f"{code}_"
                for prefix in derived_prefixes
            )
            if not has_parent:
                derived_roots.append(code)
    return derived_roots, derived_prefixes


def parent_of(
    code: str,
    roots: list[str],
    prefix_parent: dict[str, str],
    extra_parent: dict[str, str],
) -> str | None:
    """Resolve the direct parent of ``code`` using explicit overrides or longest prefix."""
    if code in extra_parent:
        return extra_parent[code]
    if code in roots:
        return None
    matched_prefix = ""
    matched_parent: str | None = None
    for prefix, parent in prefix_parent.items():
        if code.startswith(prefix) and parent != code and len(prefix) > len(matched_prefix):
            matched_prefix = prefix
            matched_parent = parent
    return matched_parent


def build_tree(
    entries: dict[str, dict[str, Any]],
    roots: list[str] | None = None,
    prefix_parent: dict[str, str] | None = None,
    extra_parent: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Construct nested permission-tree nodes suitable for ``permissions/all`` stubs."""
    base_roots = list(DEFAULT_ROOTS if roots is None else roots)
    base_prefixes = dict(DEFAULT_PREFIX_PARENT if prefix_parent is None else prefix_parent)
    base_extras = dict(DEFAULT_EXTRA_PARENT if extra_parent is None else extra_parent)
    eff_roots, eff_prefixes = _derive_hierarchy(entries, base_roots, base_prefixes, base_extras)

    children_map: dict[str, list[str]] = {code: [] for code in entries}
    for code in entries:
        par = parent_of(code, eff_roots, eff_prefixes, base_extras)
        if par is not None:
            children_map.setdefault(par, []).append(code)

    root_lookup = set(eff_roots)

    def render_node(code: str, ancestors: frozenset[str]) -> dict[str, Any]:
        node: dict[str, Any] = {
            "code": code,
            "position": "top" if code in root_lookup else "left",
            "name": code,
        }
        kids = [c for c in sorted(children_map.get(code, ())) if c not in ancestors]
        if kids:
            node["children"] = [render_node(c, ancestors | {c}) for c in kids]
        return node

    forest = [
        render_node(root, frozenset({root}))
        for root in eff_roots
        if root in entries or children_map.get(root)
    ]
    orphans = sorted(
        code
        for code in entries
        if code not in root_lookup
        and parent_of(code, eff_roots, eff_prefixes, base_extras) is None
    )
    for orphan in orphans:
        forest.append(render_node(orphan, frozenset({orphan})))
    return forest


def flat_codes(nodes: list[dict[str, Any]]) -> list[str]:
    """Flatten every permission code in pre-order traversal."""
    result: list[str] = []
    for node in nodes:
        result.append(node["code"])
        children = node.get("children")
        if children:
            result.extend(flat_codes(children))
    return result


def _split_regex_alternatives(expr: str) -> list[str]:
    """Split a regex string on top-level ``|`` outside parentheses and escapes."""
    branches: list[str] = []
    buf: list[str] = []
    paren_depth = 0
    escaped = False
    for ch in expr:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\":
            buf.append(ch)
            escaped = True
            continue
        if ch == "(":
            paren_depth += 1
            buf.append(ch)
        elif ch == ")":
            paren_depth = max(0, paren_depth - 1)
            buf.append(ch)
        elif ch == "|" and paren_depth == 0:
            branches.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    branches.append("".join(buf))
    return branches


def _gather_routes(entries: dict[str, dict[str, Any]], route_map: dict[str, Any]) -> list[str]:
    ordered: list[str] = []
    seen: set[str] = set()
    for item in entries.values():
        url = item.get("url")
        if isinstance(url, str) and url.startswith("/") and url not in seen:
            seen.add(url)
            ordered.append(url)
    for item in route_map.values():
        link = item.get("link") if isinstance(item, dict) else None
        if isinstance(link, str) and link.startswith("/") and link not in seen:
            seen.add(link)
            ordered.append(link)
    return ordered


def _patch_config(
    cfg_path: Path,
    perm_all_body: dict[str, Any],
    role_perm_body: dict[str, Any],
    entries: dict[str, dict[str, Any]],
    route_map: dict[str, Any],
) -> int:
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    preserved_stubs: list[dict[str, Any]] = []
    for stub in cfg.get("stubs") or []:
        pattern = str(stub.get("match") or "")
        if not _PERM_STUB_RE.search(pattern):
            preserved_stubs.append(stub)
            continue
        remaining = [
            branch
            for branch in _split_regex_alternatives(pattern)
            if branch and not _PERM_STUB_RE.search(branch)
        ]
        if remaining:
            preserved_stubs.append({**stub, "match": "|".join(remaining)})

    cfg["stubs"] = [
        {"match": "permissions/all", "body": perm_all_body},
        {"match": "role_permissions", "body": role_perm_body},
        *preserved_stubs,
    ]

    routes = list(cfg.get("routes") or [])
    known = set(routes)
    for route in _gather_routes(entries, route_map):
        if route not in known:
            known.add(route)
            routes.append(route)
    cfg["routes"] = routes

    cfg_path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    return len(routes)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Reconstruct SPA permission tree stubs from frontend auth bundles."
    )
    parser.add_argument("jsdir", help="Directory containing downloaded JS chunks")
    parser.add_argument("outdir", help="Directory for generated permission artifacts")
    parser.add_argument("--config", help="Optional config.json to patch stubs and routes")
    parser.add_argument(
        "--role",
        default="SUPER_ADMIN",
        help="role_type value written into role_permissions_stub.json",
    )
    args = parser.parse_args(argv)

    out_dir = Path(args.outdir)
    out_dir.mkdir(parents=True, exist_ok=True)

    route_map_file = out_dir / "route_map.json"
    if route_map_file.is_file():
        route_map = json.loads(route_map_file.read_text(encoding="utf-8"))
    else:
        print("[*] route_map.json not found — run extract_route_map.py first if aliases exist.")
        route_map = {}

    auth_file = find_auth_file(args.jsdir)
    if not auth_file:
        print("[!] Could not locate a userRouteAuth module in JS directory.")
        return 1

    print(f"[*] Auth bundle: {Path(auth_file).name}")
    source = Path(auth_file).read_text(encoding="utf-8", errors="ignore")
    _, entries = parse_user_route_auth(source, route_map)
    if not entries:
        print("[!] Found userRouteAuth marker but extracted zero entries; refine regex.")
        return 1

    tree = build_tree(entries, DEFAULT_ROOTS, DEFAULT_PREFIX_PARENT, DEFAULT_EXTRA_PARENT)
    control_codes = [c for item in entries.values() for c in item.get("control", ())]
    all_codes = sorted(set(flat_codes(tree)) | set(control_codes))

    perm_all = {"response_code": 0, "verbose_msg": "ok", "data": tree}
    role_perm = {
        "response_code": 0,
        "verbose_msg": "ok",
        "data": {"role_type": args.role, "permissions": all_codes},
    }

    artifacts = (
        ("userRouteAuth.json", entries),
        ("permissions_tree.json", tree),
        ("permissions_all_stub.json", perm_all),
        ("role_permissions_stub.json", role_perm),
    )
    for filename, payload in artifacts:
        (out_dir / filename).write_text(
            json.dumps(payload, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    (out_dir / "perm_codes_all.txt").write_text("\n".join(all_codes), encoding="utf-8")

    print(f"[+] entries={len(entries)} codes={len(all_codes)} tree_roots={len(tree)}")

    cfg_path = Path(args.config) if args.config else out_dir / "config.json"
    if cfg_path.is_file():
        total_routes = _patch_config(cfg_path, perm_all, role_perm, entries, route_map)
        print(f"[+] Updated stubs and {total_routes} routes in {cfg_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
