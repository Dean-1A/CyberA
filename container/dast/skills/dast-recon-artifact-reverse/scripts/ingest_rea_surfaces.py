#!/usr/bin/env python3
"""Deterministic REA surface normalizer for DAST Asset & Risk Coverage Ledgers.

Converts structured exposure surfaces recovered from images, configs and binaries
into validated ``record_observations`` batches (``basis="static_material"``) and,
once observation receipts are supplied, ``record_risk_coverage`` batches
(``outcome="needs_followup"``).

Zero third-party dependencies (Python 3.10+ stdlib only).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit, urlunsplit

BATCH_SIZE = 20
VALID_LOCATIONS = {"path", "query", "header", "body", "cookie"}
VALID_RISK_AREAS = {
    "injection",
    "access_control",
    "authn",
    "ssrf",
    "file_upload",
    "xss",
    "csrf",
    "open_redirect",
    "info_disclosure",
    "business_logic",
    "deserialization",
    "path_traversal",
    "crypto_weakness",
    "memory_corruption",
}
LOCAL_ONLY_KINDS = {"ipc", "unix_socket", "cli", "android_component", "webview_bridge"}
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_MARKER_RE = re.compile(r"UNTRUSTED_(?:OUTPUT|DATA)", re.IGNORECASE)
_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_PARAM_RE = re.compile(r"^[\w.\[\]-]{1,100}$")
_METHOD_RE = re.compile(r"^[A-Z]{1,16}$")
_COLON_PARAM_RE = re.compile(r"(?<=/):([A-Za-z_][A-Za-z0-9_]*)(?=/|$)")
_ANGLE_PARAM_RE = re.compile(r"<(?:[A-Za-z_][A-Za-z0-9_]*:)?([A-Za-z_][A-Za-z0-9_]*)>")
_BRACE_PARAM_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_.\[\]-]*)\}")


class SurfaceIngestError(ValueError):
    """Input surfaces or arguments are invalid."""


def _clean(value: object, *, limit: int = 200) -> str:
    if not isinstance(value, str):
        return ""
    text = _CTRL_RE.sub(" ", value).strip()
    text = _MARKER_RE.sub("UNTRUSTED_TEXT", text)
    return text[:limit]


def host_name(value: str) -> tuple[str, str] | None:
    raw = (value or "").strip().rstrip(".")
    try:
        return "ip", str(ipaddress.ip_address(raw.strip("[]")))
    except ValueError:
        pass
    try:
        host = raw.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if (
        not host
        or len(host) > 253
        or re.fullmatch(r"[0-9.]+", host)
        or not all(_LABEL_RE.fullmatch(label) for label in host.split("."))
    ):
        return None
    return "domain", host


def _origin(scheme: str, host: str, port: int | None) -> str:
    host_fmt = f"[{host}]" if ":" in host else host
    default = 443 if scheme == "https" else 80
    return f"{scheme}://{host_fmt}" + ("" if port in (None, default) else f":{port}")


def parse_scope(values: list[str] | set[str]) -> list:
    scope = []
    for value in values:
        text = value.strip().lower().removeprefix("*.").strip(".")
        if not text:
            continue
        try:
            scope.append(ipaddress.ip_network(text, strict=False))
            continue
        except ValueError:
            pass
        named = host_name(text)
        if named is None:
            raise SurfaceIngestError(f"invalid --scope-host: {value!r}")
        scope.append(named[1])
    if not scope:
        raise SurfaceIngestError("at least one --scope-host is required")
    return scope


def _in_scope(host: str, scope: list) -> bool:
    named = host_name(host)
    if named is None:
        return False
    kind, h = named
    for entry in scope:
        if isinstance(entry, str):
            if h == entry or (kind == "domain" and h.endswith("." + entry)):
                return True
        elif kind == "ip" and ipaddress.ip_address(h) in entry:
            return True
    return False


def _normalize_template_path(raw_path: str) -> tuple[str, str, list[str]]:
    path = "/" + raw_path.strip(" \t\r\n").lstrip("/")
    path = re.sub(r"/{2,}", "/", path)
    path = _COLON_PARAM_RE.sub(r"{\1}", path)
    path = _ANGLE_PARAM_RE.sub(r"{\1}", path)
    template_params = [p for p in _BRACE_PARAM_RE.findall(path) if _PARAM_RE.match(p)]
    route_kind = "declared_template" if template_params or ("{" in path and "}" in path) else "exact"
    return path, route_kind, template_params


def _material_ref(raw: object) -> dict | None:
    if not isinstance(raw, dict):
        return None
    path = _clean(raw.get("path"), limit=512)
    if not path:
        return None
    ref: dict = {"path": path}
    if symbol := _clean(raw.get("symbol"), limit=256):
        ref["symbol"] = symbol
    if evidence_id := _clean(raw.get("evidence_id"), limit=128):
        ref["evidence_id"] = evidence_id
    return ref


def _merge_params(path_params: list[str], query_params: list[str], declared: object) -> list[dict]:
    merged: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for name in path_params:
        if _PARAM_RE.match(name) and (name, "path") not in seen:
            seen.add((name, "path"))
            merged.append({"name": name, "location": "path"})
    for name in query_params:
        if _PARAM_RE.match(name) and (name, "query") not in seen:
            seen.add((name, "query"))
            merged.append({"name": name, "location": "query"})
    if isinstance(declared, list):
        for item in declared:
            if isinstance(item, str) and _PARAM_RE.match(item.strip()):
                pair = (item.strip(), "query")
            elif isinstance(item, dict):
                loc = str(item.get("location") or "query").strip().lower()
                nm = str(item.get("name") or "").strip()
                pair = (nm, loc) if _PARAM_RE.match(nm) and loc in VALID_LOCATIONS else ("", "")
            else:
                pair = ("", "")
            if pair[0] and pair not in seen and len(merged) < 32:
                seen.add(pair)
                merged.append({"name": pair[0], "location": pair[1]})
    return merged[:32]


def _extract_risk_leads(raw: object, mref: dict | None) -> list[dict]:
    if not isinstance(raw, list):
        return []
    leads = []
    seen: set[str] = set()
    suffix = ""
    if mref:
        parts = [mref["path"], mref.get("symbol"), mref.get("evidence_id")]
        suffix = f" [材料: {' · '.join(p for p in parts if p)}]"
    for item in raw:
        if not isinstance(item, dict):
            continue
        area = str(item.get("risk_area") or "").strip().lower()
        reason = _clean(item.get("reason"), limit=1800)
        if area not in VALID_RISK_AREAS or area in seen:
            continue
        seen.add(area)
        full_reason = (f"{reason}{suffix}" if reason else f"REA 静态逆向识别待核实线索{suffix}").strip()[:2000]
        leads.append({"risk_area": area, "reason": full_reason})
    return leads


def _parse_base_origin(raw: str | None) -> tuple[str, str] | None:
    if not raw:
        return None
    text = raw.strip(" \t\r\n")
    if any(ord(c) < 32 or c.isspace() or c == "\\" for c in text) or len(text) > 2048:
        raise SurfaceIngestError(f"invalid base URL: {raw!r}")
    try:
        parsed = urlsplit(text)
        port = parsed.port
    except ValueError:
        raise SurfaceIngestError(f"invalid base URL: {raw!r}") from None
    named = host_name(parsed.hostname or "")
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or named is None
        or (port is not None and not 1 <= port <= 65535)
    ):
        raise SurfaceIngestError(f"invalid base URL: {raw!r}")
    origin_str = _origin(parsed.scheme.lower(), named[1], port)
    if len(origin_str) > 2048:
        raise SurfaceIngestError(f"invalid base URL: {raw!r}")
    return origin_str, named[1]


def _receipt_map(receipts_data: object) -> dict[str, str]:
    mapping: dict[str, str] = {}
    blocks = receipts_data if isinstance(receipts_data, list) else [receipts_data]
    for block in blocks:
        items = block.get("items") if isinstance(block, dict) else None
        if not isinstance(items, list):
            continue
        for item in items:
            if isinstance(item, dict) and item.get("client_ref") and item.get("asset_id"):
                mapping[str(item["client_ref"])] = str(item["asset_id"])
    return mapping


def ingest_surfaces(
    raw_surfaces: list[dict],
    *,
    scope_hosts: list[str] | set[str],
    base_url: str | None = None,
    gateway_prefix: str = "",
    receipts: object = None,
    max_observations: int = 400,
) -> dict:
    scope = parse_scope(scope_hosts)
    default_base = _parse_base_origin(base_url)
    prefix = ("/" + gateway_prefix.strip("/")) if gateway_prefix.strip("/") else ""

    deduped: dict[tuple, dict] = {}
    risk_by_key: dict[tuple, list[dict]] = {}
    unmapped: list[dict] = []
    out_hosts: set[str] = set()
    skipped = 0

    for item in raw_surfaces:
        if not isinstance(item, dict):
            skipped += 1
            continue
        kind = str(item.get("kind") or ("service" if item.get("port") and not item.get("path") and not item.get("url") else "endpoint")).strip().lower()
        mref = _material_ref(item.get("material_ref"))
        descriptor = _clean(item.get("descriptor"), limit=100) or None
        techs = [t for t in (_clean(x, limit=64) for x in (item.get("technologies") or []) if isinstance(x, str)) if t][:16]
        leads = _extract_risk_leads(item.get("risk_leads"), mref)

        if kind in LOCAL_ONLY_KINDS:
            unmapped.append({"reason": "local_or_non_network_surface", "kind": kind, "surface": item})
            continue

        if kind == "service":
            raw_host = str(item.get("host") or item.get("target") or (default_base[1] if default_base else "")).strip()
            named = host_name(raw_host)
            port = item.get("port")
            transport = str(item.get("transport") or "tcp").strip().lower()
            if named is None or not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535 or transport not in {"tcp", "udp"}:
                if not raw_host:
                    unmapped.append({"reason": "missing_host", "kind": "service", "surface": item})
                else:
                    skipped += 1
                continue
            host = named[1]
            if not _in_scope(host, scope):
                out_hosts.add(host)
                continue
            key = ("service", host, transport, port)
            obs = deduped.get(key)
            if obs is None:
                summary = _clean(item.get("summary"), limit=1800) or f"REA 静态提取服务暴露端口：{transport}/{port}"
                obs = {
                    "kind": "service",
                    "target": host,
                    "basis": "static_material",
                    "port": port,
                    "transport": transport,
                    "summary": summary,
                }
                if descriptor:
                    obs["descriptor"] = descriptor
                if mref:
                    obs["material_ref"] = mref
                if techs:
                    obs["technologies"] = techs
                deduped[key] = obs
            risk_by_key.setdefault(key, []).extend(leads)
            continue

        if kind not in {"endpoint", "web_origin"}:
            skipped += 1
            continue

        raw_url = str(item.get("url") or item.get("target") or "").strip(" \t\r\n")
        raw_path = str(item.get("path") or "").strip(" \t\r\n")
        if not raw_path and raw_url and "://" not in raw_url and raw_url.startswith("/"):
            raw_path = raw_url
        if item.get("base_url"):
            try:
                item_base = _parse_base_origin(str(item["base_url"]))
            except (ValueError, SurfaceIngestError):
                skipped += 1
                continue
        else:
            item_base = default_base
        if raw_url and "://" in raw_url:
            if any(ord(c) < 32 or c.isspace() or c == "\\" for c in raw_url):
                skipped += 1
                continue
            try:
                parsed = urlsplit(raw_url)
                port = parsed.port
            except ValueError:
                skipped += 1
                continue
            named = host_name(parsed.hostname or "")
            if (
                parsed.scheme.lower() not in {"http", "https"}
                or named is None
                or (port is not None and not 1 <= port <= 65535)
            ):
                skipped += 1
                continue
            origin_str = _origin(parsed.scheme.lower(), named[1], port)
            host = named[1]
            raw_path = parsed.path or "/"
            query_names = [k for k, _ in parse_qsl(parsed.query, keep_blank_values=True)]
        elif raw_path or kind == "web_origin":
            if item_base is None:
                unmapped.append({"reason": "missing_base_url", "kind": kind, "surface": item})
                continue
            origin_str, host = item_base
            if raw_path and ("?" in raw_path or "#" in raw_path):
                split_path = urlsplit(raw_path)
                raw_path = split_path.path or "/"
                query_names = [k for k, _ in parse_qsl(split_path.query, keep_blank_values=True)]
            else:
                query_names = []
            if raw_path and prefix and not raw_path.startswith(prefix + "/") and raw_path != prefix:
                raw_path = prefix + "/" + raw_path.lstrip("/")
        else:
            skipped += 1
            continue

        if not _in_scope(host, scope):
            out_hosts.add(host)
            continue

        if kind == "web_origin":
            if len(origin_str) > 2048 or any(ord(c) < 32 or c.isspace() or c == "\\" for c in origin_str):
                skipped += 1
                continue
            key = ("web_origin", origin_str)
            if key not in deduped:
                obs = {
                    "kind": "web_origin",
                    "target": origin_str,
                    "basis": "static_material",
                    "summary": _clean(item.get("summary"), limit=1800) or "REA 静态提取 Web 站点入口",
                }
                if descriptor:
                    obs["descriptor"] = descriptor
                if mref:
                    obs["material_ref"] = mref
                if techs:
                    obs["technologies"] = techs
                deduped[key] = obs
            risk_by_key.setdefault(key, []).extend(leads)
            continue

        methods_raw = item.get("methods") if isinstance(item.get("methods"), list) else [item.get("method") or "GET"]
        norm_path, route_kind, tpl_params = _normalize_template_path(raw_path or "/")
        if any(ord(c) < 33 or c.isspace() or c in "\\#?" for c in norm_path):
            skipped += 1
            continue
        scheme, netloc, *_ = urlsplit(origin_str)
        endpoint_url = urlunsplit((scheme, netloc, norm_path, "", ""))
        if len(endpoint_url) > 2048 or any(ord(c) < 32 or c.isspace() or c == "\\" for c in endpoint_url):
            skipped += 1
            continue
        params = _merge_params(tpl_params, query_names, item.get("parameters"))
        for raw_m in methods_raw:
            method = str(raw_m or "GET").strip().upper()
            if not _METHOD_RE.match(method):
                skipped += 1
                continue
            key = ("endpoint", method, endpoint_url, route_kind)
            obs = deduped.get(key)
            if obs is None:
                summary = _clean(item.get("summary"), limit=1800) or (
                    f"REA 静态逆向恢复的 {method} 暴露接口"
                    + (f"（来源：{mref['path']}）" if mref else "")
                )
                obs = {
                    "kind": "endpoint",
                    "target": endpoint_url,
                    "basis": "static_material",
                    "method": method,
                    "route_kind": route_kind,
                    "summary": summary,
                }
                if params:
                    obs["parameters"] = params
                if descriptor:
                    obs["descriptor"] = descriptor
                if mref:
                    obs["material_ref"] = mref
                if techs:
                    obs["technologies"] = techs
                deduped[key] = obs
            else:
                existing_params = {(p["name"], p["location"]) for p in obs.get("parameters", [])}
                for p in params:
                    if (p["name"], p["location"]) not in existing_params and len(obs.setdefault("parameters", [])) < 32:
                        obs["parameters"].append(p)
                        existing_params.add((p["name"], p["location"]))
            risk_by_key.setdefault(key, []).extend(leads)

    keys = list(deduped.keys())[:max_observations]
    observation_batches: list[dict] = []
    pending_risk_leads: list[dict] = []
    for idx in range(0, len(keys), BATCH_SIZE):
        chunk_keys = keys[idx : idx + BATCH_SIZE]
        batch_items = []
        for offset, key in enumerate(chunk_keys, 1):
            # Globally unique client_ref across all batches so receipt mapping is unambiguous.
            cref = f"m{idx + offset:03d}"
            batch_items.append({"client_ref": cref, **deduped[key]})
            seen_areas: set[str] = set()
            for lead in risk_by_key.get(key, []):
                if lead["risk_area"] not in seen_areas:
                    seen_areas.add(lead["risk_area"])
                    pending_risk_leads.append({"client_ref": cref, **lead})
        observation_batches.append({"observations": batch_items})

    risk_batches: list[dict] = []
    if receipts is not None:
        asset_by_ref = _receipt_map(receipts)
        risk_entries: list[dict] = []
        seen_pairs: set[tuple[str, str]] = set()
        for lead in pending_risk_leads:
            asset_id = asset_by_ref.get(lead["client_ref"])
            pair = (asset_id or "", lead["risk_area"])
            if asset_id and pair not in seen_pairs:
                seen_pairs.add(pair)
                risk_entries.append({
                    "asset_id": asset_id,
                    "risk_area": lead["risk_area"],
                    "outcome": "needs_followup",
                    "reason": lead["reason"],
                })
        for start in range(0, len(risk_entries), BATCH_SIZE):
            risk_batches.append({"entries": risk_entries[start : start + BATCH_SIZE]})

    return {
        "total_in_scope": len(deduped),
        "emitted": len(keys),
        "truncated": len(deduped) > len(keys),
        "batch_count": len(observation_batches),
        "batches": observation_batches,
        "pending_risk_leads": pending_risk_leads,
        "risk_coverage_batches": risk_batches,
        "unmapped_surfaces": unmapped[:100],
        "unmapped_count": len(unmapped),
        "out_of_scope_hosts": sorted(out_hosts)[:50],
        "out_of_scope_count": len(out_hosts),
        "skipped_records": skipped,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Normalize REA static exposure surfaces into ledger batches.")
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--scope-host", action="append", required=True)
    parser.add_argument("--base-url", default=None)
    parser.add_argument("--gateway-prefix", default="")
    parser.add_argument("--receipts", default=None, type=Path)
    parser.add_argument("--output", default=None, type=Path)
    parser.add_argument("--max-observations", type=int, default=400)
    args = parser.parse_args(argv)
    try:
        raw = json.loads(args.input.read_text(encoding="utf-8"))
        surfaces = raw.get("surfaces") if isinstance(raw, dict) else raw
        if not isinstance(surfaces, list):
            raise SurfaceIngestError("input JSON must be a list of surfaces or {\"surfaces\": [...]}")
        receipt_data = json.loads(args.receipts.read_text(encoding="utf-8")) if args.receipts else None
        out = ingest_surfaces(
            surfaces,
            scope_hosts=args.scope_host,
            base_url=args.base_url,
            gateway_prefix=args.gateway_prefix,
            receipts=receipt_data,
            max_observations=max(1, min(args.max_observations, 2000)),
        )
    except (OSError, ValueError, SurfaceIngestError) as exc:
        print(f"ingest_rea_surfaces: {exc}", file=sys.stderr)
        return 2
    payload = json.dumps(out, ensure_ascii=False, separators=(",", ":")) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload, encoding="utf-8")
    else:
        sys.stdout.write(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
