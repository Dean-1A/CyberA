#!/usr/bin/env python3
"""Deterministic scanner output parser for DAST Workers.

Parses structured outputs from subfinder, pd-httpx, katana, ffuf, nmap (-oX)
and nuclei (-jsonl) into deduplicated, userinfo-stripped, scope-partitioned
observations. Each batch is a complete ``record_observations`` argument
(``{"observations": [...]}``, at most 20 items) that passes the platform's
schema as emitted.

Only typed scanner fields are read. Target-shaped free text (page titles,
banners, technology names) stays in its own structured field; every
``summary`` is built from typed values only. Nuclei matches are emitted strictly
as unverified leads, never as observations or Findings.

Zero third-party dependencies (Python 3.10+ stdlib only).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit, urlunsplit

MAX_PARSED_ITEMS = 50_000
MAX_FILE_BYTES = 64 << 20
MAX_LINE_BYTES = 64 << 10
BATCH_SIZE = 20
# An ffuf response family this large is treated as a wildcard / soft-404
# answer: its members are not observations, only a few samples are listed.
FFUF_FAMILY_COLLAPSE = 20
FFUF_FAMILY_SAMPLES = 3

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_MARKER_RE = re.compile(r"UNTRUSTED_(?:OUTPUT|DATA)", re.IGNORECASE)
_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_PARAM_RE = re.compile(r"^[\w.\[\]-]{1,100}$")
_METHOD_RE = re.compile(r"^[A-Z]{1,16}$")


class IngestError(ValueError):
    """The input file cannot be ingested; nothing is emitted."""


def _clean_text(value: object, *, limit: int = 200) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = _CTRL_RE.sub(" ", value).strip()
    cleaned = _MARKER_RE.sub("UNTRUSTED_TEXT", cleaned)
    return cleaned[:limit]


def _int(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _status(value: object) -> int | None:
    code = _int(value)
    return code if code is not None and 100 <= code <= 599 else None


def _length(value: object) -> int | None:
    size = _int(value)
    return size if size is not None and 0 <= size <= 10_000_000_000 else None


def host_name(value: str) -> tuple[str, str] | None:
    """('ip'|'domain', normalized host) as the platform normalizes it, else None."""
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
    """``scheme://host[:port]`` with the default port omitted and IPv6 bracketed."""
    host_fmt = f"[{host}]" if ":" in host else host
    default = 443 if scheme == "https" else 80
    return f"{scheme}://{host_fmt}" + ("" if port in (None, default) else f":{port}")


def _sanitize_url(raw: str) -> tuple[str, str, str, list[str]]:
    """Return (origin, endpoint_url, host, query_param_names) for an http(s)
    URL; userinfo, query and fragment are dropped. Empty strings otherwise."""
    text = raw.strip(" \t\r\n")
    try:
        parsed = urlsplit(text)
        port = parsed.port
    except ValueError:
        return "", "", "", []
    scheme = parsed.scheme.lower()
    named = host_name(parsed.hostname or "")
    if (
        scheme not in {"http", "https"}
        or named is None
        or (port is not None and not 1 <= port <= 65535)
    ):
        return "", "", "", []
    _, host = named
    origin = _origin(scheme, host, port)
    netloc = origin.split("://", 1)[1]
    path = parsed.path or "/"
    if any(ord(c) < 33 or c.isspace() or c in "\\#?" for c in path):
        return "", "", "", []
    endpoint_url = urlunsplit((scheme, netloc, path, "", ""))
    if (
        len(origin) > 2048
        or len(endpoint_url) > 2048
        or any(ord(c) < 32 or c.isspace() or c == "\\" for c in endpoint_url)
    ):
        return "", "", "", []
    params = sorted(
        {k for k, _ in parse_qsl(parsed.query, keep_blank_values=True) if _PARAM_RE.match(k)}
    )
    return origin, endpoint_url, host, params


def parse_scope(values: list[str] | set[str]) -> list:
    """Scope entries: a hostname or DNS suffix (``example.com``, ``*.example.com``),
    an IP, or a CIDR. Anything else is an error."""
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
            raise IngestError(f"invalid --scope-host: {value!r}")
        scope.append(named[1])
    if not scope:
        raise IngestError("at least one --scope-host is required")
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


def _check_file(path: Path) -> None:
    if not path.is_file():
        raise IngestError(f"input is not a regular file: {path}")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise IngestError(f"input exceeds {MAX_FILE_BYTES >> 20} MiB: {path}")


class Counters:
    def __init__(self) -> None:
        self.records = 0
        self.skipped = 0
        self.over_cap = 0


def _iter_lines(path: Path, counters: Counters):
    with path.open("rb") as handle:
        for raw in handle:
            if len(raw) > MAX_LINE_BYTES:
                counters.skipped += 1
                continue
            text = raw.decode("utf-8", errors="replace").strip()
            if not text:
                continue
            if counters.records >= MAX_PARSED_ITEMS:
                counters.over_cap += 1
                continue
            counters.records += 1
            yield text


def _iter_json_rows(path: Path, counters: Counters):
    for line in _iter_lines(path, counters):
        try:
            row = json.loads(line)
        except ValueError:
            counters.skipped += 1
            continue
        if isinstance(row, dict):
            yield row
        else:
            counters.skipped += 1


def parse_subfinder(path: Path, counters: Counters, *, root_domain: str | None) -> list[dict]:
    seen: set[str] = set()
    obs: list[dict] = []
    for line in _iter_lines(path, counters):
        raw = ""
        if line.startswith("{"):
            try:
                row = json.loads(line)
            except ValueError:
                counters.skipped += 1
                continue
            raw = str(row.get("host") or "") if isinstance(row, dict) else ""
        else:
            raw = line.split()[0]
        named = host_name(raw.removeprefix("*."))
        if named is None or named[0] != "domain":
            counters.skipped += 1
            continue
        host = named[1]
        if host in seen:
            continue
        seen.add(host)
        item = {"kind": "domain", "target": host, "summary": "subfinder 被动子域枚举结果"}
        if root_domain and (host == root_domain or host.endswith("." + root_domain)):
            item["root_domain"] = root_domain
        obs.append(item)
    return obs


def parse_httpx(path: Path, counters: Counters) -> list[dict]:
    seen: dict[tuple, dict] = {}
    obs: list[dict] = []
    for row in _iter_json_rows(path, counters):
        origin, endpoint_url, host, params = _sanitize_url(str(row.get("url") or row.get("input") or ""))
        if not origin:
            counters.skipped += 1
            continue
        raw_method = str(row.get("method") or "GET").strip().upper()
        method = raw_method if _METHOD_RE.match(raw_method) else "GET"
        is_root = endpoint_url.rstrip("/") == origin and not params and method == "GET"
        kind = "web_origin" if is_root else "endpoint"
        target = origin if is_root else endpoint_url
        key = (kind, "" if is_root else method, target)
        existing = seen.get(key)
        if existing is not None:
            if not is_root and params:
                known = {p["name"] for p in existing.get("parameters", [])}
                for p in params:
                    if p not in known and len(known) < 32:
                        existing.setdefault("parameters", []).append({"name": p, "location": "query"})
                        known.add(p)
            continue
        status = _status(row.get("status_code"))
        entry: dict = {"kind": kind, "target": target}
        if not is_root:
            entry["method"] = method
            if params:
                entry["parameters"] = [{"name": p, "location": "query"} for p in params[:32]]
        if status is not None:
            entry["status_code"] = status
        size = _length(row.get("content_length"))
        if size is not None:
            entry["content_length"] = size
        title = _clean_text(row.get("title"), limit=300)
        if title:
            entry["page_title"] = title
        tech = row.get("tech") or row.get("technologies")
        if isinstance(tech, list):
            names = [_clean_text(t, limit=64) for t in tech]
            entry["technologies"] = list(dict.fromkeys(n for n in names if n))[:16]
        ip = row.get("host") if _is_ip_text(row.get("host")) else None
        if ip is None and isinstance(row.get("a"), list) and row["a"]:
            ip = row["a"][0] if _is_ip_text(row["a"][0]) else None
        if ip and host_name(host)[0] == "domain":
            entry["resolved_ip"] = host_name(ip)[1]
        entry["summary"] = (
            f"httpx 存活探测：HTTP {status}" if status is not None else "httpx 存活探测：已响应"
        )
        seen[key] = entry
        obs.append(entry)
    return obs


def _is_ip_text(value: object) -> bool:
    return isinstance(value, str) and (named := host_name(value)) is not None and named[0] == "ip"


def parse_katana(path: Path, counters: Counters) -> list[dict]:
    seen: dict[tuple[str, str], dict] = {}
    for row in _iter_json_rows(path, counters):
        req = row.get("request") if isinstance(row.get("request"), dict) else {}
        raw_url = str(req.get("endpoint") or row.get("endpoint") or row.get("url") or "")
        method = str(req.get("method") or row.get("method") or "GET").strip().upper()
        _, endpoint_url, _, params = _sanitize_url(raw_url)
        if not endpoint_url or not _METHOD_RE.match(method):
            counters.skipped += 1
            continue
        key = (method, endpoint_url)
        entry = seen.get(key)
        if entry is None:
            entry = {"kind": "endpoint", "target": endpoint_url, "method": method}
            seen[key] = entry
        known = {p["name"] for p in entry.get("parameters", [])}
        for p in params:
            if p not in known and len(known) < 32:
                entry.setdefault("parameters", []).append({"name": p, "location": "query"})
                known.add(p)
    for entry in seen.values():
        entry["summary"] = f"katana 爬取发现的 {entry['method']} 请求入口"
    return list(seen.values())


def parse_ffuf(path: Path, counters: Counters) -> tuple[list[dict], list[dict]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except ValueError as exc:
        raise IngestError(f"ffuf output is not JSON (use -of json): {exc}") from None
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list):
        raise IngestError("ffuf output has no results[] (use -of json)")
    cfg = data.get("config") if isinstance(data.get("config"), dict) else {}
    default_method_raw = str(cfg.get("method") or "GET").strip().upper()
    default_method = default_method_raw if _METHOD_RE.match(default_method_raw) else "GET"
    rows = []
    for row in results:
        if counters.records >= MAX_PARSED_ITEMS:
            counters.over_cap += 1
            continue
        counters.records += 1
        if not isinstance(row, dict):
            counters.skipped += 1
            continue
        _, endpoint_url, _, params = _sanitize_url(str(row.get("url") or ""))
        if not endpoint_url:
            counters.skipped += 1
            continue
        raw_method = str(row.get("method") or default_method).strip().upper()
        method = raw_method if _METHOD_RE.match(raw_method) else default_method
        family = (_int(row.get("status")) or 0, _int(row.get("length")) or 0, _int(row.get("words")) or 0)
        rows.append((family, method, endpoint_url, params, row))
    families = Counter(family for family, *_ in rows)
    samples: dict[tuple[int, int, int], list[str]] = {}
    seen: dict[tuple[str, str], dict] = {}
    obs: list[dict] = []
    for family, method, endpoint_url, params, row in rows:
        if families[family] >= FFUF_FAMILY_COLLAPSE:
            bucket = samples.setdefault(family, [])
            if len(bucket) < FFUF_FAMILY_SAMPLES and endpoint_url not in bucket:
                bucket.append(endpoint_url)
            continue
        key = (method, endpoint_url)
        existing = seen.get(key)
        if existing is not None:
            known = {p["name"] for p in existing.get("parameters", [])}
            for p in params:
                if p not in known and len(known) < 32:
                    existing.setdefault("parameters", []).append({"name": p, "location": "query"})
                    known.add(p)
            continue
        entry: dict = {"kind": "endpoint", "target": endpoint_url, "method": method}
        status = _status(row.get("status"))
        if status is not None:
            entry["status_code"] = status
        size = _length(row.get("length"))
        if size is not None:
            entry["content_length"] = size
        if params:
            entry["parameters"] = [{"name": p, "location": "query"} for p in params[:32]]
        entry["summary"] = (
            f"ffuf 路径枚举命中：HTTP {status}" if status is not None else "ffuf 路径枚举命中"
        )
        seen[key] = entry
        obs.append(entry)
    response_families = [
        {
            "status": s,
            "length": ln,
            "words": w,
            "count": cnt,
            **(
                {"collapsed": True, "samples": samples.get((s, ln, w), [])}
                if cnt >= FFUF_FAMILY_COLLAPSE
                else {}
            ),
        }
        for (s, ln, w), cnt in families.most_common(10)
    ]
    return obs, response_families


def _nmap_web_scheme(service: ET.Element | None) -> str:
    if service is None:
        return ""
    name = (service.attrib.get("name") or "").lower()
    tunnel = (service.attrib.get("tunnel") or "").lower()
    if name in {"https", "https-alt", "ssl/http"} or (name.startswith("http") and tunnel == "ssl"):
        return "https"
    if name in {"http", "http-alt", "http-proxy"}:
        return "http"
    return ""


def parse_nmap(path: Path, counters: Counters) -> list[dict]:
    obs: list[dict] = []
    seen: set[tuple] = set()
    try:
        for _event, elem in ET.iterparse(path, events=("end",)):
            if elem.tag != "host":
                continue
            counters.records += 1
            addr = ""
            for a in elem.findall("address"):
                if a.attrib.get("addrtype") in {"ipv4", "ipv6"}:
                    addr = a.attrib.get("addr", "").strip()
                    break
            # Bind only hostnames the operator supplied; PTR names are
            # target-controlled DNS data.
            user_hosts = [
                named[1]
                for h in elem.findall("hostnames/hostname")
                if h.attrib.get("type") == "user"
                and (named := host_name(h.attrib.get("name", ""))) is not None
            ]
            target = user_hosts[0] if user_hosts else (host_name(addr) or ("", ""))[1]
            if not target:
                counters.skipped += 1
                elem.clear()
                continue
            on_domain = host_name(target)[0] == "domain"
            resolved = host_name(addr)[1] if on_domain and _is_ip_text(addr) else None
            for port_el in elem.findall("ports/port"):
                state_el = port_el.find("state")
                if state_el is None or state_el.attrib.get("state") != "open":
                    continue
                transport = (port_el.attrib.get("protocol") or "tcp").lower()
                port = _int(port_el.attrib.get("portid"))
                if transport not in {"tcp", "udp"} or port is None or not 1 <= port <= 65535:
                    counters.skipped += 1
                    continue
                svc = port_el.find("service")
                if ("service", target, transport, port) not in seen:
                    seen.add(("service", target, transport, port))
                    entry: dict = {
                        "kind": "service",
                        "target": target,
                        "transport": transport,
                        "port": port,
                    }
                    name = _clean_text(svc.attrib.get("name"), limit=64) if svc is not None else ""
                    if name:
                        entry["descriptor"] = f"nmap 识别为 {name}"[:100]
                    if svc is not None:
                        product = " ".join(
                            v for attr in ("product", "version")
                            if (v := _clean_text(svc.attrib.get(attr), limit=64))
                        )
                        if product:
                            entry["technologies"] = [product[:64]]
                    if resolved:
                        entry["resolved_ip"] = resolved
                    entry["summary"] = f"nmap 端口扫描：{transport}/{port} 开放"
                    obs.append(entry)
                scheme = _nmap_web_scheme(svc) if transport == "tcp" else ""
                if scheme:
                    origin = _origin(scheme, target, port)
                    if ("web_origin", origin) not in seen:
                        seen.add(("web_origin", origin))
                        web = {"kind": "web_origin", "target": origin,
                               "summary": f"nmap 识别出 {scheme.upper()} 服务（tcp/{port}）"}
                        if resolved:
                            web["resolved_ip"] = resolved
                        obs.append(web)
            elem.clear()
            if counters.records >= MAX_PARSED_ITEMS:
                break
    except ET.ParseError as exc:
        if not obs:
            raise IngestError(f"nmap output is not XML (use -oX): {exc}") from None
        counters.skipped += 1  # file cut short: keep the hosts read before the cut
    return obs


def _extract_authority_host(raw: str) -> str:
    """Extract normalized host/IP from a bare host, host:port, or [ipv6]:port string."""
    authority = raw.strip().split("://")[-1].split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if not authority:
        return ""
    direct = host_name(authority)
    if direct is not None:
        return direct[1]
    try:
        hostname = urlsplit(f"//{authority}").hostname or ""
    except ValueError:
        return ""
    named = host_name(hostname)
    return named[1] if named is not None else ""


def parse_nuclei(path: Path, counters: Counters) -> list[dict]:
    """Emit nuclei hits strictly as unverified leads, never as Findings."""
    leads: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for row in _iter_json_rows(path, counters):
        tid = _clean_text(row.get("template-id") or row.get("template_id"), limit=128)
        raw_matched = str(row.get("matched-at") or row.get("matched_at") or row.get("host") or "")
        _, clean_url, host, _ = _sanitize_url(raw_matched)
        if not clean_url:
            host = _extract_authority_host(raw_matched)
        loc = clean_url or host
        if not tid or not loc or (tid, loc) in seen:
            counters.skipped += 1
            continue
        seen.add((tid, loc))
        info = row.get("info") if isinstance(row.get("info"), dict) else {}
        leads.append({
            "template_id": tid,
            "name": _clean_text(info.get("name"), limit=120),
            "severity": _clean_text(info.get("severity"), limit=32) or "unknown",
            "matched_at": loc,
            "host": host,
            "matcher_name": _clean_text(row.get("matcher-name") or row.get("matcher_name"), limit=80),
            "finding_ready": False,
            "verification_required": True,
        })
    return leads


def _host_of_obs(item: dict) -> str:
    target = str(item.get("target") or "")
    if "://" in target:
        return (urlsplit(target).hostname or "").lower()
    return target.lower()


def _batches(items: list[dict]) -> list[dict]:
    batches = []
    for start in range(0, len(items), BATCH_SIZE):
        chunk = items[start : start + BATCH_SIZE]
        batches.append(
            {"observations": [{"client_ref": f"o{n:02d}", **item} for n, item in enumerate(chunk, 1)]}
        )
    return batches


def ingest(
    tool: str,
    path: Path,
    *,
    scope_hosts: list[str] | set[str],
    root_domain: str | None = None,
    max_observations: int = 200,
) -> dict:
    tool = "httpx" if tool == "pd-httpx" else tool
    scope = parse_scope(scope_hosts)
    root = None
    if root_domain:
        named = host_name(root_domain)
        if named is None or named[0] != "domain":
            raise IngestError(f"invalid --root-domain: {root_domain!r}")
        root = named[1]
    _check_file(path)
    counters = Counters()
    families = None
    if tool == "nuclei":
        leads = parse_nuclei(path, counters)
        in_leads = [x for x in leads if x["host"] and _in_scope(x["host"], scope)]
        out_hosts = sorted({x["host"] for x in leads if x["host"] and not _in_scope(x["host"], scope)})
        return {
            "tool": "nuclei",
            "mode": "unverified_leads_only",
            "note": "nuclei 命中只是待验证线索：独立复现并核对影响后再交付 Finding。",
            "total_leads": len(in_leads),
            "leads": in_leads[:max_observations],
            "truncated": len(in_leads) > max_observations,
            "out_of_scope_hosts": out_hosts[:50],
            "skipped_records": counters.skipped,
            "over_cap_records": counters.over_cap,
        }
    if tool == "subfinder":
        raw_obs = parse_subfinder(path, counters, root_domain=root)
    elif tool == "httpx":
        raw_obs = parse_httpx(path, counters)
    elif tool == "katana":
        raw_obs = parse_katana(path, counters)
    elif tool == "ffuf":
        raw_obs, families = parse_ffuf(path, counters)
    elif tool == "nmap":
        raw_obs = parse_nmap(path, counters)
    else:
        raise IngestError(f"unsupported tool: {tool}")

    in_obs: list[dict] = []
    out_hosts: set[str] = set()
    for item in raw_obs:
        host = _host_of_obs(item)
        if _in_scope(host, scope):
            in_obs.append(item)
        elif host:
            out_hosts.add(host)
    capped = in_obs[:max_observations]
    batches = _batches(capped)
    result = {
        "tool": tool,
        "total_in_scope": len(in_obs),
        "emitted": len(capped),
        "truncated": len(in_obs) > len(capped),
        "batch_count": len(batches),
        "batches": batches,
        "out_of_scope_hosts": sorted(out_hosts)[:50],
        "out_of_scope_count": len(out_hosts),
        "skipped_records": counters.skipped,
        "over_cap_records": counters.over_cap,
    }
    if families is not None:
        result["response_families"] = families
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Deterministically parse scanner output for DAST.")
    parser.add_argument(
        "--tool",
        required=True,
        choices=["subfinder", "httpx", "pd-httpx", "katana", "ffuf", "nmap", "nuclei"],
    )
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument(
        "--scope-host",
        action="append",
        required=True,
        help="In-scope host, DNS suffix (*.example.com), IP or CIDR; repeatable",
    )
    parser.add_argument("--root-domain", default=None, help="Explicit root domain for subfinder")
    parser.add_argument("--max-observations", type=int, default=200)
    args = parser.parse_args(argv)
    try:
        out = ingest(
            args.tool,
            args.input,
            scope_hosts=args.scope_host,
            root_domain=args.root_domain,
            max_observations=max(1, min(args.max_observations, 2000)),
        )
    except (IngestError, OSError) as exc:
        print(f"ingest_scan: {exc}", file=sys.stderr)
        return 2
    json.dump(out, sys.stdout, ensure_ascii=False, separators=(",", ":"))
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
