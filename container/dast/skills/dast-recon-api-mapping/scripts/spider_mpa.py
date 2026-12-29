#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""CyberA DAST Recon — Bounded Same-Origin MPA Spider.

Breadth-first crawler for server-rendered multi-page applications (Django,
Rails, PHP, JSP, classic admin panels). Enforces strict same-origin checks on
every crawl step and HTTP redirect so identity headers and cookies never leak
cross-origin or follow excluded destructive paths.

Emits:
  - forms.txt      : ``METHOD /path  [param1, param2, ...]``
  - links.txt      : reachable same-origin paths
  - api_inline.txt : inline script/attribute API URL candidates

Usage:
    spider_mpa.py <BASE_URL> <OUTDIR> [-H "X-CyberAgent-Identity: <grant>"]
                  [--max 200] [--depth 4] [--delay 0.1]
"""

from __future__ import annotations

import argparse
import re
import ssl
import time
import urllib.parse
import urllib.request
from collections import deque
from html.parser import HTMLParser
from pathlib import Path

_SSL_CONTEXT = ssl.create_default_context()
_SSL_CONTEXT.check_hostname = False
_SSL_CONTEXT.verify_mode = ssl.CERT_NONE
_USER_AGENT = "Mozilla/5.0 (compatible; CyberA-Recon/1.0)"

_SKIP_ASSET_RE = re.compile(
    r"\.(?:css|png|jpe?g|gif|svg|ico|woff2?|ttf|pdf|zip|mp4|webp|js)(?:\?|$)",
    re.IGNORECASE,
)
_INLINE_API_HINT_RE = re.compile(
    r"/(?:api|rest|service|ajax|action|do|rpc|graphql|v\d|admin|backend)\b",
    re.IGNORECASE,
)
_ATTR_PATH_RE = re.compile(r"""["'](/[^"']{2,120})["']""")
_SCRIPT_PATH_RE = re.compile(r"""["'`](/[A-Za-z0-9_\-./{}$:?=&]{2,120})["'`]""")


def same_origin(url: str, origin_parsed: urllib.parse.ParseResult) -> bool:
    """Return True iff ``url`` strictly matches ``origin_parsed`` scheme and netloc."""
    candidate = urllib.parse.urlparse(url)
    return (
        candidate.scheme.lower() == origin_parsed.scheme.lower()
        and candidate.netloc.lower() == origin_parsed.netloc.lower()
    )


def parse_headers(raw_headers: list[str] | None, cookie: str = "") -> dict[str, str]:
    """Build outbound HTTP headers from repeated ``-H`` flags and optional ``--cookie``."""
    headers: dict[str, str] = {"User-Agent": _USER_AGENT}
    for entry in raw_headers or ():
        if ":" not in entry:
            continue
        name, value = entry.split(":", 1)
        clean_name = name.strip()
        if clean_name:
            headers[clean_name] = value.strip()
    if cookie and not any(k.lower() == "cookie" for k in headers):
        headers["Cookie"] = cookie
    return headers


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse cross-origin or excluded redirects to prevent credential leakage."""

    def __init__(
        self,
        origin_parsed: urllib.parse.ParseResult,
        exclude_re: re.Pattern[str] | None = None,
        blocked: list[dict[str, object]] | None = None,
    ) -> None:
        super().__init__()
        self.origin_parsed = origin_parsed
        self.exclude_re = exclude_re
        self.blocked = blocked if blocked is not None else []

    def _guard_redirect(self, req, fp, code, msg, headers):
        location = headers.get("location") or headers.get("uri")
        if not location:
            return fp
        destination = urllib.parse.urljoin(req.full_url, location.strip())
        if not same_origin(destination, self.origin_parsed):
            self.blocked.append(
                {"from": req.full_url, "to": destination, "status": code, "reason": "cross_origin"}
            )
            return fp
        if self.exclude_re is not None and self.exclude_re.search(destination):
            self.blocked.append(
                {"from": req.full_url, "to": destination, "status": code, "reason": "excluded"}
            )
            return fp
        return super().http_error_302(req, fp, code, msg, headers)

    http_error_301 = _guard_redirect
    http_error_302 = _guard_redirect
    http_error_303 = _guard_redirect
    http_error_307 = _guard_redirect
    http_error_308 = _guard_redirect


def build_opener(
    origin_parsed: urllib.parse.ParseResult,
    exclude_re: re.Pattern[str] | None = None,
    blocked: list[dict[str, object]] | None = None,
) -> urllib.request.OpenerDirector:
    """Create a urllib opener with TLS context and safe redirect enforcement."""
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=_SSL_CONTEXT),
        SafeRedirectHandler(origin_parsed, exclude_re=exclude_re, blocked=blocked),
    )


def fetch(
    url: str,
    headers: dict[str, str],
    opener: urllib.request.OpenerDirector | None = None,
    origin_parsed: urllib.parse.ParseResult | None = None,
    exclude_re: re.Pattern[str] | None = None,
) -> tuple[str, str]:
    """Fetch an HTML/XML page; returns ``("", content_type)`` on blocked redirects or non-markup."""
    active_opener = opener or build_opener(
        origin_parsed or urllib.parse.urlparse(url),
        exclude_re=exclude_re,
    )
    request = urllib.request.Request(url, headers=headers)
    try:
        with active_opener.open(request, timeout=20) as resp:
            status = getattr(resp, "status", 200)
            content_type = (resp.headers.get("Content-Type") or "").lower()
            if 300 <= status < 400:
                return "", content_type
            if "html" not in content_type and "xml" not in content_type:
                return "", content_type
            return resp.read().decode("utf-8", errors="ignore"), content_type
    except Exception:
        return "", ""


class _MarkupSurfaceParser(HTMLParser):
    """Extract links, form actions/fields, and inline API paths from HTML."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.forms: list[dict[str, object]] = []
        self.inline_apis: list[str] = []
        self._active_form: dict[str, object] | None = None
        self._inside_script = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        if tag == "a" and attr_map.get("href"):
            self.links.append(attr_map["href"] or "")
        elif tag == "script":
            self._inside_script = True
        elif tag == "form":
            self._active_form = {
                "action": attr_map.get("action") or "",
                "method": (attr_map.get("method") or "GET").upper(),
                "params": [],
            }
        elif tag in ("input", "select", "textarea", "button") and self._active_form is not None:
            field_name = attr_map.get("name")
            if field_name:
                params = self._active_form["params"]
                assert isinstance(params, list)
                params.append(field_name)

        for attr_val in attr_map.values():
            if not attr_val:
                continue
            for hit in _ATTR_PATH_RE.findall(attr_val):
                if _INLINE_API_HINT_RE.search(hit):
                    self.inline_apis.append(hit)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._inside_script = False
        elif tag == "form" and self._active_form is not None:
            self.forms.append(self._active_form)
            self._active_form = None

    def handle_data(self, data: str) -> None:
        if not self._inside_script or not data:
            return
        for hit in _SCRIPT_PATH_RE.findall(data):
            if _INLINE_API_HINT_RE.search(hit):
                self.inline_apis.append(hit)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Bounded same-origin BFS spider for server-rendered MPA targets."
    )
    parser.add_argument("base", help="Base URL of the target application")
    parser.add_argument("outdir", help="Directory where crawl results are written")
    parser.add_argument(
        "-H",
        "--header",
        action="append",
        default=[],
        help='Extra request header, e.g. -H "X-CyberAgent-Identity: <grant>"',
    )
    parser.add_argument(
        "--cookie",
        default="",
        help="Optional Cookie header (prefer -H X-CyberAgent-Identity)",
    )
    parser.add_argument("--max", type=int, default=200, help="Maximum pages to fetch")
    parser.add_argument("--depth", type=int, default=4, help="Maximum BFS link depth")
    parser.add_argument("--delay", type=float, default=0.1, help="Delay in seconds between fetches")
    parser.add_argument("--include", default="", help="Optional regex filter that URLs must match")
    parser.add_argument(
        "--exclude",
        default="logout|signout|delete|remove|destroy",
        help="Regex of URLs and redirects to skip",
    )
    args = parser.parse_args(argv)

    base_url = args.base if args.base.startswith(("http://", "https://")) else f"https://{args.base}"
    out_dir = Path(args.outdir)
    out_dir.mkdir(parents=True, exist_ok=True)

    origin_parsed = urllib.parse.urlparse(base_url)
    origin_prefix = f"{origin_parsed.scheme}://{origin_parsed.netloc}"
    headers = parse_headers(args.header, args.cookie)
    include_re = re.compile(args.include) if args.include else None
    exclude_re = re.compile(args.exclude, re.IGNORECASE) if args.exclude else None

    blocked_redirects: list[dict[str, object]] = []
    opener = build_opener(origin_parsed, exclude_re=exclude_re, blocked=blocked_redirects)

    visited: set[str] = {base_url.split("#", 1)[0]}
    discovered_forms: dict[str, set[str]] = {}
    discovered_inline: set[str] = set()
    discovered_links: set[str] = set()
    queue: deque[tuple[str, int]] = deque([(base_url, 0)])

    fetched_count = 0
    while queue and fetched_count < args.max:
        current_url, depth = queue.popleft()
        fetched_count += 1
        body, _ = fetch(current_url, headers, opener=opener)
        if args.delay > 0:
            time.sleep(args.delay)
        if not body:
            continue

        parsed_doc = _MarkupSurfaceParser()
        try:
            parsed_doc.feed(body)
        except Exception:
            pass

        discovered_links.add(current_url.replace(origin_prefix, "", 1) or "/")

        for form in parsed_doc.forms:
            action_url = urllib.parse.urljoin(current_url, str(form["action"]) or current_url)
            if not same_origin(action_url, origin_parsed):
                continue
            endpoint_key = f"{form['method']} {action_url.replace(origin_prefix, '', 1)}"
            form_params = form["params"]
            assert isinstance(form_params, list)
            discovered_forms.setdefault(endpoint_key, set()).update(form_params)

        discovered_inline.update(parsed_doc.inline_apis)

        if depth >= args.depth:
            continue
        for href in parsed_doc.links:
            if href.startswith(("mailto:", "tel:", "javascript:", "#")):
                continue
            next_url = urllib.parse.urljoin(current_url, href).split("#", 1)[0]
            if not same_origin(next_url, origin_parsed):
                continue
            if _SKIP_ASSET_RE.search(next_url):
                continue
            if exclude_re is not None and exclude_re.search(next_url):
                continue
            if include_re is not None and not include_re.search(next_url):
                continue
            if next_url not in visited:
                visited.add(next_url)
                queue.append((next_url, depth + 1))

    form_lines = [
        f"{endpoint}  [{', '.join(sorted(params))}]\n"
        for endpoint, params in sorted(discovered_forms.items())
    ]
    (out_dir / "forms.txt").write_text("".join(form_lines), encoding="utf-8")
    (out_dir / "links.txt").write_text("\n".join(sorted(discovered_links)), encoding="utf-8")
    (out_dir / "api_inline.txt").write_text("\n".join(sorted(discovered_inline)), encoding="utf-8")

    print(f"[+] Crawled {fetched_count} pages (max={args.max}, depth={args.depth})")
    print(f"[+] Forms:       {len(discovered_forms)} -> forms.txt")
    print(f"[+] Inline APIs: {len(discovered_inline)} -> api_inline.txt")
    print(f"[+] Links:       {len(discovered_links)} -> links.txt")
    if blocked_redirects:
        print(f"[i] Blocked redirects (cross-origin/excluded): {len(blocked_redirects)}")
    if not args.header and not args.cookie:
        print(
            '[i] Unauthenticated crawl; pass -H "X-CyberAgent-Identity: <grant>" for authenticated pages.'
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
