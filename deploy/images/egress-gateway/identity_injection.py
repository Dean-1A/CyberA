"""Add a published identity's credentials to a request carrying a grant header.

The Agent sends ``X-CyberAgent-Identity: <grant>`` (from ``browser_session
gateway_grant``), never a Cookie or token. The header is always removed first.
The gateway attributes the source IP to a project, asks the Dispatcher (which
asks the project's browser service) for the grant's credentials for this exact URL, and
adds them. Recording keeps the request as the Agent sent it plus an injection
marker; injected values in the response are masked before the Agent or the
traffic store sees them. Any failure answers locally and forwards nothing.
Masking needs the whole body, so such a response is never streamed by the
recorder (``needs_whole_response``). Holding it is still bounded by the
recorder's ``stream_body_limit``: a declared length over it is refused, an
unknown length is held up to it and withheld past it.

This is the one way a Step's requests carry a published identity, so the
gateway does not start without the Dispatcher URL and token.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import quote

import control_file

try:
    from mitmproxy import ctx, exceptions, http
    from mitmproxy.net.http.http1 import expected_http_body_size
    from mitmproxy.utils import human
except ImportError:  # Allows pure unit tests without mitmproxy installed.
    ctx = None
    exceptions = None
    http = None
    expected_http_body_size = None
    human = None

LOG = logging.getLogger(__name__)
MIN_TOKEN_CHARS = 32  # The Dispatcher's gateway_identity_token minimum.
HEADER = "x-cyberagent-identity"
MARKER = b"X-CyberAgent-Identity-Injected"
CACHE_SECONDS = 30
CACHE_LIMIT = 1024
MIN_SECRET = 8
REDACTED = "<injected-credential>"


def request_origin(request: http.Request) -> str:
    scheme = request.scheme.lower()
    host = request.pretty_host.lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    default = {"http": 80, "https": 443}.get(scheme)
    return f"{scheme}://{host}" + ("" if request.port == default else f":{request.port}")


def secrets(credentials) -> list[str]:
    values = []
    for part in (credentials.get("cookie") or "").split(";"):
        _, _, value = part.strip().partition("=")
        values.append(value)
    authorization = credentials.get("authorization") or ""
    values += [authorization, authorization.partition(" ")[2]]
    found = {value for value in values if len(value) >= MIN_SECRET}
    found |= {quote(value, safe="") for value in found}
    return sorted(found, key=len, reverse=True)


def mask(text: str, values) -> str:
    for value in values:
        text = text.replace(value, REDACTED)
    return text


def mask_body(response: http.Response, values) -> None:
    content = response.get_content(strict=False)
    if content:
        masked = content
        for value in values:
            masked = masked.replace(value.encode(), REDACTED.encode())
        if masked != content:
            response.set_content(masked)


class HeldBody:
    """Stream callable for a body of unknown length: deliver it masked in one piece at the end.

    mitmproxy would otherwise start streaming it unmasked once it passes the
    limit. Past the limit nothing more is kept or delivered: the Agent gets an
    empty body rather than an unmasked one.
    """

    def __init__(self, flow: http.HTTPFlow, values, limit: int):
        self.flow, self.values, self.limit = flow, values, limit
        self.held = bytearray()

    def __call__(self, data: bytes) -> list[bytes]:
        if self.held is None:
            return []
        if data:
            self.held += data
            if len(self.held) > self.limit:
                self.held = None
                LOG.warning("withheld an identity response over %d bytes: %s",
                            self.limit, self.flow.request.pretty_url)
            return []
        response = self.flow.response
        response.raw_content, self.held = bytes(self.held), bytearray()
        # The client got no Content-Length; keep the record to the headers it saw.
        sent_length = "content-length" in response.headers
        mask_body(response, self.values)
        if not sent_length:
            response.headers.pop("content-length", None)
        return [response.raw_content] if response.raw_content else []


def refuse(flow: http.HTTPFlow, status: int, code: str) -> None:
    flow.response = http.Response.make(
        status, f"identity injection refused: {code}\n".encode(),
        {"Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store"},
    )


class IdentityInjection:
    def __init__(self):
        self.control = control_file.View()
        self.cache = {}
        self.token = None

    def load(self, loader):
        loader.add_option(
            "identity_dispatcher_url", str, "",
            "Dispatcher base URL for gateway identity lookups (required).",
        )
        loader.add_option(
            "identity_token_file", str, "",
            "File holding the Dispatcher gateway_identity_token (required).",
        )

    def configure(self, updated):
        if not {"identity_dispatcher_url", "identity_token_file"} & set(updated):
            return
        url, path = ctx.options.identity_dispatcher_url, ctx.options.identity_token_file
        if not url or not path:
            raise exceptions.OptionsError(
                "identity injection needs identity_dispatcher_url and identity_token_file"
            )
        try:
            token = Path(path).read_text().strip()
        except OSError as exc:
            raise exceptions.OptionsError(f"cannot read identity_token_file: {exc}") from None
        if len(token) < MIN_TOKEN_CHARS:
            raise exceptions.OptionsError(
                f"identity_token_file must hold the Dispatcher's gateway_identity_token "
                f"(at least {MIN_TOKEN_CHARS} characters)"
            )
        self.token = token

    def project(self, flow: http.HTTPFlow):
        traffic_dir = getattr(ctx.options, "traffic_dir", "")
        if traffic_dir:
            try:
                self.control.refresh(Path(traffic_dir) / "_control.json")
            except (OSError, ValueError) as exc:
                LOG.warning("identity injection keeps the last control file: %s", exc)
        address = flow.client_conn.peername[0] if flow.client_conn.peername else ""
        return self.control.ip_to_project.get(address)

    def lookup(self, project: str, grant: str, url: str):
        body = json.dumps({"project_id": project, "token": grant, "url": url}).encode()
        request = urllib.request.Request(
            ctx.options.identity_dispatcher_url.rstrip("/") + "/v1/gateway/identity",
            data=body, method="POST",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.token}"},
        )
        # The Dispatcher is a NO_PROXY control-plane host; never send this via a proxy.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=20) as response:
                return json.loads(response.read(64 * 1024))["result"], None
        except urllib.error.HTTPError as exc:
            if exc.code == 401:
                # The Dispatcher's gateway_identity_token and this token file differ.
                LOG.error("Dispatcher rejected the gateway identity token: "
                          "identity_token_file must match gateway_identity_token")
                return None, "gateway_token_mismatch"
            try:
                detail = json.loads(exc.read(4096)).get("detail")
            except ValueError:
                detail = None
            code = detail if isinstance(detail, str) and detail.isidentifier() else "identity_refused"
            return None, code
        except (OSError, ValueError, KeyError):
            return None, "identity_unavailable"

    async def requestheaders(self, flow: http.HTTPFlow) -> None:
        if getattr(flow, "response", None) is not None:
            headers = flow.request.headers
            if hasattr(headers, "get_all"):
                if headers.get_all(HEADER):
                    del headers[HEADER]  # Never forwarded, never recorded.
                    if hasattr(headers, "fields"):
                        flow.metadata["identity_recorded_request_fields"] = tuple(
                            headers.fields
                        )
            else:
                for key in [k for k in list(headers) if str(k).lower() == HEADER]:
                    del headers[key]
            return
        grants = flow.request.headers.get_all(HEADER)
        if not grants:
            return
        del flow.request.headers[HEADER]  # Never forwarded, never recorded.
        flow.metadata["identity_recorded_request_fields"] = tuple(flow.request.headers.fields)
        project = self.project(flow)
        if project is None:
            return refuse(flow, 403, "unattributed_source")
        if len(grants) != 1 or flow.request.method.upper() in {"TRACE", "CONNECT"}:
            return refuse(flow, 400, "invalid_request")
        if "cookie" in flow.request.headers or "authorization" in flow.request.headers:
            return refuse(flow, 400, "caller_credentials")
        url, origin = flow.request.pretty_url, request_origin(flow.request)
        # The browser service picks cookies by the URL's path (RFC 6265 path-match), so a
        # cached answer is reused only for the same path, never origin-wide.
        path = flow.request.path.partition("?")[0]
        key = (project, hashlib.sha256(grants[0].encode()).hexdigest(), origin, path)
        now = time.monotonic()
        cached = self.cache.get(key)
        if cached and cached[0] > now:
            credentials, code = cached[1], None
        else:
            credentials, code = await asyncio.to_thread(self.lookup, project, grants[0], url)
            if credentials is not None:
                if len(self.cache) >= CACHE_LIMIT:
                    self.cache.clear()
                self.cache[key] = (now + CACHE_SECONDS, credentials)
        if credentials is None:
            return refuse(flow, 403 if code != "identity_unavailable" else 503, code)
        # The browser service already checked the exact site; recheck what is forwarded.
        if credentials.get("site") != origin:
            return refuse(flow, 403, "identity_scope")
        if credentials.get("cookie"):
            flow.request.headers["Cookie"] = credentials["cookie"]
        if credentials.get("authorization"):
            flow.request.headers["Authorization"] = credentials["authorization"]
        flow.metadata["identity_recorded_request_fields"] += (
            (MARKER, f'{credentials["account"]} {credentials["version"]}'.encode()),
        )
        flow.metadata["identity_secrets"] = secrets(credentials)
        # Masking needs the whole response; body-streaming addons must not stream it.
        flow.metadata["needs_whole_response"] = True

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        # Runs before the headers go out, whether or not the body is streamed.
        values = flow.metadata.get("identity_secrets")
        if not values or flow.response is None:
            return
        fields = []
        for name, value in flow.response.headers.fields:
            text = value.decode("latin-1")
            if name.lower() == b"set-cookie":
                cookie, _, attributes = text.partition(";")
                text = cookie.partition("=")[0] + "=" + REDACTED + (";" + attributes if attributes else "")
            fields.append((name, mask(text, values).encode("latin-1")))
        flow.response.headers.fields = tuple(fields)
        # Never hold a whole body of any size: a 6.7 GB download held in gateway
        # memory froze a whole host. Bound the hold by the recorder's limit.
        limit = human.parse_size(getattr(ctx.options, "stream_body_limit", "") or None)
        if limit is None:
            return  # Nothing is streamed; the response hook masks the whole body.
        try:
            size = expected_http_body_size(flow.request, flow.response)
        except ValueError:
            size = None
        if size is None or size < 0:
            flow.response.stream = HeldBody(flow, values, limit)
        elif size > limit:
            LOG.warning("refused an identity response over %d bytes: %s",
                        limit, flow.request.pretty_url)
            flow.kill()

    def response(self, flow: http.HTTPFlow) -> None:
        values = flow.metadata.get("identity_secrets")
        if values and flow.response is not None:
            mask_body(flow.response, values)


addons = [IdentityInjection()]
