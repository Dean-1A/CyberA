"""Explicit egress proxy environment for a Worker container.

Every tool that honours the conventional proxy and CA variables (curl, Python
requests/urllib, Node fetch, git, Go, openssl) then goes through the recording
gateway and trusts its MITM CA, with no per-call flags. Chromium ignores these
variables; the project browser chains to the same proxy on its own.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from agent_dispatcher.config import EgressProxyConfig

PROXY_NAMES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")
CA_NAMES = ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO")
PROXY_ENV = frozenset(
    {*PROXY_NAMES, *CA_NAMES, "NODE_EXTRA_CA_CERTS", "NODE_USE_ENV_PROXY", "NO_PROXY", "no_proxy"}
)
LOCAL = ("localhost", "127.0.0.1", "::1")


def host(url: str | None) -> str | None:
    try:
        return urlsplit(str(url)).hostname if url else None
    except ValueError:
        return None


def proxy_env(proxy: EgressProxyConfig, direct: list[str | None]) -> dict[str, str]:
    """``direct``: control-plane and LLM hosts that must never reach the gateway."""
    bypass = dict.fromkeys(h.lower() for h in [*LOCAL, *direct, *proxy.no_proxy] if h)
    no_proxy = ",".join(bypass)
    return {
        **dict.fromkeys(PROXY_NAMES, proxy.url),
        # Node 24+ (and 22.21+) honour the proxy variables in fetch/http only with this.
        "NODE_USE_ENV_PROXY": "1",
        **dict.fromkeys(CA_NAMES, proxy.ca_bundle),
        "NODE_EXTRA_CA_CERTS": proxy.ca_cert,
        "NO_PROXY": no_proxy,
        "no_proxy": no_proxy,
    }
