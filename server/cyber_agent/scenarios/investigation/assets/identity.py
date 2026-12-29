"""Pure normalization. Identity relationships never prove reachability or scope."""

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from cyber_agent.scenarios.investigation.assets.models import ObservationInput
from cyber_agent.scenarios.investigation.origin import InvalidOrigin, ascii_domain


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def host_name(value: str) -> tuple[str, str]:
    raw = value.rstrip(".")
    try:
        return "ip", str(ipaddress.ip_address(raw.strip("[]")))
    except ValueError:
        pass
    try:
        host = ascii_domain(raw)
    except InvalidOrigin:
        host = ""
    if (
        not host
        or len(host) > 253
        or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in host.split(".")
        )
    ):
        raise ValueError("invalid domain or IP; supply a hostname without credentials")
    if re.fullmatch(r"[0-9.]+", host):
        raise ValueError("invalid IP address")
    return "domain", host


@dataclass(frozen=True)
class Identity:
    kind: str
    fields: dict
    label: str

    @property
    def digest(self):
        return hashlib.sha256(canonical([self.kind, self.fields]).encode()).hexdigest()


@dataclass(frozen=True)
class Topology:
    identities: tuple[Identity, ...]
    # Index endpoints refer to identities, not database IDs.
    relations: tuple[tuple[int, int, str], ...]
    target_index: int
    host_index: int
    root_index: int | None


def normalize(value: ObservationInput) -> Topology:
    parsed = None
    if value.kind in {"web_origin", "endpoint"}:
        parsed = urlsplit(value.target)
        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or "?" in value.target
            or "#" in value.target
            or any(ord(c) < 32 or c.isspace() or c == "\\" for c in value.target)
        ):
            raise ValueError(
                "supply an HTTP(S) identity URL without userinfo, query or fragment"
            )
        kind, host = host_name(parsed.hostname)
        port = (
            parsed.port
            if parsed.port is not None
            else (443 if parsed.scheme.lower() == "https" else 80)
        )
        if port < 1:
            raise ValueError("invalid port")
        if value.kind == "web_origin" and parsed.path not in {"", "/"}:
            raise ValueError("web_origin must not contain an endpoint path")
    else:
        kind, host = host_name(value.target)
        port = value.port
        if value.kind in {"domain", "ip"} and kind != value.kind:
            raise ValueError("target does not match asset kind")
    identities = [Identity(kind, {"host": host}, host)]
    edges = []
    root_index = None
    if value.root_domain:
        root_kind, root = host_name(value.root_domain)
        if (
            root_kind != "domain"
            or kind != "domain"
            or not (host == root or host.endswith("." + root))
        ):
            raise ValueError("root_domain must be an explicit DNS suffix of the domain")
        if root == host:
            root_index = 0
        else:
            root_index = len(identities)
            identities.append(Identity("domain", {"host": root}, root))
            edges.append((0, root_index, "SUBDOMAIN_OF"))
    if value.resolved_ip:
        # Identity-only linkage: same physical server under another name;
        # never proves reachability or propagates authorization.
        if kind != "domain":
            raise ValueError("resolved_ip only applies to domain-hosted targets")
        resolve_kind, address = host_name(value.resolved_ip)
        if resolve_kind != "ip":
            # Hex-looking hostnames must never enter the bucket as IP assets.
            raise ValueError("resolved_ip must be an IP address")
        resolve_index = len(identities)
        identities.append(Identity("ip", {"host": address}, address))
        edges.append((0, resolve_index, "RESOLVES_TO"))
    target = 0
    if value.kind in {"service", "web_origin", "endpoint"}:
        transport = value.transport if value.kind == "service" else "tcp"
        service = len(identities)
        identities.append(
            Identity(
                "service",
                {"host": host, "transport": transport, "port": port},
                f"{host}:{port}/{transport}",
            )
        )
        edges.append((0, service, "EXPOSES"))
        target = service
    if parsed:
        scheme = parsed.scheme.lower()
        authority = f"[{host}]" if kind == "ip" else host
        origin_url = f"{scheme}://{authority}" + (
            f":{port}" if port != (443 if scheme == "https" else 80) else ""
        )
        origin = len(identities)
        origin_fields = {"scheme": scheme, "host": host, "port": port}
        identities.append(Identity("web_origin", origin_fields, origin_url))
        edges.append((service, origin, "HAS_ORIGIN"))
        target = origin
        if value.kind == "endpoint":
            target = len(identities)
            path = parsed.path or "/"
            fields = {
                "origin": origin_fields,
                "method": value.method.upper(),
                "path": path,
                "route_kind": value.route_kind,
            }
            identities.append(
                Identity(
                    "endpoint", fields, f"{value.method.upper()} {origin_url}{path}"
                )
            )
            edges.append((origin, target, "HAS_ENDPOINT"))
    return Topology(tuple(identities), tuple(edges), target, 0, root_index)
