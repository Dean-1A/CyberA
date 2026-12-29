"""One origin normal form shared by DAST entry validation, identity sessions and login.

The Dispatcher's browser service compares sites with the WHATWG ``URL.origin``
of the page it drives, so the server serializes hosts the way a browser does:
IDN domains as punycode (UTS #46, non-transitional), IPv6 as compressed hex
pieces (``::ffff:7f00:1``) and IPv4 in any numeric form as dotted decimal.
"""

import ipaddress
from urllib.parse import unquote, urlsplit

import idna

DEFAULT_PORTS = {"http": 80, "https": 443}
# WHATWG forbidden domain code points that can survive URL splitting.
FORBIDDEN_DOMAIN_CHARS = set(" #%/:<>?@[\\]^|") | {chr(c) for c in range(0x20)} | {"\x7f"}


class InvalidOrigin(ValueError):
    pass


def normalize_origin(url):
    """`scheme://host[:port]`: http(s) only, browser host form, default port dropped.

    Userinfo is rejected rather than stripped: a credentialed URL is never a
    valid site, and the Dispatcher's IdentitySessions refuses it as well.
    """
    if not isinstance(url, str):
        raise InvalidOrigin("URL must be a string")
    try:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        host = parts.hostname
        port = parts.port
        userinfo = parts.username is not None or parts.password is not None
    except ValueError as exc:
        raise InvalidOrigin("URL is malformed") from exc
    if scheme not in DEFAULT_PORTS or not host:
        raise InvalidOrigin("URL must be an HTTP(S) URL with a host")
    if userinfo or "@" in parts.netloc:
        raise InvalidOrigin("URL must not contain a username or password")
    host = _ipv6(host) if "[" in parts.netloc else _domain(host)
    return f"{scheme}://{host}" + (f":{port}" if port not in {None, DEFAULT_PORTS[scheme]} else "")


def _ipv6(host):
    if "%" in host:
        raise InvalidOrigin("IPv6 zone identifiers are not valid in a URL")
    try:
        packed = ipaddress.IPv6Address(host).packed
    except ValueError as exc:
        raise InvalidOrigin("URL host is not a valid IPv6 address") from exc
    hexes = [f"{int.from_bytes(packed[i:i + 2]):x}" for i in range(0, 16, 2)]
    # The first longest run of two or more zero pieces collapses to "::".
    best, best_len, start = None, 1, None
    for index, piece in enumerate([*hexes, "end"]):
        if piece == "0" and start is None:
            start = index
        elif piece != "0" and start is not None:
            if index - start > best_len:
                best, best_len = start, index - start
            start = None
    if best is None:
        return f"[{':'.join(hexes)}]"
    return f"[{':'.join(hexes[:best])}::{':'.join(hexes[best + best_len:])}]"


def ascii_domain(host):
    """A domain the way a browser puts it on the wire: UTS #46 mapped, punycode."""
    try:
        mapped = idna.uts46_remap(unquote(host), std3_rules=False, transitional=False)
        labels = [label if label.isascii() else idna.alabel(label).decode() for label in mapped.split(".")]
    except (idna.IDNAError, UnicodeError) as exc:
        raise InvalidOrigin("URL host is not a valid domain name") from exc
    domain = ".".join(labels).lower()
    if not domain or FORBIDDEN_DOMAIN_CHARS & set(domain):
        raise InvalidOrigin("URL host is not a valid domain name")
    return domain


def _domain(host):
    domain = ascii_domain(host)
    labels = domain.split(".")
    last = labels[-2] if labels[-1] == "" and len(labels) > 1 else labels[-1]
    ends_in_number = (last.isascii() and last.isdigit()) or (last and _ipv4_number(last) is not None)
    return _ipv4(labels) if ends_in_number else domain


def _ipv4_number(part):
    """WHATWG IPv4 number: decimal, 0x hex or leading-zero octal; None when not one."""
    base, digits = 10, part
    if part[:2].lower() == "0x":
        base, digits = 16, part[2:]
    elif len(part) > 1 and part.startswith("0"):
        base, digits = 8, part[1:]
    if digits == "":
        return 0
    if not (digits.isascii() and digits.isalnum()):
        return None
    try:
        return int(digits, base)
    except ValueError:
        return None


def _ipv4(labels):
    if labels[-1] == "":
        labels = labels[:-1]
    numbers = [_ipv4_number(label) if label else None for label in labels]
    if len(numbers) > 4 or None in numbers or any(n > 255 for n in numbers[:-1]) \
            or numbers[-1] >= 256 ** (5 - len(numbers)):
        raise InvalidOrigin("URL host is not a valid IPv4 address")
    value = numbers[-1] + sum(n * 256 ** (3 - i) for i, n in enumerate(numbers[:-1]))
    return str(ipaddress.IPv4Address(value))
