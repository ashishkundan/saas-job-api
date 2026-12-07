"""URL monitoring, step 1: is a URL public (check it from the CertVision360
cloud) or internal (check it from the customer's gateway)? And the cloud
side's guarded TLS handshake.

Security - the cloud check runs inside CertVision360's own Azure network. A
customer could enter a URL that points at *our* private addresses (server-side
request forgery). So the cloud never connects to anything but a public address:

- every address the name resolves to must be public; one private address and
  the URL is refused (this also defeats mixed public/private DNS answers);
- it connects to the vetted IP itself, never the name again, so DNS can't
  change between the check and the connection (DNS rebinding);
- only a short list of ports, short timeouts, one TLS handshake and nothing
  sent after it; the certificate is read without being trusted;
- rate-limited per customer (see RateLimiter);
- private addresses are never returned to the caller (they could reveal our
  own private DNS zones).
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import ipaddress
import re
import socket
import ssl
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Awaitable, Callable, Literal
from urllib.parse import urlsplit

from cryptography import x509

Suggestion = Literal["cloud", "gateway"]
Reason = Literal[
    "public-reachable",
    "public-unreachable",
    "private-address",
    "internal-name",
    "not-in-public-dns",
    "dns-failed",
    "port-not-allowed",
]

MAX_URL_LENGTH = 2048
DNS_TIMEOUT_SECONDS = 3.0

# Names only ever used inside private networks (RFC 6761/6762/8375 and common
# company conventions). A name with no dot at all ("hr-portal") counts too.
INTERNAL_SUFFIXES = (
    ".local", ".lan", ".corp", ".internal", ".intranet", ".home.arpa", ".localdomain",
    ".localhost", ".test", ".invalid", ".example",
)

# Public-looking ranges the cloud must still never reach:
# - 168.63.129.16: Azure's platform endpoint (wire server, DNS, health probes);
# - NAT64 and 6to4/Teredo: IPv6 forms that can carry a private IPv4 address.
_BLOCKED_NETWORKS = tuple(
    ipaddress.ip_network(n) for n in ("168.63.129.16/32", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32")
)

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


class UrlError(ValueError):
    """The text isn't a URL the check can work with; the message says why, for the user."""


@dataclass(frozen=True)
class ParsedUrl:
    host: str  # lower case, IDN in punycode, IPv6 without brackets
    port: int
    url: str  # normalised: https://host[:port]


@dataclass(frozen=True)
class SeenCertificate:
    subject: str
    issuer: str
    valid_from: datetime
    valid_to: datetime
    fingerprint: str  # SHA-256, lower-case hex
    address: str  # the public IP it was read from
    der: bytes = field(default=b"", repr=False, compare=False)  # the certificate itself


@dataclass
class UrlCheck:
    url: str
    host: str
    port: int
    suggestion: Suggestion
    reason: Reason
    message: str
    # Public addresses only.
    addresses: list[str] = field(default_factory=list)
    certificate: SeenCertificate | None = None


class ResolveError(Exception):
    def __init__(self, kind: Literal["not-found", "failed"]):
        super().__init__(kind)
        self.kind = kind


class CloudCheckRefused(Exception):
    """The cloud won't connect: a private address or a port that isn't allowed."""

    def __init__(self, reason: Reason):
        super().__init__(reason)
        self.reason = reason


class CloudUnreachable(Exception):
    """Every public address was tried and the TLS handshake failed.

    error_code, as the gateway's TLS scanner reports it: TLS_HANDSHAKE_FAILED
    when something answered but not with TLS, else TARGET_UNREACHABLE."""

    def __init__(self, message: str, error_code: str = "TARGET_UNREACHABLE"):
        super().__init__(message)
        self.error_code = error_code


Resolver = Callable[[str, int], Awaitable[list[str]]]
Connector = Callable[[str, int, str, float], Awaitable[bytes]]


# ── Addresses and names ──


def _ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return None


def is_public_address(address: str) -> bool:
    """True only for globally routable unicast addresses outside the blocked ranges."""
    ip = _ip(address)
    if ip is None:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if not ip.is_global or ip.is_multicast:
        return False
    return not any(ip in net for net in _BLOCKED_NETWORKS if net.version == ip.version)


def is_internal_name(host: str) -> bool:
    if _ip(host) is not None:
        return False
    return "." not in host or host == "localhost" or host.endswith(INTERNAL_SUFFIXES)


def parse_url(text: str) -> ParsedUrl:
    raw = (text or "").strip()
    if not raw:
        raise UrlError("Enter a URL, for example https://www.example.com.")
    if len(raw) > MAX_URL_LENGTH:
        raise UrlError("That URL is too long.")
    if "://" not in raw:
        raw = "https://" + raw
    parts = urlsplit(raw)
    if parts.scheme.lower() != "https":
        raise UrlError("Only https:// addresses have a certificate to check.")
    if parts.username is not None or parts.password is not None:
        raise UrlError("Leave out any user name and password.")
    try:
        port = parts.port or 443
    except ValueError:
        raise UrlError("That port isn't valid.") from None
    host = (parts.hostname or "").rstrip(".")
    if not host:
        raise UrlError("Enter a host name, for example https://www.example.com.")
    ip = _ip(host)
    if ip is not None:
        host = str(ip)
    else:
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise UrlError("That host name isn't valid.") from None
        if len(host) > 253 or not all(_LABEL.match(label) for label in host.split(".")):
            raise UrlError("That host name isn't valid.")
    shown = f"[{host}]" if ":" in host else host
    return ParsedUrl(host=host, port=port, url=f"https://{shown}" + ("" if port == 443 else f":{port}"))


# ── DNS and the TLS handshake (the real network; tests pass their own) ──


async def system_resolve(host: str, port: int) -> list[str]:
    """Addresses for a name, IPv4 first. ResolveError('not-found') when DNS says it doesn't exist."""
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(loop.getaddrinfo(host, port, type=socket.SOCK_STREAM), DNS_TIMEOUT_SECONDS)
    except socket.gaierror as exc:
        not_found = {socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)}
        raise ResolveError("not-found" if exc.errno in not_found else "failed") from None
    except (asyncio.TimeoutError, OSError):
        raise ResolveError("failed") from None
    addresses = {info[4][0].split("%", 1)[0] for info in infos}
    return sorted(addresses, key=lambda a: (":" in a, a))


async def tls_handshake(address: str, port: int, server_name: str, timeout: float) -> bytes:
    """Connect to this exact IP, do one TLS handshake (SNI = server_name) and
    return the certificate the server presents, untrusted. Nothing else is sent."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    sni = "" if _ip(server_name) is not None else server_name
    _reader, writer = await asyncio.wait_for(
        asyncio.open_connection(address, port, ssl=context, server_hostname=sni, ssl_handshake_timeout=timeout), timeout
    )
    try:
        der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
    finally:
        writer.close()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(writer.wait_closed(), 1.0)
    if not der:
        raise ssl.SSLError("the server presented no certificate")
    return der


def describe_certificate(der: bytes, address: str) -> SeenCertificate:
    cert = x509.load_der_x509_certificate(der)
    return SeenCertificate(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        valid_from=cert.not_valid_before_utc.astimezone(timezone.utc),
        valid_to=cert.not_valid_after_utc.astimezone(timezone.utc),
        fingerprint=hashlib.sha256(der).hexdigest(),
        address=address,
        der=der,
    )


async def fetch_public_certificate(
    url: ParsedUrl,
    *,
    resolve: Resolver,
    connect: Connector,
    allowed_ports: frozenset[int],
    timeout: float,
) -> SeenCertificate:
    """The cloud scanner's only way out: public addresses, allowed ports, one
    handshake per address (at most two addresses). Raises CloudCheckRefused,
    ResolveError or CloudUnreachable."""
    if url.port not in allowed_ports:
        raise CloudCheckRefused("port-not-allowed")
    addresses = [url.host] if _ip(url.host) is not None else await resolve(url.host, url.port)
    if not addresses:
        raise ResolveError("not-found")
    if not all(is_public_address(a) for a in addresses):
        raise CloudCheckRefused("private-address")
    last: Exception | None = None
    for address in addresses[:2]:
        # Re-checked right before connecting: this function must never dial a private address.
        if not is_public_address(address):
            raise CloudCheckRefused("private-address")
        try:
            der = await connect(address, url.port, url.host, timeout)
            return describe_certificate(der, address)
        except (OSError, ssl.SSLError, asyncio.TimeoutError, ValueError) as exc:
            last = exc
    if isinstance(last, ssl.SSLError):
        code = "TLS_HANDSHAKE_FAILED"
    elif isinstance(last, ValueError):  # a certificate that can't be read
        code = "PROTOCOL_ERROR"
    else:
        code = "TARGET_UNREACHABLE"
    raise CloudUnreachable(str(last) if last else "no address answered", code)


# ── The suggestion ──


def _ports_text(ports: frozenset[int]) -> str:
    listed = sorted(ports)
    return ", ".join(str(p) for p in listed[:-1]) + (f" and {listed[-1]}" if len(listed) > 1 else str(listed[0]))


def reason_message(reason: Reason, allowed_ports: frozenset[int]) -> str:
    return {
        "public-reachable": "Reachable from the internet: CertVision360 can check it from the cloud, no gateway needed.",
        "public-unreachable": (
            "The name is public, but CertVision360 couldn't connect to it from the internet (a firewall or VPN may "
            "block it). Check it from your gateway."
        ),
        "private-address": "This address is private, inside a company network. Check it from your gateway.",
        "internal-name": "This name is only used inside company networks. Check it from your gateway.",
        "not-in-public-dns": "This name isn't in public DNS, so it's only known inside your network. Check it from your gateway.",
        "dns-failed": "Public DNS didn't answer for this name. If it's an intranet site, check it from your gateway.",
        "port-not-allowed": (
            f"The CertVision360 cloud checks only ports {_ports_text(allowed_ports)}. Check this one from your gateway."
        ),
    }[reason]


async def check_url(
    url: ParsedUrl,
    *,
    resolve: Resolver,
    connect: Connector,
    allowed_ports: frozenset[int],
    timeout: float,
) -> UrlCheck:
    """Suggest where to check a URL from. Only a URL the cloud actually
    reached (a certificate came back) is suggested for the cloud."""

    def result(reason: Reason, addresses: list[str] | None = None, cert: SeenCertificate | None = None) -> UrlCheck:
        return UrlCheck(
            url=url.url,
            host=url.host,
            port=url.port,
            suggestion="cloud" if reason == "public-reachable" else "gateway",
            reason=reason,
            message=reason_message(reason, allowed_ports),
            addresses=[a for a in (addresses or []) if is_public_address(a)],
            certificate=cert,
        )

    if is_internal_name(url.host):
        return result("internal-name")
    if _ip(url.host) is not None:
        addresses = [url.host]
    else:
        try:
            addresses = await resolve(url.host, url.port)
        except ResolveError as exc:
            return result("not-in-public-dns" if exc.kind == "not-found" else "dns-failed")
        if not addresses:
            return result("not-in-public-dns")
    if not all(is_public_address(a) for a in addresses):
        return result("private-address", addresses)
    if url.port not in allowed_ports:
        return result("port-not-allowed", addresses)
    try:
        # Resolve again inside: the address used is the one vetted right before connecting.
        cert = await fetch_public_certificate(url, resolve=resolve, connect=connect, allowed_ports=allowed_ports, timeout=timeout)
    except CloudCheckRefused as exc:
        return result(exc.reason, addresses)
    except ResolveError as exc:
        return result("not-in-public-dns" if exc.kind == "not-found" else "dns-failed")
    except CloudUnreachable:
        return result("public-unreachable", addresses)
    return result("public-reachable", addresses, cert)


# ── Rate limit ──


class RateLimiter:
    """At most `limit` calls per `window` seconds per key (a customer), in memory.
    Per API replica; enough to stop one customer using the cloud as a port scanner."""

    def __init__(self, limit: int, window: float = 60.0, now: Callable[[], float] = time.monotonic):
        self._limit = limit
        self._window = window
        self._now = now
        self._calls: dict[str, deque[float]] = {}

    def allow(self, key: str) -> bool:
        now = self._now()
        calls = self._calls.setdefault(key, deque())
        while calls and now - calls[0] >= self._window:
            calls.popleft()
        if len(calls) >= self._limit:
            return False
        calls.append(now)
        return True
