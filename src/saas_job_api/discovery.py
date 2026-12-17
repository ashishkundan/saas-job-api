"""Network discovery (backlog item W): find TLS endpoints in an address range.

A customer admin gives an IPv4 range (CIDR such as 10.0.0.0/24, a span such
as 10.0.0.10-10.0.0.60, or one address) and a few ports. One job of type
``tls-discovery`` goes to a gateway of theirs that runs TLS scans. The
gateway checks each address against its own allowed ranges, tries the ports
at a slow, steady pace, reads the certificate of every address:port that
answers with TLS (in the usual sandbox, one address:port at a time) and
sends back what it found. Nothing is added as a scan target here: the
portal shows the list and the customer picks what to keep.

Limits, so a sweep never looks like an attack on the customer's network:
at most MAX_ADDRESSES addresses (a /24) and MAX_PORTS ports per run, one
unfinished discovery per customer, private address space only.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any, Literal

DISCOVERY_JOB_TYPE = "tls-discovery"
DISCOVERY_PLUGIN = "tls-scanner"
MAX_ADDRESSES = 256
MAX_PORTS = 8
DEFAULT_PORTS: tuple[int, ...] = (443, 8443)
# Generous: 256 addresses x 8 ports at ~20 tries a second is under 2 minutes,
# plus one short sandboxed TLS read per endpoint that answers.
DISCOVERY_TIMEOUT_SECONDS = 1800

# Customer networks only: a gateway must never be pointed at the internet,
# or at its own host, link-local or cloud metadata addresses.
_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")
)

_SPAN = re.compile(r"^\s*([0-9.]+)\s*-\s*([0-9.]+)\s*$")


class RangeError(ValueError):
    """The range can't be swept; the message is shown to the customer."""


@dataclass(frozen=True, slots=True)
class AddressRange:
    """An inclusive span of IPv4 addresses, as typed (normalised) and as bounds."""

    text: str
    first: ipaddress.IPv4Address
    last: ipaddress.IPv4Address

    @property
    def size(self) -> int:
        return int(self.last) - int(self.first) + 1

    def __contains__(self, address: str) -> bool:
        try:
            ip = ipaddress.IPv4Address(address)
        except ValueError:
            return False
        return self.first <= ip <= self.last


def _address(text: str) -> ipaddress.IPv4Address:
    try:
        return ipaddress.IPv4Address(text.strip())
    except ValueError:
        raise RangeError(f"'{text.strip()}' is not an IPv4 address") from None


def _private(first: ipaddress.IPv4Address, last: ipaddress.IPv4Address) -> bool:
    return any(first in net and last in net for net in _PRIVATE_NETWORKS)


def parse_range(text: str) -> AddressRange:
    """Read a CIDR, a first-last span or one address; RangeError if it is
    not IPv4, too big, or not wholly inside one private network."""
    raw = (text or "").strip()
    if not raw:
        raise RangeError("enter an address range, e.g. 10.0.0.0/24")
    span = _SPAN.match(raw)
    if span:
        first, last = _address(span.group(1)), _address(span.group(2))
        if last < first:
            raise RangeError("the range ends before it starts")
        normalised = f"{first}-{last}"
    elif "/" in raw:
        try:
            net = ipaddress.IPv4Network(raw, strict=False)
        except ValueError:
            raise RangeError(f"'{raw}' is not an IPv4 range such as 10.0.0.0/24") from None
        first, last = net.network_address, net.broadcast_address
        normalised = str(net)
    else:
        first = last = _address(raw)
        normalised = str(first)
    size = int(last) - int(first) + 1
    if size > MAX_ADDRESSES:
        raise RangeError(f"a range can have at most {MAX_ADDRESSES} addresses (a /24); this one has {size}")
    if not _private(first, last):
        raise RangeError("only private network addresses can be swept (10.x, 172.16-31.x, 192.168.x, 100.64-127.x)")
    return AddressRange(text=normalised, first=first, last=last)


def parse_ports(ports: list[int] | None) -> list[int]:
    chosen = sorted(set(ports)) if ports else list(DEFAULT_PORTS)
    if len(chosen) > MAX_PORTS:
        raise RangeError(f"choose at most {MAX_PORTS} ports")
    for port in chosen:
        if not 1 <= port <= 65535:
            raise RangeError(f"{port} is not a port number")
    return chosen


def discovery_payload(
    *, tenant_id: str, address_range: AddressRange, ports: list[int], plugin_version: str, appliance_check: bool = False
) -> dict[str, Any]:
    """What the gateway gets. No targetId: a discovery scans no saved target.
    applianceCheck: the customer ticked "also check for F5 / NetScaler"; the
    gateway then sends each endpoint that answered with TLS at most two
    sign-in-free requests to the F5 and NetScaler management APIs."""
    return {
        "kind": "discovery",
        "pluginRef": DISCOVERY_PLUGIN,
        "pluginVersion": plugin_version,
        "tenantId": tenant_id,
        "range": address_range.text,
        "ports": ports,
        "timeoutSeconds": DISCOVERY_TIMEOUT_SECONDS,
        "applianceCheck": appliance_check,
    }


ApplianceHint = Literal["f5", "netscaler"]

# Default certificates the appliances ship with, which often stay on their
# management interface. A hint only: it is confirmed when the appliance
# reader signs in.
_NETSCALER = re.compile(r"\b(citrix|netscaler) ANG\b", re.IGNORECASE)
# F5 BIG-IP's default: CN=localhost.localdomain, O=MyCompany (Seattle). The
# host name alone is too common (many Linux defaults) to count.
_F5 = re.compile(r"\bF5 Networks\b", re.IGNORECASE)
_F5_DEFAULT = (re.compile(r"localhost\.localdomain", re.IGNORECASE), re.compile(r"\bMyCompany\b", re.IGNORECASE))


HintSource = Literal["certificate", "check"]


def appliance_hint(subject: str | None, issuer: str | None) -> ApplianceHint | None:
    text = f"{subject or ''} {issuer or ''}"
    if _NETSCALER.search(text):
        return "netscaler"
    if _F5.search(text) or all(p.search(text) for p in _F5_DEFAULT):
        return "f5"
    return None


def endpoint_hint(found: dict[str, Any]) -> tuple[ApplianceHint | None, HintSource | None]:
    """The appliance an endpoint most likely is, and why. The gateway's
    management API check (applianceAnswer) wins: the endpoint answered like
    that appliance's API. Otherwise the default certificate names."""
    answer = found.get("applianceAnswer")
    if answer in ("f5", "netscaler"):
        return answer, "check"
    hint = appliance_hint(found.get("subject"), found.get("issuer"))
    return hint, ("certificate" if hint else None)
