"""Who is calling, for the audit log: the caller's IP address and browser.

In Azure the API sits behind Container Apps ingress, which adds the address
it received the request from to the end of X-Forwarded-For. Anything before
that came from the caller and can be made up, so the address is read from the
right: `proxy_hops` entries in (1 = the one the ingress added). Without the
header (local runs, tests) the direct connection's address is used.
"""

from __future__ import annotations

import ipaddress

from fastapi import Request

USER_AGENT_MAX = 300


def _clean_ip(value: str) -> str | None:
    text = value.strip()
    # "[2001:db8::1]:443" and "203.0.113.7:51234" forms: drop the port.
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")]
    elif text.count(":") == 1:
        text = text.split(":", 1)[0]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def client_ip(request: Request, proxy_hops: int = 1) -> str | None:
    """The caller's IP address, or None when it can't be told."""
    forwarded = request.headers.get("x-forwarded-for", "")
    entries = [e for e in (part.strip() for part in forwarded.split(",")) if e]
    if proxy_hops > 0 and entries:
        return _clean_ip(entries[-min(proxy_hops, len(entries))])
    return _clean_ip(request.client.host) if request.client else None


def user_agent(request: Request) -> str | None:
    """The browser's User-Agent, shortened and without control characters."""
    raw = request.headers.get("user-agent", "")
    text = "".join(ch for ch in raw if ch.isprintable()).strip()
    return text[:USER_AGENT_MAX] or None


def caller_detail(request: Request, proxy_hops: int = 1) -> dict[str, str]:
    """{"ip": ..., "userAgent": ...} with only the parts that are known."""
    detail: dict[str, str] = {}
    ip = client_ip(request, proxy_hops)
    if ip:
        detail["ip"] = ip
    agent = user_agent(request)
    if agent:
        detail["userAgent"] = agent
    return detail
