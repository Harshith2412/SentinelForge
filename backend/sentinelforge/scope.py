"""Assessment target scope enforcement: exact lab allowlist, resolved-IP validation, no redirects out."""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

LAB_NETWORK = ipaddress.ip_network("10.66.0.0/16")


class ScopeError(ValueError):
    pass


def validate_ip(ip: str, *, allow_loopback=False) -> ipaddress._BaseAddress:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        raise ScopeError(f"not an IP address: {ip!r}") from None
    if addr.is_loopback:
        if allow_loopback:
            return addr
        raise ScopeError("loopback not permitted for this target")
    if addr not in LAB_NETWORK:
        raise ScopeError(f"{addr} outside lab network {LAB_NETWORK}")
    return addr


def validate_target(target: str, inventory: dict, *, resolver=None) -> dict:
    """target: hostname or IP that must be an exact lab-inventory entry."""
    if not target or len(target) > 253 or any(c in target for c in "/\\@ ?#"):
        raise ScopeError("malformed target")
    rec = inventory.get(target)
    if rec is None:
        raise ScopeError(f"{target!r} is not in the lab inventory allowlist")
    ip = rec.ip
    if resolver is not None:  # live DNS check: resolved address must match inventory and lab network
        resolved = resolver(target)
        if resolved != ip:
            raise ScopeError(f"resolved address {resolved} does not match inventory {ip}")
    if rec.classification == "live_local":
        validate_ip(ip, allow_loopback=True)
    else:
        validate_ip(ip)
    return {"hostname": rec.hostname, "ip": ip}


def validate_url(url: str, *, allow_loopback_ports: set[int] = frozenset()) -> str:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        raise ScopeError("unsupported URL")
    host = parts.hostname
    try:
        infos = {i[4][0] for i in socket.getaddrinfo(host, parts.port or 80, proto=socket.IPPROTO_TCP)}
    except socket.gaierror:
        raise ScopeError("unresolvable host") from None
    for ip in infos:
        addr = ipaddress.ip_address(ip)
        if addr.is_loopback:
            if parts.port not in allow_loopback_ports:
                raise ScopeError("loopback port not allowlisted")
        else:
            validate_ip(ip)
    return url


def check_redirect(location: str | None, **kw) -> None:
    if location:
        validate_url(location, **kw)
