"""Reusable IPv4/IPv6 extraction, validation, trusted-proxy handling, and masking."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Literal

from fastapi import Request

from app.core.config import Settings

IpScope = Literal["loopback", "private", "public", "unknown"]
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True)
class ResolvedIpInfo:
    """Validated and normalized IP metadata."""

    ip_address: str
    scope: IpScope
    from_trusted_proxy: bool = False


def parse_ip(raw_ip: str | None) -> IPAddress | None:
    """Validate and normalize an IPv4 or IPv6 literal, handling brackets cleanly."""
    if not raw_ip:
        return None
    candidate = raw_ip.strip()
    # Strip surrounding IPv6 brackets like "[::1]" if present.
    if candidate.startswith("[") and "]" in candidate:
        candidate = candidate[1 : candidate.index("]")]
    # Remove zone identifier on link-local IPv6 (e.g. fe80::1%eth0) safely.
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0]
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def classify_ip_scope(ip_obj: IPAddress | None) -> IpScope:
    """Classify an IP address as loopback, private, public, or unknown."""
    if ip_obj is None:
        return "unknown"
    if ip_obj.is_loopback:
        return "loopback"
    if ip_obj.is_private or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast:
        return "private"
    return "public"


def _build_trusted_networks(trusted_proxies: list[str]) -> list[IPNetwork]:
    networks: list[IPNetwork] = []
    for entry in trusted_proxies:
        try:
            if "/" in entry:
                networks.append(ipaddress.ip_network(entry, strict=False))
            else:
                addr = ipaddress.ip_address(entry)
                suffix = 32 if isinstance(addr, ipaddress.IPv4Address) else 128
                networks.append(ipaddress.ip_network(f"{addr}/{suffix}", strict=False))
        except ValueError:
            continue
    return networks


def _is_trusted_proxy(ip_obj: IPAddress | None, networks: list[IPNetwork]) -> bool:
    if ip_obj is None or not networks:
        return False
    return any(ip_obj in net for net in networks)


def resolve_client_ip(request: Request, settings: Settings) -> ResolvedIpInfo:
    """Extract client IP using direct peer by default; trust forwarded headers only from trusted proxies."""
    peer_raw = request.client.host if request.client and request.client.host else None
    peer_ip = parse_ip(peer_raw)
    trusted_networks = _build_trusted_networks(settings.trusted_proxy_list)

    if _is_trusted_proxy(peer_ip, trusted_networks):
        xff = request.headers.get("X-Forwarded-For")
        if xff:
            # Walk right-to-left skipping trusted proxies to avoid spoofed leftmost entries.
            parts = [part.strip() for part in xff.split(",") if part.strip()]
            for part in reversed(parts):
                candidate = parse_ip(part)
                if candidate is None:
                    continue
                if not _is_trusted_proxy(candidate, trusted_networks):
                    return ResolvedIpInfo(
                        ip_address=str(candidate),
                        scope=classify_ip_scope(candidate),
                        from_trusted_proxy=True,
                    )

        real_ip_header = request.headers.get("X-Real-IP")
        if real_ip_header:
            candidate = parse_ip(real_ip_header)
            if candidate is not None:
                return ResolvedIpInfo(
                    ip_address=str(candidate),
                    scope=classify_ip_scope(candidate),
                    from_trusted_proxy=True,
                )

    if peer_ip is None:
        return ResolvedIpInfo(ip_address="unknown", scope="unknown", from_trusted_proxy=False)

    return ResolvedIpInfo(
        ip_address=str(peer_ip),
        scope=classify_ip_scope(peer_ip),
        from_trusted_proxy=False,
    )


def mask_ip_address(ip_str: str | None) -> str:
    """Minimize public IP exposure for non-admin views while preserving loopback/private clarity."""
    ip_obj = parse_ip(ip_str)
    if ip_obj is None:
        return "unknown"
    if ip_obj.is_loopback or ip_obj.is_private:
        return str(ip_obj)
    if isinstance(ip_obj, ipaddress.IPv4Address):
        octets = str(ip_obj).split(".")
        return f"{octets[0]}.{octets[1]}.{octets[2]}.***"
    # Mask trailing half of IPv6 address.
    exploded = ip_obj.exploded.split(":")
    return ":".join(exploded[:4]) + ":****:****:****:****"
