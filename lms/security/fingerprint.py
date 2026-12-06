"""SessionSecurityMiddleware compares the browser family and network on successive requests."""

import hashlib
import ipaddress

from django.conf import settings


def client_ip(request):
    """Audit events and recovery throttling share this address. With proxy headers enabled,
    the deployment must ensure the first forwarded address comes from a trusted proxy.
    """
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "").strip()
    if forwarded and getattr(settings, "TRUST_PROXY_HEADERS", False):
        return forwarded.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR", "127.0.0.1").strip() or "127.0.0.1"


def _subnet_prefix(ip_text):
    """Turn an IP into its /24 (IPv4) or /48 (IPv6) subnet.

    Using the subnet instead of the exact IP avoids kicking users out when their
    campus Wi-Fi hands them a nearby address, while still catching a stolen token
    replayed from a different network.
    """
    try:
        address = ipaddress.ip_address(ip_text)
        if isinstance(address, ipaddress.IPv4Address):
            return str(ipaddress.ip_network(f"{address}/24", strict=False))
        return str(ipaddress.ip_network(f"{address}/48", strict=False))
    except ValueError:
        return "unknown-net"


def _browser_family(user_agent):
    """Match a coarse browser family so minor browser updates don't log people out."""
    ua_lower = (user_agent or "").lower()
    for family in ("firefox", "edg", "chrome", "safari", "curl", "python"):
        if family in ua_lower:
            return family
    return "other"


def device_fingerprint(request):
    """Hash browser family + subnet to spot a session cookie moved to another device."""
    browser = _browser_family(request.META.get("HTTP_USER_AGENT", ""))
    subnet = _subnet_prefix(client_ip(request))
    combined = f"{browser}|{subnet}".encode("utf-8")
    return hashlib.sha256(combined).hexdigest()
