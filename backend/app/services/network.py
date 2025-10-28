from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse


BLOCKED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),   # Loopback
    ipaddress.ip_network("10.0.0.0/8"),    # RFC1918
    ipaddress.ip_network("172.16.0.0/12"), # RFC1918
    ipaddress.ip_network("192.168.0.0/16"),# RFC1918
    ipaddress.ip_network("169.254.0.0/16"),# Link-local
    ipaddress.ip_network("100.64.0.0/10"), # Carrier-grade NAT
    ipaddress.ip_network("::1/128"),       # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),      # IPv6 unique local
    ipaddress.ip_network("fe80::/10"),     # IPv6 link-local
]

# Common cloud metadata IPs
BLOCKED_IPS = {
    "169.254.169.254",  # AWS/GCP/Azure metadata
}


def _resolve_host_ips(hostname: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    infos = socket.getaddrinfo(hostname, None)
    ips: list[ipaddress._BaseAddress] = []
    for info in infos:
        ip_str = info[4][0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            ips.append(ip_obj)
        except ValueError:
            continue
    return ips


def assert_url_safe(url: str) -> None:
    """Validate URL for SSRF safety.

    - Must be http/https
    - Host must not resolve to private, loopback, link-local, or metadata IPs
    """
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Only http/https URLs are allowed")
    if not parsed.hostname:
        raise ValueError("Invalid URL")

    if parsed.hostname in BLOCKED_IPS:
        raise ValueError("Access to metadata IP is blocked")

    for ip_obj in _resolve_host_ips(parsed.hostname):
        for net in BLOCKED_NETWORKS:
            if ip_obj in net:
                raise ValueError("Access to private or link-local IPs is blocked")
