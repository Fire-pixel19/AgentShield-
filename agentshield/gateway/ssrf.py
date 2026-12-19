"""SSRF URL validator: scheme allowlist, resolve-once-and-pin IP, redirect re-check (SSRF-01)."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

ALLOWED_SCHEMES = frozenset({"http", "https"})

_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata.goog",
        "169.254.169.254",
    }
)

_METADATA_NETWORKS = (
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("100.100.100.200/32"),  # Alibaba metadata
)

ResolverFn = Callable[[str], list[str]]


class SsrfValidationError(ValueError):
    """Structured error raised when a URL fails SSRF safety checks."""

    def __init__(self, code: str, message: str, *, resolved_ip: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.resolved_ip = resolved_ip


@dataclass(frozen=True)
class ValidatedUrl:
    """Validated URL paired with the pinned IP address from single resolution."""

    url: str
    scheme: str
    hostname: str
    port: int
    pinned_ip: str


def default_resolver(hostname: str) -> list[str]:
    """Resolve hostname via system DNS and return unique IP strings."""
    infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        ip_str = str(sockaddr[0])
        if ip_str not in ips:
            ips.append(ip_str)
    return ips


def _is_ip_blocked(ip_text: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_text)
    except ValueError:
        return True
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    return any(addr in net for net in _METADATA_NETWORKS)


def validate_outbound_url(
    url: str,
    *,
    resolver: ResolverFn = default_resolver,
    allowed_schemes: frozenset[str] = ALLOWED_SCHEMES,
) -> ValidatedUrl:
    """Validate URL scheme, hostname, and resolved IPs (resolve-once-and-pin)."""
    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in allowed_schemes:
        raise SsrfValidationError("SSRF_SCHEME_BLOCKED", f"Disallowed URL scheme: {scheme!r}")

    if parsed.username or parsed.password:
        raise SsrfValidationError(
            "SSRF_USERINFO_BLOCKED",
            "URL userinfo credentials are not permitted",
        )

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SsrfValidationError("SSRF_MISSING_HOST", "URL is missing a hostname")

    if hostname in _BLOCKED_HOSTNAMES:
        raise SsrfValidationError("SSRF_HOST_BLOCKED", f"Blocked host: {hostname!r}")

    port = parsed.port or (443 if scheme == "https" else 80)

    # Literal IP check (fast path, avoids DNS lookup).
    try:
        literal = ipaddress.ip_address(hostname)
    except ValueError:
        literal = None

    if literal is not None:
        if _is_ip_blocked(str(literal)):
            raise SsrfValidationError(
                "SSRF_IP_BLOCKED",
                f"Blocked IP address: {literal}",
                resolved_ip=str(literal),
            )
        return ValidatedUrl(
            url=url.strip(),
            scheme=scheme,
            hostname=hostname,
            port=port,
            pinned_ip=str(literal),
        )

    # Resolve once and verify EVERY returned IP (mitigates DNS rebinding / dual-record bypass).
    try:
        resolved_ips = resolver(hostname)
    except OSError as exc:
        raise SsrfValidationError(
            "SSRF_DNS_FAILED",
            f"Failed to resolve host {hostname!r}: {exc}",
        ) from exc

    if not resolved_ips:
        raise SsrfValidationError("SSRF_DNS_EMPTY", f"No IP addresses resolved for {hostname!r}")

    for ip_str in resolved_ips:
        if _is_ip_blocked(ip_str):
            raise SsrfValidationError(
                "SSRF_IP_BLOCKED",
                f"Host {hostname!r} resolved to blocked IP {ip_str}",
                resolved_ip=ip_str,
            )

    # Pin the first verified IP for the caller's HTTP connection.
    return ValidatedUrl(
        url=url.strip(),
        scheme=scheme,
        hostname=hostname,
        port=port,
        pinned_ip=resolved_ips[0],
    )


def validate_redirect_hop(
    current_url: str,
    location_header: str,
    *,
    resolver: ResolverFn = default_resolver,
    hop_count: int = 1,
    max_hops: int = 5,
) -> ValidatedUrl:
    """Resolve and re-validate every redirect hop against SSRF rules."""
    if hop_count > max_hops:
        raise SsrfValidationError(
            "SSRF_TOO_MANY_REDIRECTS",
            f"Exceeded maximum redirect hops ({max_hops})",
        )
    next_url = urljoin(current_url, location_header.strip())
    return validate_outbound_url(next_url, resolver=resolver)
