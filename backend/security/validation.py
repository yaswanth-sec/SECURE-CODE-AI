"""Strict URL validation and SSRF protection for public DAST targets."""

import ipaddress
import re
import socket
from urllib.parse import urlparse, urlunparse

BLOCKED_HOSTS = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata",
    "169.254.169.254",
}

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
GITHUB_REPO_RE = re.compile(
    r"^(?:https?://)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:/(?:tree|blob)/.*)?/?$"
)


def is_valid_email(email):
    return bool(email and EMAIL_RE.match(email.strip()))


def normalize_github_url(repo_url):
    cleaned = (repo_url or "").strip()
    m = GITHUB_REPO_RE.match(cleaned)
    if not m:
        raise ValueError("Enter a valid public GitHub repository URL (e.g. https://github.com/owner/repo).")
    return f"https://github.com/{m.group(1)}/{m.group(2)}"


def _is_public_ip(ip_obj):
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False
    return ip_obj.is_global


def validate_public_url(raw_url):
    """Validate and normalize a public HTTP/HTTPS URL, blocking SSRF targets."""
    url = (raw_url or "").strip()
    if not url:
        raise ValueError("Target URL is required.")
    if "://" not in url:
        url = "https://" + url

    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are allowed.")
    if parsed.username or parsed.password:
        raise ValueError("Credentials in target URLs are not allowed.")
    if not parsed.hostname:
        raise ValueError("Invalid target URL hostname.")

    host = parsed.hostname.lower().strip(".")
    if (
        host in BLOCKED_HOSTS
        or host.endswith(".local")
        or host.endswith(".internal")
        or host.endswith(".localhost")
    ):
        raise ValueError("Localhost, internal, and metadata hostnames are blocked for security.")

    # Direct IP check first
    try:
        ip_literal = ipaddress.ip_address(host)
        if not _is_public_ip(ip_literal):
            raise ValueError("Private, loopback, link-local, and reserved IP addresses are blocked.")
        resolved_ips = [str(ip_literal)]
    except ValueError as e:
        if "blocked" in str(e):
            raise
        # Resolve DNS and ensure all returned IPs are public
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise ValueError(f"Could not resolve target hostname '{host}': {exc}") from exc
        resolved_ips = []
        for info in infos:
            ip_str = info[4][0].split("%")[0]
            ip_obj = ipaddress.ip_address(ip_str)
            if not _is_public_ip(ip_obj):
                raise ValueError(
                    f"Target hostname '{host}' resolves to a non-public IP ({ip_str}), which is blocked."
                )
            resolved_ips.append(ip_str)

    normalized = urlunparse(
        (
            parsed.scheme.lower(),
            parsed.netloc.lower(),
            parsed.path or "/",
            "",
            parsed.query,
            "",
        )
    )
    return normalized, resolved_ips[0]
