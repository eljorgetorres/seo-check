"""Public-page fetcher. Production callers cannot opt into private addresses."""

from __future__ import annotations

import ipaddress
import http.client
import posixpath
import socket
import ssl
import time
from dataclasses import dataclass
from typing import Callable
from urllib.parse import unquote, urljoin, urlsplit

USER_AGENT = "seo-action-mcp/0.1 (+read-only public page checks)"
MAX_BYTES = 1_000_000
MAX_REDIRECTS = 5
REQUEST_TIMEOUT = 5.0
SKIP_SEGMENTS = {"admin", "login", "preview", "draft"}


class FetchError(Exception):
    """A URL could not be safely or successfully fetched."""


class UnsafeURL(FetchError):
    """A URL was refused by the fetch policy."""


class HostResolutionError(FetchError):
    """The site's host could not be resolved."""


class SkippedURL(UnsafeURL):
    pass


@dataclass
class Response:
    status: int
    final_url: str
    headers: dict[str, str]
    body: bytes
    truncated: bool = False


def host_key(host: str) -> str:
    name = (host or "").lower().rstrip(".")
    return name[4:] if name.startswith("www.") else name


def decoded_path(path: str) -> str:
    value = path or "/"
    # Bound decoding against maliciously nested percent encoding.
    for _ in range(16):
        decoded = unquote(value)
        if decoded == value:
            break
        value = decoded
    else:
        # Fail closed rather than let very deeply encoded paths reach a server.
        return "/admin/"
    value = value.replace("\\", "/")
    return posixpath.normpath("/" + value.lstrip("/")).lower()


def skipped_path(url: str, extra_segments: list[str] | None = None) -> bool:
    parts = urlsplit(url)
    segments = [s for s in decoded_path(parts.path).split("/") if s]
    blocked = SKIP_SEGMENTS | {str(s).strip("/").lower() for s in (extra_segments or [])}
    # Also reject path parameters / trailing-dot / whitespace variants.
    return any(
        "".join(ch for ch in s.split(";", 1)[0] if ch.isprintable()).rstrip(". ").strip() in blocked
        for s in segments
    )


def _public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    # is_global excludes private, loopback, link-local, multicast, reserved,
    # unspecified and IPv4-mapped non-global IPv6 addresses.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return _public_ip(ip.ipv4_mapped)
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ) and ip.is_global


def validate_url(
    url: str,
    site_url: str,
    *,
    resolver: Callable[..., list] = socket.getaddrinfo,
    allow_test_loopback: bool = False,
    extra_skip_segments: list[str] | None = None,
) -> tuple[str, ...]:
    try:
        parsed, origin = urlsplit(url), urlsplit(site_url)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            raise UnsafeURL("scheme must be http or https")
        if parsed.username is not None or parsed.password is not None:
            raise UnsafeURL("URL credentials are forbidden")
        if not parsed.hostname:
            raise UnsafeURL("URL host is missing")
        if host_key(parsed.hostname) != host_key(origin.hostname or ""):
            raise UnsafeURL("host is not the site being checked")
        port = parsed.port or (443 if scheme == "https" else 80)
        origin_port = origin.port or (443 if origin.scheme == "https" else 80)
        if port != origin_port or scheme != origin.scheme.lower():
            raise UnsafeURL("scheme or port differs from the site origin")
        if skipped_path(url, extra_skip_segments):
            raise SkippedURL("administrative or non-public path is skipped")
        try:
            literal = ipaddress.ip_address(parsed.hostname)
            addresses = [literal]
        except ValueError:
            try:
                infos = resolver(parsed.hostname, port, type=socket.SOCK_STREAM)
            except socket.gaierror as exc:
                raise HostResolutionError("site host could not be resolved") from exc
            addresses = [ipaddress.ip_address(info[4][0].split("%", 1)[0]) for info in infos]
        if not addresses:
            raise HostResolutionError("site host did not resolve")
        if not allow_test_loopback and any(not _public_ip(ip) for ip in addresses):
            raise UnsafeURL("host resolves to a non-public address")
        if allow_test_loopback and any(not _public_ip(ip) and not ip.is_loopback for ip in addresses):
            raise UnsafeURL("test override permits loopback only")
        return tuple(str(ip) for ip in addresses)
    except SkippedURL:
        raise
    except FetchError:
        raise
    except (ValueError, socket.gaierror, OSError) as exc:
        raise UnsafeURL(f"invalid or unresolvable URL: {exc}") from exc


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, address: str, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._validated_address = address

    def connect(self):
        self.sock = socket.create_connection(
            (self._validated_address, self.port),
            self.timeout,
            self.source_address,
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, address: str, timeout: float):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._validated_address = address

    def connect(self):
        raw = socket.create_connection(
            (self._validated_address, self.port),
            self.timeout,
            self.source_address,
        )
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


class SafeRedirectHandler:
    """Compatibility test helper; production redirects use SafeFetcher.fetch."""

    def __init__(self, fetcher: "SafeFetcher", deadline: float):
        self.fetcher = fetcher
        self.deadline = deadline
        self.count = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.count += 1
        if self.count > MAX_REDIRECTS:
            raise FetchError("redirect limit exceeded")
        target = urljoin(req.full_url, newurl)
        self.fetcher.validate(target)
        if time.monotonic() >= self.deadline:
            raise FetchError("request deadline exceeded")
        return target


class SafeFetcher:
    """Fetcher. `allow_test_loopback` and transport are internal test seams only."""

    def __init__(
        self,
        site_url: str,
        *,
        deadline: float | None = None,
        resolver: Callable[..., list] = socket.getaddrinfo,
        transport=None,
        allow_test_loopback: bool = False,
        extra_skip_segments: list[str] | None = None,
        max_bytes: int = MAX_BYTES,
    ):
        self.site_url = site_url
        self.resolver = resolver
        self.transport = transport
        self.allow_test_loopback = allow_test_loopback
        self.extra_skip_segments = extra_skip_segments or []
        self.max_bytes = max_bytes
        self.deadline = deadline or (time.monotonic() + 30)

    def validate(self, url: str) -> tuple[str, ...]:
        return validate_url(
            url,
            self.site_url,
            resolver=self.resolver,
            allow_test_loopback=self.allow_test_loopback,
            extra_skip_segments=self.extra_skip_segments,
        )

    def fetch(self, url: str) -> Response:
        if self.transport:
            self.validate(url)
            return self.transport(url, self)
        current = url
        for redirect_count in range(MAX_REDIRECTS + 1):
            addresses = self.validate(current)
            parsed = urlsplit(current)
            host = parsed.hostname or ""
            port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
            timeout = min(REQUEST_TIMEOUT, self._remaining())
            connection_class = _PinnedHTTPSConnection if parsed.scheme.lower() == "https" else _PinnedHTTPConnection
            connection = connection_class(host, port, addresses[0], timeout)
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            host_header = f"[{host}]" if ":" in host else host
            if parsed.port and parsed.port != (443 if parsed.scheme.lower() == "https" else 80):
                host_header += f":{parsed.port}"
            try:
                connection.request(
                    "GET",
                    path,
                    headers={
                        "Host": host_header,
                        "User-Agent": USER_AGENT,
                        "Accept-Encoding": "identity",
                        "Connection": "close",
                    },
                )
                response = connection.getresponse()
                headers = {key.lower(): value for key, value in response.getheaders()}
                if response.status in {301, 302, 303, 307, 308} and headers.get("location"):
                    if redirect_count >= MAX_REDIRECTS:
                        raise FetchError("redirect limit exceeded")
                    target = urljoin(current, headers["location"])
                    # The next loop iteration screens and pins this hop before
                    # opening its connection.
                    current = target
                    continue
                body, truncated = self._read_bounded(response, connection)
                return Response(response.status, current, headers, body, truncated)
            except FetchError:
                raise
            except (http.client.HTTPException, TimeoutError, OSError, ssl.SSLError) as exc:
                raise FetchError(f"fetch failed: {clean_error(exc)}") from exc
            finally:
                connection.close()
        raise FetchError("redirect limit exceeded")

    def _remaining(self) -> float:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise FetchError("request deadline exceeded")
        return remaining

    def _read_bounded(self, response, connection) -> tuple[bytes, bool]:
        result = bytearray()
        truncated = False
        read_chunk = getattr(response, "read1", response.read)
        while len(result) <= self.max_bytes:
            remaining = self._remaining()
            if connection.sock is not None:
                connection.sock.settimeout(min(REQUEST_TIMEOUT, remaining))
            chunk = read_chunk(min(65536, self.max_bytes + 1 - len(result)))
            self._remaining()
            if not chunk:
                break
            result.extend(chunk)
            if len(result) > self.max_bytes:
                truncated = True
                del result[self.max_bytes :]
                break
        return bytes(result), truncated


def clean_error(error: Exception) -> str:
    """Avoid echoing request URLs or response-controlled detail in errors."""
    return type(error).__name__ or "network error"
