#!/usr/bin/env python3
"""Check public SEO signals on every page listed in each site's sitemap.

Usage:
  python3 seo_check.py --config sites.example.json
  python3 seo_check.py https://example.com/

Only public pages are fetched. No credentials, analytics APIs, or databases.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import posixpath
import socket
import sys
import urllib.error
import urllib.request
from html.parser import HTMLParser
from urllib.parse import unquote, urlparse
from xml.etree import ElementTree

USER_AGENT = "seo-check/1.0"
TIMEOUT = 15
MAX_BYTES = 2_000_000
MAX_REDIRECTS = 5
MAX_URLS = 5000
MAX_CHILD_SITEMAPS = 100
SKIP_SEGMENTS = {"admin", "login", "preview", "draft"}
ALLOW_PRIVATE = False


class SkipURL(Exception):
    pass


class LimitedRedirects(urllib.request.HTTPRedirectHandler):
    def __init__(self, limit: int, allowed_hosts: set[str]) -> None:
        self.limit = limit
        self.count = 0
        self.allowed_hosts = allowed_hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.count += 1
        if self.count > self.limit:
            raise urllib.error.HTTPError(newurl, code, "too many redirects", headers, fp)
        check_url(newurl, self.allowed_hosts)
        if skipped(newurl):
            raise SkipURL("redirect target is a skipped path")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def host_key(host: str) -> str:
    host = (host or "").lower().rstrip(".")
    if host.startswith("www."):
        return host[4:]
    return host


def allowed_hosts_for(site: str) -> set[str]:
    host = urlparse(site).hostname or ""
    key = host_key(host)
    return {key} if key else set()


def decode_path(path: str) -> str:
    current = path or "/"
    while True:
        nxt = unquote(current)
        if nxt == current:
            break
        current = nxt
    current = current.replace("\\", "/")
    normalized = posixpath.normpath(current)
    if not normalized.startswith("/"):
        normalized = "/" + normalized
    return normalized.lower()


def skipped(url: str) -> bool:
    path = decode_path(urlparse(url).path)
    segments = [seg for seg in path.split("/") if seg]
    return any(seg in SKIP_SEGMENTS for seg in segments)


def is_public_address(ip: ipaddress._BaseAddress) -> bool:
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def check_url(url: str, allowed_hosts: set[str]) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("scheme not allowed")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs with a username or password are not allowed")
    host = parsed.hostname
    if not host:
        raise ValueError("URL has no host")
    if host_key(host) not in allowed_hosts:
        raise ValueError("host is not the site being checked")
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"could not resolve host: {exc}") from exc
    if ALLOW_PRIVATE:
        return
    literal = True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        literal = False
    benchmark = ipaddress.ip_network("198.18.0.0/15")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if is_public_address(ip):
            continue
        # Some networks resolve public names through a proxy into 198.18.0.0/15.
        # Allow that only for hostnames, never for a literal address.
        if not literal and ip.version == 4 and ip in benchmark:
            continue
        raise ValueError("host resolves to a non-public address")


def fetch(url: str, allowed_hosts: set[str]) -> tuple[int, str, str, bool]:
    check_url(url, allowed_hosts)
    if skipped(url):
        raise SkipURL("skipped path")
    opener = urllib.request.build_opener(LimitedRedirects(MAX_REDIRECTS, allowed_hosts))
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with opener.open(req, timeout=TIMEOUT) as resp:
        final = resp.geturl()
        check_url(final, allowed_hosts)
        if skipped(final):
            raise SkipURL("final URL is a skipped path")
        raw = resp.read(MAX_BYTES + 1)
        truncated = len(raw) > MAX_BYTES
        if truncated:
            raw = raw[:MAX_BYTES]
        charset = resp.headers.get_content_charset() or "utf-8"
        return resp.status, final, raw.decode(charset, "replace"), truncated


class PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title_parts: list[str] = []
        self.in_title = False
        self.in_h1 = False
        self.h1s: list[str] = []
        self.h1_buf: list[str] = []
        self.lang = None
        self.description = None
        self.robots: list[str] = []
        self.canonicals: list[str] = []
        self.hreflang: list[tuple[str, str]] = []
        self.og: dict[str, str] = {}
        self.jsonld_raw: list[str] = []
        self.in_jsonld = False
        self.jsonld_buf: list[str] = []
        self.links: list[str] = []
        self.images_missing_alt = 0
        self.images = 0

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "html":
            self.lang = a.get("lang") or None
        elif tag == "title":
            self.in_title = True
        elif tag == "h1":
            self.in_h1 = True
            self.h1_buf = []
        elif tag == "meta":
            name = a.get("name", "").lower()
            prop = a.get("property", "").lower()
            if name == "description":
                self.description = a.get("content")
            if name in ("robots", "googlebot"):
                self.robots.append(a.get("content", ""))
            if prop.startswith("og:"):
                self.og[prop] = a.get("content", "")
        elif tag == "link":
            rel = a.get("rel", "").lower().split()
            if "canonical" in rel:
                self.canonicals.append(a.get("href", ""))
            if a.get("hreflang"):
                self.hreflang.append((a.get("hreflang", ""), a.get("href", "")))
        elif tag == "script" and a.get("type", "").lower() == "application/ld+json":
            self.in_jsonld = True
            self.jsonld_buf = []
        elif tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "img":
            self.images += 1
            if "alt" not in a or not a.get("alt", "").strip():
                self.images_missing_alt += 1

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False
        elif tag == "h1" and self.in_h1:
            self.in_h1 = False
            self.h1s.append(" ".join("".join(self.h1_buf).split()))
        elif tag == "script" and self.in_jsonld:
            self.in_jsonld = False
            self.jsonld_raw.append("".join(self.jsonld_buf))

    def handle_data(self, data):
        if self.in_title:
            self.title_parts.append(data)
        if self.in_h1:
            self.h1_buf.append(data)
        if self.in_jsonld:
            self.jsonld_buf.append(data)


def sitemap_urls(site: str, allowed_hosts: set[str]) -> list[str]:
    base = site.rstrip("/")
    try:
        status, _, body, _ = fetch(base + "/sitemap.xml", allowed_hosts)
    except urllib.error.HTTPError:
        return [site]
    if status != 200:
        return [site]
    root = ElementTree.fromstring(body)
    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}")[0] + "}"
    locs = [el.text.strip() for el in root.findall(f".//{ns}loc") if el.text]
    # sitemap index
    if root.tag.endswith("sitemapindex"):
        found: list[str] = []
        for loc in locs[:MAX_CHILD_SITEMAPS]:
            try:
                _, _, child, _ = fetch(loc, allowed_hosts)
                child_root = ElementTree.fromstring(child)
                found.extend(
                    el.text.strip()
                    for el in child_root.findall(f".//{ns}loc")
                    if el.text
                )
            except Exception:
                continue
        locs = found
    return (locs or [site])[:MAX_URLS]


def clean(value: str) -> str:
    return "".join(ch for ch in value if ch.isprintable())


def audit(url: str, allowed_hosts: set[str]) -> dict:
    status, final, html, truncated = fetch(url, allowed_hosts)
    p = PageParser()
    p.feed(html)
    ld_errors = []
    ld_types = []
    for raw in p.jsonld_raw:
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            ld_errors.append(str(exc))
            continue
        ld_types.extend(clean(t) for t in collect_types(data))
    title = " ".join("".join(p.title_parts).split()) or None
    problems = []
    if status != 200:
        problems.append(f"status {status}")
    if not title:
        problems.append("missing title")
    if not p.description:
        problems.append("missing description")
    if any("noindex" in (r or "").lower() for r in p.robots):
        problems.append("noindex")
    if len(p.canonicals) != 1:
        problems.append(f"canonical count {len(p.canonicals)}")
    elif p.canonicals[0].rstrip("/") != final.rstrip("/"):
        problems.append("canonical mismatch")
    if len(p.h1s) != 1:
        problems.append(f"h1 count {len(p.h1s)}")
    if ld_errors:
        problems.append("invalid JSON-LD")
    if p.images_missing_alt:
        problems.append(f"{p.images_missing_alt} images missing alt")
    if truncated:
        problems.append("response truncated at size cap")
    return {
        "url": url,
        "final": final,
        "status": status,
        "title": title,
        "description": p.description,
        "lang": p.lang,
        "h1": len(p.h1s),
        "canonical": p.canonicals,
        "hreflang": len(p.hreflang),
        "jsonld": ld_types,
        "problems": problems,
        "links": p.links,
    }


def collect_types(data) -> list[str]:
    if isinstance(data, list):
        out = []
        for item in data:
            out.extend(collect_types(item))
        return out
    if isinstance(data, dict):
        out = []
        t = data.get("@type")
        if isinstance(t, str):
            out.append(t)
        elif isinstance(t, list):
            out.extend(str(x) for x in t)
        if "@graph" in data:
            out.extend(collect_types(data["@graph"]))
        return out
    return []


def main() -> int:
    ap = argparse.ArgumentParser(description="Check public SEO signals for every sitemap URL.")
    ap.add_argument("sites", nargs="*", help="Site origins, e.g. https://example.com/")
    ap.add_argument("--config", help="JSON file with a sites array")
    ap.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow fetching loopback, private, and link-local addresses",
    )
    args = ap.parse_args()
    global ALLOW_PRIVATE
    ALLOW_PRIVATE = args.allow_private
    sites = list(args.sites)
    if args.config:
        with open(args.config, encoding="utf-8") as fh:
            sites.extend(json.load(fh).get("sites", []))
    if not sites:
        ap.error("pass a site URL or --config")

    issues = 0
    for site in sites:
        print(f"# {site}")
        allowed = allowed_hosts_for(site)
        try:
            check_url(site, allowed)
            urls = sitemap_urls(site, allowed)
        except Exception as exc:
            print(f"  sitemap error: {exc}")
            issues += 1
            continue
        seen = set()
        for url in urls:
            if url in seen:
                continue
            seen.add(url)
            if skipped(url):
                print(f"  {url} | skipped")
                continue
            try:
                row = audit(url, allowed)
            except SkipURL:
                print(f"  {url} | skipped")
                continue
            except Exception as exc:
                print(f"  {url} | error: {exc}")
                issues += 1
                continue
            flag = "; ".join(row["problems"]) or "ok"
            if row["problems"]:
                issues += 1
            print(
                f"  {row['url']} | {row['status']} | h1 {row['h1']} | "
                f"hreflang {row['hreflang']} | {','.join(row['jsonld']) or 'no JSON-LD'} | {flag}"
            )
    return 1 if issues else 0


if __name__ == "__main__":
    sys.exit(main())
