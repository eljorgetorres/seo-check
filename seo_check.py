#!/usr/bin/env python3
"""Check public SEO signals on every page listed in each site's sitemap.

Usage:
  python3 seo_check.py --config sites.example.json
  python3 seo_check.py https://example.com/

Only public pages are fetched. No credentials, analytics APIs, or databases.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse
from xml.etree import ElementTree

USER_AGENT = "seo-check/1.0"
TIMEOUT = 15
MAX_BYTES = 2_000_000
MAX_REDIRECTS = 5
SKIP_PATH_PARTS = ("/admin", "/login", "/preview", "/draft")


class LimitedRedirects(urllib.request.HTTPRedirectHandler):
    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.count = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.count += 1
        if self.count > self.limit:
            raise urllib.error.HTTPError(newurl, code, "too many redirects", headers, fp)
        parsed = urlparse(newurl)
        if parsed.scheme not in ("http", "https"):
            raise urllib.error.HTTPError(newurl, code, "redirect scheme not allowed", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url: str) -> tuple[int, str, str]:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"scheme not allowed: {url}")
    opener = urllib.request.build_opener(LimitedRedirects(MAX_REDIRECTS))
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with opener.open(req, timeout=TIMEOUT) as resp:
        raw = resp.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raw = raw[:MAX_BYTES]
        charset = resp.headers.get_content_charset() or "utf-8"
        return resp.status, resp.geturl(), raw.decode(charset, "replace")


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


def sitemap_urls(site: str) -> list[str]:
    base = site.rstrip("/")
    try:
        status, _, body = fetch(base + "/sitemap.xml")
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
        for loc in locs:
            try:
                _, _, child = fetch(loc)
                child_root = ElementTree.fromstring(child)
                found.extend(
                    el.text.strip()
                    for el in child_root.findall(f".//{ns}loc")
                    if el.text
                )
            except Exception:
                continue
        locs = found
    return locs or [site]


def skipped(url: str) -> bool:
    path = urlparse(url).path.lower()
    return any(part in path for part in SKIP_PATH_PARTS)


def audit(url: str) -> dict:
    status, final, html = fetch(url)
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
        ld_types.extend(collect_types(data))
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
    args = ap.parse_args()
    sites = list(args.sites)
    if args.config:
        with open(args.config, encoding="utf-8") as fh:
            sites.extend(json.load(fh).get("sites", []))
    if not sites:
        ap.error("pass a site URL or --config")

    issues = 0
    for site in sites:
        print(f"# {site}")
        try:
            urls = sitemap_urls(site)
        except Exception as exc:
            print(f"  sitemap error: {exc}")
            issues += 1
            continue
        seen = set()
        for url in urls:
            if url in seen or skipped(url):
                continue
            seen.add(url)
            try:
                row = audit(url)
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
