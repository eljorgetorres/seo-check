# SEO check

A small script that fetches public pages and checks public SEO signals: status, title, meta description, canonical, robots, h1 count, hreflang, JSON-LD, and images missing alt text.

It reads every URL in each site's `sitemap.xml`, including a sitemap index. It does not use credentials, analytics APIs, or a database.

## Use

```bash
python3 seo_check.py https://example.com/
python3 seo_check.py --config sites.example.json
```

Copy `sites.example.json` and list the sites you want to check. Output goes to the terminal.

## Safety

Only `http` and `https` are fetched. Requests time out, responses are capped at 2 MB, and redirects are limited.

By default the script fetches only the site's own host, including its `www` variant. Sitemap entries, sitemap-index children, and every redirect are checked the same way. URLs that contain a username or password are rejected. Loopback, private, link-local, and other non-public addresses are refused unless you pass `--allow-private`.

Admin, login, preview, and draft paths are skipped. The path is percent-decoded until it stops changing and then normalized, so encoded forms such as `/%61dmin` are skipped too. The same check applies to each redirect target and to the final URL. A page whose final URL is skipped is not reported.

At most 5,000 sitemap URLs and 100 child sitemaps are checked per site. If a response is cut off at the size cap, the result says so.

## Read-only SEO action MCP server

The [`seo_action_mcp/`](seo_action_mcp/) directory holds a separate, optional MCP server for the same kind of read-only, public-page checks. It does not change `seo_check.py`, which still runs on its own with only the Python standard library.

The server talks MCP over stdio and exposes three independent tools:

- `analyze_site`: fetches a site's public pages, robots.txt, and sitemaps, and returns an analysis snapshot. It can also take Search Console data you export yourself.
- `find_bugs`: returns impact-ordered SEO bugs, with fixes, from a site URL or a saved analysis.
- `strategy`: returns evidence-backed recommendations for search, AI answers, and sharing, from a site URL or a saved analysis.

It needs Python 3.11+ and [uv](https://docs.astral.sh/uv/). Install and run it:

```bash
cd seo_action_mcp
uv sync --frozen
uv run seo-action-mcp
```

Run its tests (offline):

```bash
cd seo_action_mcp
uv run --frozen python -m unittest discover -s tests -v
# or, with pytest:
uv run --frozen --with pytest pytest -q
```

See [`seo_action_mcp/README.md`](seo_action_mcp/README.md) for the tool schemas, client configuration, Search Console input format, and fetch-safety details.
