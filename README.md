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
