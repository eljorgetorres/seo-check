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

Only `http` and `https` are fetched. Requests time out, responses are capped, and redirects are limited. Admin, login, preview, and draft paths are skipped.
