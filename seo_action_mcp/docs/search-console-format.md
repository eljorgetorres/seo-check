# Search Console export format

Supply normalized JSON either in `search_console_data` or in `search_console_file`. Do not include access tokens, personal query data, or unrelated account exports. `clicks`, `impressions`, `ctr`, and `position` are only reported when supplied. Rows are never estimated.

```json
{
  "current_period": {
    "date_range": {"start": "2026-11-01", "end": "2026-11-28"},
    "totals": {"clicks": 42, "impressions": 1200, "ctr": 0.035, "position": 8.2},
    "pages": [
      {"page": "https://example.com/guide", "clicks": 10, "impressions": 400, "ctr": 0.025, "position": 7.5}
    ],
    "queries": [
      {"query": "example guide", "clicks": 5, "impressions": 100, "ctr": 0.05, "position": 6.1}
    ]
  },
  "previous_period": {
    "date_range": {"start": "2026-10-04", "end": "2026-10-31"},
    "totals": {"clicks": 35, "impressions": 1000, "ctr": 0.035, "position": 9.0},
    "pages": [],
    "queries": []
  },
  "page_queries": [
    {"page": "https://example.com/guide", "query": "example guide", "clicks": 4, "impressions": 80, "position": 6.0},
    {"page": "https://example.com/guide-old", "query": "example guide", "clicks": 1, "impressions": 20, "position": 14.0}
  ],
  "generativeAi": {
    "date_range": {"start": "2026-11-01", "end": "2026-11-28"},
    "clicks": 3, "impressions": 90, "ctr": 0.033
  },
  "sitemaps": [
    {"path": "https://example.com/sitemap.xml", "status": "success", "errors": 0, "submitted_urls": 12, "indexed_urls": 10}
  ],
  "url_inspection": [
    {
      "url": "https://example.com/guide",
      "index_status": "URL is on Google",
      "google_selected_canonical": "https://example.com/guide",
      "user_canonical": "https://example.com/guide",
      "last_crawl_time": "2026-11-20T12:00:00Z"
    }
  ]
}
```

The example shows the field shape; example numbers are illustrative, not claims about any actual property. For totals and groups, connector agents should use the same Search type, property, filters, and precisely equal-length current/prior date ranges. The standard fallback range ends three days before the current date to reduce finalized-data lag; explicit caller date ranges take precedence. `search_console_data` and `search_console_file` are mutually exclusive.

`demand_signals.queries_without_matching_page` uses a deterministic heuristic: lowercase alphanumeric query tokens longer than two characters are searched as substrings in URL paths present in the current `pages` rows. No matching query is treated as an opportunity signal, not proof that no relevant content exists.

The local JSON file is read-only, capped at 2 MB, and must be a regular non-symlink file inside the current working directory. Set `SEO_ACTION_INPUT_DIR` to an explicit export directory if needed. Hidden path components and common system configuration roots are refused. The server does not write output files.

## Dates

Search Console dates are Pacific Time, and finalized data lags 2–3 days. When no explicit range is given, the default current range ends three days before today's Pacific date. The previous range is the immediately preceding period of equal length. The dates actually used for both periods are returned in `search_console.dates_used`.

## Optional sections

- `page_queries`: page × query rows. They enable the cannibalization heuristic (2 or more URLs with impressions for the same query) and the question-to-heading association. Without them, the cannibalization check is reported in `checks_not_done`.
- `generativeAi`: the generative AI scope (data from May 18, 2026). It has clicks, impressions, and CTR only. There is no average position and there are no query rows, so `position` and `queries` are always reported as `null`, even if the input has them.

## Missing values

A metric that is absent or not numeric is reported as `null`, with an entry in `missing_metrics` and in the analysis `unavailable` list. Missing values are never replaced with 0.
