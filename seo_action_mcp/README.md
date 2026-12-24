# Read-only SEO Action MCP

A generic, local MCP server for read-only inspection of a site's public pages and caller-provided Search Console exports. It exposes exactly three independent tools: `analyze_site`, `find_bugs`, and `strategy`. They can be called in any order; no tool needs a prior call or server-side session state.

## Install and run

Run these commands from the `seo_action_mcp/` directory. Requires Python 3.11+ and the pinned dependency set in `pyproject.toml` / `uv.lock`.

```sh
uv sync --frozen
uv run seo-action-mcp
```

The server talks MCP over stdio. Example client configuration:

```json
{
  "mcpServers": {
    "seo-action": {
      "command": "uv",
      "args": ["--directory", "/path/to/seo-check/seo_action_mcp", "run", "--frozen", "seo-action-mcp"]
    }
  }
}
```

Do not add credentials to this server. It never writes files, never reads credentials, and never contacts Search Console or any other Google API.

## Tools and schemas

All tools return JSON objects. The MCP input schemas come from the Python signatures in `src/seo_action_mcp/server.py`. The analysis shape is described in `schemas/analysis.schema.json`.

### `analyze_site`

**Input:** `site_url` (required); optional `gsc_property`, `date_range` (`{"start":"YYYY-MM-DD","end":"YYYY-MM-DD"}` or `{"days":28}`), `search_console_data` (object), `search_console_file` (local JSON path), `owner_rules`, `max_pages` (1–30, default 15).

**Output:** the analysis snapshot: `schema_version`, `integrity`, `site`, `site_status` (`reachable` or `blocked`) with `site_status_reason`, `generated_at` (UTC), `inputs`, `options`, `search_console` (including `generative_ai`, `dates_used`, and `missing_metrics`), `indexing` (robots.txt and sitemaps, `robots_crawler_access`, `sensitive_path_counts`, truncation flags), `pages`, `demand_signals`, `search_console_page_join`, `heuristics`, `checks_not_done`, `unavailable`, `notes`, and `limits`.

Each page row reports the HTTP status, final URL, title, meta description, canonical, meta robots, `X-Robots-Tag`, parsed directives (`noindex`, `nosnippet`, `max-snippet`), `data-nosnippet` count, H1/H2/H3 text (cleaned, max 20 per level, 500 characters each), hreflang and reciprocity, JSON-LD types, image alt counts, the raw-HTML visible-text heuristic, share-preview fields (`og:image`, `og:title`, `og:description`, `twitter:card`, plus an `og:image` response check), internal links, broken links, and `links_not_checked` counts.

### `find_bugs`

**Input:** `site_url` or `analysis`; optional Search Console inputs, `owner_rules`, `max_pages`.

**Output:** `analysis_source` (`provided` or `self_run`), `site_status` and `site_message`, impact-ordered `bugs` (`id`, `page`, `category`, `evidence`, `fix`, `priority`, `impact_rank`), `not_checked` counts, `unavailable`, and `owner_rules_applied`. If the site is unreachable, the only bug is `site-unreachable` and `site_message` says the site could not be reached. Safety refusals are never reported as site bugs.

### `strategy`

**Input:** `site_url` or `analysis`; optional `goal` (`search`, `ai_answers`, `spread`, `all`; default `all`), Search Console inputs, `owner_rules`, `max_pages`, `rules_file`.

**Output:** `rules_status`, `rules_version`, `rules_reviewed_by`, `rules_reviewed_date`, `analysis_source`, `site_status`, `site_message`, `ordering`, `search_opportunities`, `ai_answer_opportunities`, `spread_opportunities`, `guardrails_applied`, `guardrail_suppressed`, `owner_rules_applied`, `unavailable`, `checks_not_done`, `heuristic_thresholds`, `robots_crawler_access`, `notes`, and (for `spread`/`all`) `x_algorithm`.

Every recommendation returns:

| Field | Values |
|---|---|
| `page_or_query` | URL, query, or null for site-wide context |
| `goal` | `search`, `ai_answers`, `spread` |
| `algorithm` | system(s) it is for: Google Search, Google AI Overviews / AI Mode, ChatGPT, Claude, Perplexity, Gemini app, Copilot / Bing, X |
| `category` | `bug`, `search_action`, `refresh`, `ai_access`, `ai_content`, `off_site`, `spread` |
| `evidence` | the site's own metric or page finding, or `none` |
| `source`, `source_date` | source of the algorithm claim; `source_date` is null with `source_date_note` when unknown (never invented) |
| `evidence_strength` | `official`, `court_or_leak`, `independent_study`, `vendor_or_practitioner`, `inference` |
| `priority` | `now`, `next`, `optional` |
| `verify_check` | how to tell later whether it worked |
| `caveat` | source disagreements or correlational nature |
| `rule_id` | id of the rule in the rules file |

Recommendations also include `recommendation`, `ordering_stage`, `ordering_stage_name`, optional `additional_sources`, and `heuristic: true` when a heuristic threshold triggered them. Spread items always carry `draft: true`, `never_post: true`, `draft_angle`, and `format`.

**Ordering within a goal** comes from the rules file's `ordering_stages`: (1) eligibility bugs, (2) high-impression wins, (3) refreshes and original-content upgrades, (4) internal links, (5) off-site and brand actions, (6) context and measurement. Within a stage, items with more Search Console impressions come first.

## Reuse and validation

Pass the full object returned by `analyze_site` as `analysis` to either of the other tools. Reuse does not refetch anything. The server checks the schema major version (`1`) and recomputes the integrity marker. A changed field, a bad marker, an unknown major version, or a `site_url` that conflicts with the analysis is rejected. A rejected analysis never falls back to a silent re-run. Without an analysis, give `site_url` and the tool runs its own analysis.

**The integrity marker is not a signature.** `integrity` is a plain SHA-256 over canonical JSON (sorted keys, compact separators, no `integrity` member). It catches accidental modification and truncation. Anyone who edits the object can recompute it, so it does not prove who produced the analysis. Treat a passed analysis as caller-supplied data. All tool output is redacted again on the way out.

## Search Console adapter

The server accepts normalized, read-only caller data only: inline `search_console_data`, a local `search_console_file` (same JSON format), or nothing (reported as unavailable). See [`docs/search-console-format.md`](docs/search-console-format.md) for the format, including the optional `generativeAi` and `page_queries` sections.

An agent with a Google Search Console connector can fill it in with read-only connector calls:

| Connector read | Export field |
|---|---|
| Search Analytics, aggregated, current range | `current_period.totals` |
| Search Analytics grouped by page, current range | `current_period.pages` |
| Search Analytics grouped by query, current range | `current_period.queries` |
| Same reads for the immediately preceding equal-length range | `previous_period.*` |
| Search Analytics grouped by page and query (optional) | `page_queries` |
| Search Analytics, generative AI search appearance (optional; no position, no query rows) | `generativeAi` |
| List sitemaps | `sitemaps` |
| URL Inspection for public sitemap URLs | `url_inspection` |

This MCP does not list properties, authenticate, request indexing, or submit sitemaps. `gsc_property` is descriptive metadata only.

**Data rules:**
- A metric that could not be read is `null`, and the reason goes in `unavailable`. It is never 0.
- Search Console dates are Pacific Time and finalized data lags 2–3 days. `search_console.dates_used` gives the dates used for both periods. Deltas are computed only for equal-length periods.
- `generativeAi` provides clicks, impressions, and CTR. Its `position` and `queries` are always null.
- When Search Console pages are joined with crawled pages, unmatched rows stay visible on both sides (`search_console_page_join`).
- These are heuristics and are labeled as such: striking distance = average position 4–20; low-CTR gap = CTR more than 2 percentage points below the site's own pages within 2 positions; decay = a drop of 25% or more against the previous equal period; cannibalization = 2 or more URLs with impressions for one query (needs `page_queries`). A check without the data it needs is listed in `checks_not_done`. The live-Google result-format check is always "not done" because live results are not available, and the tool does not guess.
- No score is computed.

## AI crawler access reporting

`analyze_site` reports robots.txt rules separately for **search crawlers** (Googlebot, Bingbot, OAI-SearchBot, Claude-SearchBot, PerplexityBot, Applebot) and **training crawlers/tokens** (GPTBot, ClaudeBot, Google-Extended). It does this for the site root (`indexing.robots_crawler_access`) and for each page (`robots_crawlers`). The values come from the robots.txt text only. They do not reflect firewall, CDN, or bot-protection behavior. The tool never sends requests with a spoofed crawler user agent, so it never claims a crawler is verified allowed or blocked. Every request uses one plain, honest User-Agent.

The tool also reports meta robots and `X-Robots-Tag` (`noindex`, `nosnippet`, `max-snippet`), `data-nosnippet`, whether main content appears in the raw HTML, and the HTTP status. It counts how many admin or preview paths appear in robots.txt and sitemaps (`indexing.sensitive_path_counts`). The paths themselves are never printed or fetched.

The tool never recommends: changing robots.txt, the firewall, Bot Protection, the AI Bots ruleset, or site code; challenge mode or Attack Challenge Mode; user-agent-string blocks; blocking AI search crawlers; any training-crawler policy (that is the owner's decision); listing admin or preview paths in robots.txt, sitemaps, or llms.txt; hidden text aimed at AI models; llms.txt as a ranking tactic; or fake data. These rules are encoded as guardrails in the rules file, and a built-in safety floor (`safety-floor`) applies even to alternate rules files.

## Untrusted content

Fetched HTML, robots.txt, sitemaps, JSON-LD, meta tags, and headers are untrusted data. Before any page text reaches output, the HTML parser drops scripts, styles, templates, HTML comments, and hidden elements (the `hidden` attribute, `aria-hidden="true"`, inline `display:none` / `visibility:hidden`, common hidden classes). Strings are cleaned of control characters and capped in length. Instructions found in fetched content are never followed. Content is parsed and never executed.

## Owner rules

`owner_rules` is optional and nothing is built in:

```json
{
  "do_not_recommend": ["a phrase", "a-rule-id", {"rule_id": "another-rule-id"}, {"phrase": "another phrase"}],
  "wording": [{"avoid": "cheap", "prefer": "affordable"}],
  "skip_path_segments": ["members"]
}
```

These rules apply to every `strategy` recommendation and every `find_bugs` fix. `owner_rules_applied` lists each owner rule that removed or changed an item, with the `rule_id`, `page_or_query`, field, and action. `skip_path_segments` adds path segments that are never fetched. A plain list is treated as `do_not_recommend`.

## Rules file

[`data/strategy_rules.json`](data/strategy_rules.json) holds the reviewed strategy rules as data: `"status": "reviewed"`, `"reviewed_by": "reviewed"`, `"reviewed_date": "2026-12-24"`. Section 6 records the AI crawler guidance from a security review on the same date. The file contains ordering stages, heuristic thresholds, the X algorithm action ordering (a December 2026 snapshot; cite the ordering, not exact weights), guardrails for each section's "do not recommend" list, and the rules themselves. Each rule has declarative `when` conditions over the analysis, plus templates and source metadata.

To replace the file without code changes, pass `rules_file` or set `SEO_ACTION_RULES_FILE`. The loader accepts `status` `draft` or `reviewed` and validates every rule. A reviewed file needs `reviewed_by` and `reviewed_date`. Every rule needs valid enum values, and `source_date` must be null with a `source_date_note` when the date is unknown. The evaluator in `src/seo_action_mcp/rules.py` is generic: it holds no strategy content beyond the safety floor. Heuristic thresholds are read when `analyze_site` runs.

## Fetch safety and privacy

- **Read only.** No sitemap submissions, IndexNow pings, site edits, posts, or publishing. Only GET requests, with no cookies or auth headers.
- HTTP(S) only, with no URL username or password. Sitemap entries, sitemap-index children, link targets, redirect hops, and final URLs are all validated.
- Same host only (`www` and the apex count as the same host). Scheme and port must match the starting origin.
- Every DNS answer must be a public unicast address. Loopback, private, link-local, multicast, reserved, unspecified, IPv6 ULA/loopback, and IPv4-mapped non-public addresses are refused, on the first request and on every redirect.
- **DNS rebinding:** each connection is pinned to the address that was just validated. Custom stdlib `HTTPConnection` / `HTTPSConnection` subclasses connect to the checked IP and keep the original `Host` header. TLS uses SNI and certificate hostname verification against the original hostname. The library never re-resolves the name. Residual risk: only the first validated address is tried (no fallback to others), and an attacker who controls the site's public DNS can still point it at any *public* address. That is in scope for a same-host public fetcher.
- Admin, login, preview, and draft path segments are skipped. The check runs after repeated percent-decoding and slash, backslash, and dot-segment normalization, on the initial URL, on every redirect, and on the final URL. These paths are never fetched, and when they appear in output they are redacted as described below. Links to them, and links refused for safety, count as "not checked", never as broken.
- A page refused for safety is reported as "Not checked (safety)." in `unavailable`. It is not a site bug.
- Email addresses are redacted in all output (page text, URLs, robots.txt, sitemaps), including percent-encoded and HTML-entity forms. Admin, login, preview, and draft paths, plus WordPress `wp-admin` and `wp-login.php`, are redacted in the common forms: plain paths, full URLs, and percent-encoded forms (decoded up to 16 times; text still encoded after that is redacted). Each whitespace-separated token in output text is also read the way a URL path would be. HTML character references (`&#47;`, `&sol;`) are decoded, fullwidth and other lookalike slashes and letters are folded, backslashes are treated as slashes, and trailing dots, punctuation, and `;` parameters are ignored. A token is redacted whole if any segment after a `/` is one of these names. So `/admin.`, `see/admin`, `//admin`, `[/admin/x]`, `\\admin`, and `／ａdmin` are all redacted.
- Redaction is best-effort and does not replace keeping private paths off public pages. Known limits: a private name with no slash in front of it (`admin` as a plain word, or `admin/x` at the very start of a token) is not redacted. Neither is obfuscation outside the forms above, such as homoglyphs from other scripts (Cyrillic `а`), a name split by whitespace or markup, other encodings (base64, JavaScript escapes such as `\u002f`), or owner-specific segments, which only affect fetching. Ordinary words that happen to follow a slash are redacted, for example `sign-up/login`.
- Limits: socket timeouts and a shared deadline, response bytes (with a `truncated` flag), 5 redirects, `max_pages`, 10 child sitemaps, 40 link checks, 200 internal links per page, and the total analysis time. Sitemap URL discovery stops at `max_pages`, and `indexing.sitemap_urls_truncated` and `unavailable` report the truncation.
- **Input files:** `search_console_file`, `rules_file`, and `SEO_ACTION_RULES_FILE` must be regular, non-symlink `.json` files under 2 MB inside the current working directory. To use a dedicated export directory instead, set `SEO_ACTION_INPUT_DIR`. Hidden path components, paths outside the allowed directory, and system roots are refused. The server never writes to any file.

## Tests

From the `seo_action_mcp/` directory:

```sh
uv run --frozen python -m unittest discover -s tests -v
# or, with pytest:
uv run --frozen --with pytest pytest -q
```

The suite runs offline and does not depend on DNS. A protocol-level stdio test starts the real server with its resolver stubbed to fail every lookup, then calls `analyze_site` on an RFC 6761 `.invalid` host. The lookup fails, so the test proves an unreachable site is reported as `blocked` end to end. The test then reuses that analysis in `find_bugs` and `strategy` and checks that a tampered copy is rejected. Full crawls with pages run at function level against local loopback servers. They use the internal `allow_test_loopback` fetcher hook, which a stdio subprocess cannot be given because it is deliberately not exposed as a tool option or environment variable. The suite also scans repository files for personal data, secrets, and local absolute paths.
