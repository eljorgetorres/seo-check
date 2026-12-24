from __future__ import annotations

import hashlib
import json
import re
import unittest
from pathlib import Path
from urllib.parse import urlsplit

from seo_action_mcp.analysis import seal, strategy
from seo_action_mcp.rules import (
    CATEGORIES,
    EVIDENCE_STRENGTHS,
    GOALS,
    PRIORITIES,
    load_rules,
    validate_ruleset,
)


ROOT = Path(__file__).resolve().parents[1]
RULES_PATH = ROOT / "data" / "strategy_rules.json"

ORIGINAL_RULE_IDS = (
    "site-unreachable-search",
    "search-eligibility",
    "search-raw-html-content",
    "high-impression-low-ctr",
    "striking-distance",
    "search-cannibalization",
    "search-format-check-not-done",
    "decaying-page-refresh",
    "original-information",
    "internal-link-to-striking-distance",
    "hreflang-review",
    "off-site-legitimate-links-and-brand",
    "january-2027-core-update-context",
    "site-unreachable-ai",
    "ai-search-crawler-access",
    "ai-raw-html-content",
    "ai-snippet-controls",
    "ai-question-match",
    "ai-direct-answer-early",
    "ai-coverage-gap-checks",
    "ai-off-site-citations",
    "ai-measurement-repeated-runs",
    "site-unreachable-spread",
    "spread-share-preview",
    "spread-demand-draft",
)
NEW_RULE_IDS = (
    "conversion-path",
    "local-service-pages",
    "language-redirects",
    "language-split-performance",
    "gsc-interpretation-notes",
    "content-quality-people-first",
    "ai-referral-measurement",
    "coverage-report",
)
# Canonical JSON of the 25 reviewed rules on master before these additions.
ORIGINAL_RULES_SHA256 = "0b831fddacca39e5e9702fa1e716c7659b8caa34d6567269ddc890090ba08b57"
UNCHANGED_SECTION_SHA256 = {
    "ordering_stages": "e17c982f40f9b7389ddf98bef3d1f9ce210eb7c0d5216da28dbb48c901e7784e",
    "thresholds": "65654dd2ee1fb443bb774e00a827e01c1aed5834c0a0974a70223c10683ae690",
    "x_algorithm": "6d7443dfa98b521a1e72d408ea2cf7d4eee2219e195e74a99d260aa9303a52c0",
    "output_notes": "f08ac224019bfc92d1da93ea2e61815e88990a4976f8279be8245721e5c43f94",
    "guardrails": "78ad252c7fee8c3b178fa85cfab1a07c657ff01d50791bedb757004c53bb4542",
}
REQUIRED_RULE_FIELDS = (
    "id", "goal", "ordering_stage", "when", "page_or_query_template", "algorithm",
    "category", "recommendation_template", "source", "source_date",
    "evidence_strength", "priority", "verify_check", "caveat",
)
INTERNAL_PATH_PATTERNS = (
    "/" + "home" + "/",
    "/" + "workspace" + "/",
    "/" + "Users" + "/",
)
EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
SECRET_TOKEN_PATTERN = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"
)
PRIVATE_KEY_MARKER = "PRIVATE " + "KEY"
# Public documentation and research hosts already cited by the shipped rules.
ALLOWED_SOURCE_HOSTS = {
    "ahrefs.com",
    "arxiv.org",
    "baymard.com",
    "developers.google.com",
    "developers.openai.com",
    "docs.perplexity.ai",
    "github.com",
    "listbrew.ai",
    "searchengineland.com",
    "sparktoro.com",
    "status.search.google.com",
    "support.claude.com",
    "support.google.com",
    "whitespark.ca",
    "www.searchpilot.com",
}


def _canonical_sha256(value) -> str:
    blob = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode()).hexdigest()


def _analysis(*, site_status="reachable", gsc_status="unavailable", pages=None):
    pages = pages if pages is not None else []
    gsc = {
        "status": gsc_status,
        "reasons": [] if gsc_status != "unavailable" else ["not supplied"],
        "current_period": {"date_range": {}, "totals": None, "pages": [], "queries": []},
        "previous_period": {"date_range": {}, "totals": None, "pages": [], "queries": []},
        "sitemaps": [],
        "url_inspection": [],
    }
    return seal({
        "schema_version": "1.0",
        "site": "https://example.com/",
        "site_status": site_status,
        "generated_at": "2026-12-24T00:00:00+00:00",
        "inputs": {},
        "options": {},
        "search_console": gsc,
        "indexing": {"public_sitemap_urls": [], "errors": []},
        "pages": pages,
        "demand_signals": {"status": "unavailable"},
        "unavailable": [],
        "notes": [],
        "limits": {},
        "checks_not_done": [],
        "heuristics": {},
    })


class StrategyRulesAdditionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = RULES_PATH.read_text(encoding="utf-8")
        cls.data = json.loads(cls.raw)
        cls.ruleset = load_rules()
        cls.by_id = {rule["id"]: rule for rule in cls.ruleset["rules"]}

    def test_shipped_ruleset_validates(self):
        validate_ruleset(self.data)
        self.assertEqual(self.ruleset["status"], "reviewed")

    def test_each_new_rule_is_present_and_valid(self):
        self.assertEqual(len(self.ruleset["rules"]), 33)
        for rule_id in NEW_RULE_IDS:
            with self.subTest(rule_id=rule_id):
                self.assertIn(rule_id, self.by_id)
                rule = self.by_id[rule_id]
                for field in REQUIRED_RULE_FIELDS:
                    self.assertIn(field, rule, field)
                self.assertIn(rule["goal"], GOALS)
                self.assertIn(rule["category"], CATEGORIES)
                self.assertIn(rule["evidence_strength"], EVIDENCE_STRENGTHS)
                self.assertIn(rule["priority"], PRIORITIES)
                self.assertTrue(rule["algorithm"])
                self.assertTrue(rule["recommendation_template"])
                self.assertTrue(rule["verify_check"])
                self.assertTrue(rule["caveat"])
                self.assertTrue(rule["source"])
                self.assertTrue(rule["evidence_strength"])
                if rule["source_date"] is None:
                    self.assertTrue(rule.get("source_date_note"))
                self.assertIsInstance(rule["when"], list)
                self.assertTrue(rule["when"])
                for cond in rule["when"]:
                    self.assertIsInstance(cond, dict)
                    self.assertIn("path", cond)
                    self.assertIn("op", cond)

    def test_existing_25_rules_are_unchanged(self):
        ids = [rule["id"] for rule in self.ruleset["rules"]]
        self.assertEqual(ids[:25], list(ORIGINAL_RULE_IDS))
        self.assertEqual(ids[25:], list(NEW_RULE_IDS))
        self.assertEqual(_canonical_sha256(self.ruleset["rules"][:25]), ORIGINAL_RULES_SHA256)
        for key, expected in UNCHANGED_SECTION_SHA256.items():
            with self.subTest(section=key):
                self.assertEqual(_canonical_sha256(self.ruleset[key]), expected)

    def test_existing_rule_recommendations_are_unchanged_on_a_reachable_site(self):
        analysis = _analysis(
            gsc_status="available",
            pages=[{
                "url": "https://example.com/guide",
                "status": 200,
                "hreflang": [],
                "eligibility_issues": [],
            }],
        )
        analysis["search_console"]["current_period"]["pages"] = [
            {"page": "https://example.com/guide", "impressions": 10, "clicks": 1, "ctr": 0.1, "position": 8.0}
        ]
        analysis = seal({k: v for k, v in analysis.items() if k != "integrity"})
        result = strategy(analysis)
        recs = [
            item
            for group in ("search_opportunities", "ai_answer_opportunities", "spread_opportunities")
            for item in result[group]
        ]
        original_ids = {item["rule_id"] for item in recs if item["rule_id"] in ORIGINAL_RULE_IDS}
        new_ids = {item["rule_id"] for item in recs if item["rule_id"] in NEW_RULE_IDS}
        self.assertTrue(original_ids)
        self.assertTrue(original_ids <= set(ORIGINAL_RULE_IDS))
        self.assertTrue(new_ids <= set(NEW_RULE_IDS))
        # Original unreachable-only rules stay silent on a reachable site.
        self.assertNotIn("site-unreachable-search", original_ids)
        self.assertIn("off-site-legitimate-links-and-brand", original_ids)
        self.assertIn("conversion-path", new_ids)
        self.assertIn("gsc-interpretation-notes", new_ids)
        self.assertNotIn("language-redirects", new_ids)

    def test_new_rules_do_not_fire_when_the_site_is_blocked(self):
        result = strategy(_analysis(site_status="blocked"))
        recs = [
            item["rule_id"]
            for group in ("search_opportunities", "ai_answer_opportunities", "spread_opportunities")
            for item in result[group]
        ]
        self.assertEqual(recs, ["site-unreachable-search", "site-unreachable-ai", "site-unreachable-spread"])
        self.assertTrue(set(NEW_RULE_IDS).isdisjoint(recs))

    def test_language_redirects_fires_only_when_hreflang_is_present(self):
        without = strategy(_analysis(pages=[{"url": "https://example.com/", "status": 200, "hreflang": []}]))
        with_lang = strategy(_analysis(pages=[{
            "url": "https://example.com/en",
            "status": 200,
            "hreflang": [{"lang": "en", "href": "https://example.com/en"}, {"lang": "fr", "href": "https://example.com/fr"}],
        }]))
        without_ids = {item["rule_id"] for item in without["search_opportunities"]}
        with_ids = {item["rule_id"] for item in with_lang["search_opportunities"]}
        self.assertNotIn("language-redirects", without_ids)
        self.assertIn("language-redirects", with_ids)
        fired = [item for item in with_lang["search_opportunities"] if item["rule_id"] == "language-redirects"][0]
        self.assertEqual(fired["source"], self.by_id["language-redirects"]["source"])
        self.assertEqual(fired["evidence_strength"], "official")

    def test_gsc_rules_fire_only_when_search_console_data_is_provided(self):
        unavailable = strategy(_analysis(gsc_status="unavailable"))
        available = strategy(_analysis(gsc_status="available"))
        unavailable_ids = {item["rule_id"] for item in unavailable["search_opportunities"]}
        available_ids = {item["rule_id"] for item in available["search_opportunities"]}
        for rule_id in ("language-split-performance", "gsc-interpretation-notes"):
            self.assertNotIn(rule_id, unavailable_ids)
            self.assertIn(rule_id, available_ids)

    def _source_urls(self):
        urls = []
        x_source = self.ruleset.get("x_algorithm", {}).get("source")
        if x_source:
            urls.append(x_source)
        for rule in self.ruleset["rules"]:
            urls.append(rule.get("source"))
            for extra in rule.get("additional_sources") or []:
                if isinstance(extra, dict):
                    urls.append(extra.get("source"))
        return urls

    def test_rules_file_is_universal(self):
        text = self.raw
        for path in INTERNAL_PATH_PATTERNS:
            self.assertNotIn(path, text)
        self.assertIsNone(EMAIL_PATTERN.search(text))
        self.assertIsNone(SECRET_TOKEN_PATTERN.search(text))
        self.assertNotIn(PRIVATE_KEY_MARKER, text)
        for url in self._source_urls():
            with self.subTest(url=url):
                self.assertIsInstance(url, str)
                parsed = urlsplit(url)
                self.assertEqual(parsed.scheme, "https")
                self.assertIn(parsed.hostname, ALLOWED_SOURCE_HOSTS)
                self.assertFalse(parsed.username or parsed.password)
