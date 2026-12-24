"""Plain-text private-path redaction in clean() and sanitize_output()."""

from __future__ import annotations

import time
import unittest

from seo_action_mcp.analysis import clean, public_url_text, sanitize_output

REDACTED = "[redacted non-public path]"
OWNER = "owner" + "@" + "example.com"
PRIVATE_WORDS = ("admin", "login", "preview", "draft", "secret", "panel")


class PrivatePathTextRedactionTests(unittest.TestCase):
    def assert_redacted(self, text: str) -> None:
        for wrap in ("{}", "Title {} here", 'href="{}"', "(see {})"):
            sample = wrap.format(text)
            for fn in (clean, sanitize_output):
                with self.subTest(fn=fn.__name__, text=sample):
                    out = fn(sample)
                    self.assertIn(REDACTED, out)
                    for word in PRIVATE_WORDS:
                        self.assertNotIn(word, out.lower())
                    self.assertNotIn("%", out)

    def test_trailing_period(self):
        for word in ("admin", "login", "preview", "draft"):
            enc = "%{:02x}{}".format(ord(word[0]), word[1:])
            for text in (f"/{word}.", f"/{enc}.", f"/{word}%2e", f"/{enc}%2e", f"/{word}./secret-panel",
                         f"/{word}%2E", f"/{word}..."):
                self.assert_redacted(text)

    def test_slash_right_after_a_letter(self):
        for text in ("see/admin", "see/%61dmin", "go/login", "a/b/preview", "x/draft."):
            self.assert_redacted(text)

    def test_double_slash(self):
        for text in ("//admin", "//%61dmin", "%2f%2fadmin", "%2F%2Flogin", "https://example.com//admin"):
            self.assert_redacted(text)

    def test_literal_html_entities(self):
        for text in ("&#47;admin/x", "&#x2f;admin", "&#X2F;admin", "&sol;admin", "&#47;&#97;dmin",
                     "&amp;#47;admin", "%26%2347%3badmin"):
            self.assert_redacted(text)

    def test_wordpress_paths(self):
        for text in ("/wp-admin", "/wp-admin/", "/wp-admin/options.php", "/wp-login.php",
                     "/wp-login.php?action=lostpassword", "/wp%2dadmin", "https://example.com/wp-admin/"):
            self.assert_redacted(text)

    def test_brackets_and_punctuation_around_paths(self):
        self.assert_redacted("[/admin/secret-panel]")
        for ch in "<>,;!?#":
            self.assert_redacted(f"{ch}/admin")
            self.assert_redacted(f"x{ch}/admin")
        for text in ("/admin,", "/admin;", "/admin!", "/admin?", "/admin)", "/admin]", "/admin>", "/admin</a>",
                     "/admin+/secret", "/admin_"):
            self.assert_redacted(text)

    def test_backslash_forms(self):
        for text in ("\\\\admin", "\\admin", "/%5cadmin", "/%5Cadmin", "%5c%5cadmin", "\\admin\\secret"):
            self.assert_redacted(text)

    def test_fullwidth_and_lookalike_forms(self):
        for text in ("/%ef%bc%8fadmin", "／admin", "/ａdmin", "／ａｄｍｉｎ", "/%ef%bd%81dmin",
                     "∕admin", "⁄admin", "/ADMIN", "/Ａdmin"):
            self.assert_redacted(text)

    def test_invisible_characters_inside_encoded_tokens(self):
        # Zero-width space and soft hyphen, encoded and plain.
        for text in ("/ad%e2%80%8bmin", "/ad\u200bmin", "/ad%c2%admin"):
            self.assert_redacted(text)

    def test_existing_redactions_still_hold(self):
        for text in ("/admin", "/admin/panel", "/%61dmin", "%2fadmin", "/%2561dmin", "/admin%2fsettings",
                     "/admin%3fpreview=1", "/blog/%70review?id=3", "Disallow: /admin/panel"):
            self.assert_redacted(text)
        self.assertEqual(clean("Title /%61dmin/settings here"), f"Title {REDACTED} here")
        self.assertEqual(clean("Title /admin/settings here"), f"Title {REDACTED} here")
        for text in (f"mail {OWNER} now", "mail " + OWNER.replace("@", "%40") + " now",
                     "mail " + OWNER.replace("@", "&#64;") + " now", "mail " + OWNER.replace("@", "＠") + " now"):
            with self.subTest(text=text):
                self.assertNotIn("example.com", clean(text))
        self.assertEqual(sanitize_output("go https://user:pw" + "@example.com/blog/ now"), "go https://example.com/blog/ now")
        self.assertNotIn("dmin", public_url_text("https://example.com/admin./x"))
        nested = sanitize_output({"a": ["see/admin", {"b": "&#47;login"}]})
        self.assertEqual(nested, {"a": [REDACTED, {"b": REDACTED}]})

    def test_deep_nesting_fails_closed(self):
        deep = "&#47;admin"
        for _ in range(20):
            deep = deep.replace("&", "&amp;")
        self.assertEqual(clean(f"x {deep} y"), "x [redacted encoded text] y")

    def test_ordinary_text_unchanged(self):
        unchanged = [
            "and/or", "24/7 support", "speed in km/h", "read/write access", "TCP/IP", "due 12/24/2026",
            "login", "admin", "Log in as admin", "administrator", "administrative tasks", "drafted",
            "previewing", "draft preview login admin", "/administrator", "/administrators/guide",
            "/login-help", "/drafts", "/previews/2026", "/admin-guide", "/draft-notes", "src/admin.py",
            "docs/login.md", "/wp-content/uploads/a.jpg", "/wp-json/", "1/2 cup sugar", "Q&A",
            "Tom &amp; Jerry", "AT&T", "100% organic", "50/50 split", "his/her", "w/o", "I/O",
            "https://example.com/blog/post", "https://example.org/admin-guide", "https://example.com/a%20b",
            "C:\\Users\\Public", "x\\y", "Ｈｅｌｌｏ", "café/bar",
        ]
        for text in unchanged:
            for fn in (clean, sanitize_output):
                with self.subTest(fn=fn.__name__, text=text):
                    self.assertEqual(fn(text), text)

    def test_long_inputs_stay_fast_and_bounded(self):
        for big in ("a/b " * 50000, "／ａ" * 50000, "&amp;" * 50000, "/" * 100000, "a/" * 50000):
            start = time.monotonic()
            out = clean(big)
            self.assertLess(time.monotonic() - start, 5)
            self.assertLessEqual(len(out), 2000)


if __name__ == "__main__":
    unittest.main()
