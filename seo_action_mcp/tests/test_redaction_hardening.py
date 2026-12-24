"""Whitespace-padded private segments and linear-time email redaction."""

from __future__ import annotations

import random
import time
import unittest

from seo_action_mcp.analysis import (
    EMAIL_RE,
    _email_matches,
    clean,
    contains_email,
    redact_emails,
    sanitize_output,
    sensitive_path_kind,
)

REDACTED = "[redacted non-public path]"
OWNER = "owner" + "@" + "example.com"
PRIVATE_WORDS = ("admin", "login", "preview", "draft", "secret", "panel")


class WhitespacePaddedSegmentTests(unittest.TestCase):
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

    def test_encoded_leading_spaces(self):
        for text in ("/%20admin", "/%20%20admin", "/%20%20%20login", "/%20preview", "/%20draft.",
                     "/%20admin/secret-panel", "/blog/%20preview?id=3", "/%20wp-admin/", "/%20wp-login.php",
                     "/%20admin%20", "/%2520admin", "/%252520admin", "/%20ADMIN", "/%20%61dmin",
                     "https://example.com/%20admin", "https://example.com/blog/%20%20login"):
            self.assert_redacted(text)

    def test_leading_and_trailing_tabs(self):
        for text in ("/%09admin", "/admin%09", "/%09admin%09", "/%09%09login", "/%09%20admin",
                     "/%20%09draft%09%20", "\t/admin\t", "/\tadmin", "/admin\t/secret-panel"):
            self.assert_redacted(text)

    def test_other_unicode_whitespace(self):
        # NBSP, ideographic space, em space, thin space, line feed, form feed, vertical tab.
        for text in ("/%c2%a0admin", "/%e3%80%80admin", "/%e2%80%83login", "/%e2%80%89preview",
                     "/%0aadmin", "/%0cadmin", "/%0badmin", "/ admin", "/　admin", "/admin　"):
            self.assert_redacted(text)

    def test_existing_whitespace_forms_still_redacted(self):
        for text in ("/%09admin", "/%20/admin", "/admin%20", "/admin%20/x"):
            self.assert_redacted(text)

    def test_public_paths_stay_visible(self):
        unchanged = [
            "/%20about", "/a%20b", "/blog/%20post", "/%09blog", "/%20", "/%20/", "50%20off",
            "/%20administrator", "/%20login-help", "/%20drafts", "/%20previews/2026", "/%20admin-guide",
            "x%20admin", "admin%20login", "https://example.com/a%20b", "https://example.com/%20about",
            "https://example.org/%20admin-guide", "/docs/%20%20getting-started", "100% organic",
        ]
        for text in unchanged:
            for fn in (clean, sanitize_output):
                with self.subTest(fn=fn.__name__, text=text):
                    self.assertEqual(fn(text), text)

    def test_sensitive_path_kind_strips_whitespace(self):
        self.assertEqual(sensitive_path_kind("https://example.com/%20admin"), "admin")
        self.assertEqual(sensitive_path_kind("https://example.com/%09preview%09/x"), "preview")
        self.assertEqual(sensitive_path_kind("/%20%20login"), "other_non_public")
        self.assertEqual(sensitive_path_kind("/%20team", ["team"]), "owner_rule")
        self.assertIsNone(sensitive_path_kind("https://example.com/%20about"))
        self.assertIsNone(sensitive_path_kind("https://example.com/%20administrator"))

    def test_sensitive_path_kind_strips_whitespace_around_trailing_dots(self):
        self.assertEqual(sensitive_path_kind("/%09admin.%09"), "admin")
        self.assertEqual(sensitive_path_kind("/admin.%09"), "admin")


# Written with "~" for "@" so the repository scan test never sees a literal address.
REPRESENTATIVE_EMAIL_INPUTS = [s.replace("~", "@") for s in [
    "", "~", "~~", "a~", "~a.bc", OWNER, f"mail {OWNER} now", f"<{OWNER}>", f"{OWNER}.", f"{OWNER}_x",
    "a.b+c~sub.example.co.uk", "first-last~example.org", "x~y.z", "a~b.c0m", "a~b.cc0", "user~~example.com",
    "__a~example.com", "%%%abc~example.com", "%25%25" + OWNER, "%25" * 50 + "~example.com",
    "owner%40example.com", "owner%2540example.com", "%6fwner~example.com", "-x%y~example.net",
    "a~b.cc-x%y~e.ff", "a~b.co~c.de", "a~b.cc.dd~e.ff", "a~b~c.de", f"{OWNER},{OWNER};{OWNER}",
    "ſ~example.com", "K~example.Kom", "İ~example.com", "é~example.com",
    "café" + OWNER, OWNER + "é", "a~example.cé", "1~2.34", "a~-.co", "a~..co", "a~x..co",
    "a." * 40 + "~" + "a." * 40, "a~" * 40, "~" + "a.a" * 40, "-a" * 40 + "~x.io",
]]


class LinearEmailRedactionTests(unittest.TestCase):
    def assert_equivalent(self, text: str) -> None:
        with self.subTest(text=text):
            expected = [(m.start(), m.end()) for m in EMAIL_RE.finditer(text)]
            self.assertEqual([(m.start(), m.end()) for m in _email_matches(text)], expected)
            self.assertEqual(redact_emails(text), EMAIL_RE.sub("[redacted email]", text))
            self.assertEqual(redact_emails(text, "<>"), EMAIL_RE.sub("<>", text))
            self.assertEqual(contains_email(text), bool(EMAIL_RE.search(text)))

    def test_matches_reference_regex_on_representative_inputs(self):
        for text in REPRESENTATIVE_EMAIL_INPUTS:
            self.assert_equivalent(text)
            self.assert_equivalent(text.upper())

    def test_matches_reference_regex_on_random_inputs(self):
        rng = random.Random(20261224)
        alphabet = "aZx09.%25_+-@ éſKİ/&;#"
        for _ in range(20000):
            self.assert_equivalent("".join(rng.choice(alphabet) for _ in range(rng.randint(0, 40))))
        # Inputs built from email-ish pieces, so many of them contain real matches.
        pieces = ["a", "b.", "%25", "%40", "@", ".co", ".com", "-", "_", "+", " ", "0", "é", "x.y"]
        for _ in range(20000):
            self.assert_equivalent("".join(rng.choice(pieces) for _ in range(rng.randint(0, 16))))

    def test_percent_encoded_emails_still_redacted_by_clean(self):
        for text in (OWNER, "owner%40example.com", "owner%2540example.com", "owner%252540example.com",
                     "%25%25" + OWNER, "%6f%77%6e%65%72%40example.com", "mail" + "to:" + OWNER.replace("@", "%40")):
            for fn in (clean, sanitize_output):
                with self.subTest(fn=fn.__name__, text=text):
                    out = fn(f"contact {text} today")
                    self.assertIn("[redacted email]", out)
                    self.assertNotIn("example.com", out)

    def test_medium_adversarial_inputs_match_reference(self):
        for unit in ("%25", "a.", "-a", "a%", "._", "a@", "a.a@"):
            for tail in ("", "@", "@example.com", "@a" + ".a" * 300):
                self.assert_equivalent(unit * 700 + tail)

    def test_long_adversarial_inputs_finish_quickly(self):
        size = 60000
        inputs = [
            "%25" * (size // 3), "%25" * (size // 3) + "@", "%25" * (size // 3) + "@example.com",
            "a." * (size // 2), "a." * (size // 4) + "@" + "a." * (size // 4), "-a" * (size // 2) + "@x",
            "@" + "a.a" * (size // 3), "a@" * (size // 2), "a%" * (size // 2), "a" * size + " %",
            "x/" * (size // 2) + "%", "%2" * (size // 2),
        ]
        for text in inputs:
            with self.subTest(text=text[:12], length=len(text)):
                start = time.monotonic()
                redact_emails(text)
                contains_email(text)
                out = clean(text)
                sanitize_output(text)
                self.assertLess(time.monotonic() - start, 2)
                self.assertLessEqual(len(out), 2000)


if __name__ == "__main__":
    unittest.main()
