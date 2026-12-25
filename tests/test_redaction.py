"""Redaction correctness (review findings F5, F6) plus the core redaction guarantees."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness_scorecard import redaction
from harness_scorecard.redaction import redact_path, redact_text


class TestRedactPath(unittest.TestCase):
    def setUp(self):
        self._orig_home = redaction._HOME
        redaction._HOME = "/Users/alex"

    def tearDown(self):
        redaction._HOME = self._orig_home

    def test_home_collapses_to_tilde(self):
        self.assertEqual(redact_path("/Users/alex/.claude"), "~/.claude")

    def test_exact_home_collapses(self):
        self.assertEqual(redact_path("/Users/alex"), "~")

    def test_sibling_user_with_shared_prefix_is_untouched(self):
        # F6: /Users/alexandra starts with /Users/alex but must NOT become ~andra.
        self.assertEqual(redact_path("/Users/alexandra/.claude"), "/Users/alexandra/.claude")


class TestLinkedHome(unittest.TestCase):
    def test_both_spellings_of_a_linked_home_collapse(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp).resolve() / "real"
            link = Path(tmp).resolve() / "link"
            real.mkdir()
            link.symlink_to(real)
            with mock.patch.object(redaction, "_HOME", str(link)):
                for home in (real, link):
                    self.assertEqual(redact_path(f"{home}/proj"), "~/proj")
                    self.assertEqual(redact_text(f"at {home}/proj now"), "at ~/proj now")
                    self.assertEqual(redact_path(f"{home}-other"), f"{home}-other")

    def test_a_home_whose_real_path_holds_the_short_one_collapses_whole(self):
        with (
            mock.patch.object(redaction, "_HOME", "/tmp/linked-home"),
            mock.patch("os.path.realpath", return_value="/private/tmp/linked-home"),
        ):
            self.assertEqual(redact_text("at /private/tmp/linked-home/proj"), "at ~/proj")


class TestRedactText(unittest.TestCase):
    def test_emails_are_redacted(self):
        self.assertEqual(redact_text("ping me@example.com ok"), "ping [redacted-email] ok")

    def test_prefixed_secret_redacted(self):
        sep = "-"
        self.assertIn("[redacted-secret]", redact_text("token " + "sk" + sep + "abcdefghijklmno"))

    def test_real_prefixed_keys_redacted(self):
        # Fixtures are assembled from parts so no secret-shaped literal appears in source.
        sep, under = "-", "_"
        keys = [
            "sk" + sep + "ant" + sep + "antapiabcdefxyz",
            "sk" + under + "live" + under + "abcdefghijklmno",
            "ghp" + under + "abcdefghijklmnop",
            "xoxb" + sep + "abcdefghijklmnop",
            "AKIA" + "ABCDEFGHIJKLMNOP",  # AWS access-key shape: prefix + 16 upper alnum
        ]
        for key in keys:
            self.assertIn("[redacted-secret]", redact_text(f"key={key} end"), key)

    def test_words_starting_with_key_prefix_are_not_redacted(self):
        # "sk"/"pk" prefixes must not redact ordinary words: real keys carry a -/_ separator.
        for word in ("skill-provenance", "skill-install", "pkcs11-module", "skopeo-config"):
            self.assertEqual(redact_text(word), word, word)

    def test_token_with_digits_redacted(self):
        # A non-prefixed 24+ char run containing digits is treated as an opaque token.
        self.assertIn("[redacted-token]", redact_text("zzqlapqraz1234abcd5678efgh90"))

    def test_long_path_component_without_digits_is_preserved(self):
        # F5: a long but digit-free identifier (e.g. a harness dir name) is not a secret.
        text = "my-organization-harness-config"
        self.assertEqual(redact_text(text), text)


class TestRedactTextHomePaths(unittest.TestCase):
    def setUp(self):
        self._orig_home = redaction._HOME
        redaction._HOME = "/Users/alex"

    def tearDown(self):
        redaction._HOME = self._orig_home

    def test_embedded_home_path_is_collapsed(self):
        # A home path mid-sentence (not the whole string) must still be scrubbed.
        out = redact_text("config lives under /Users/alex/.claude/settings.json today")
        self.assertEqual(out, "config lives under ~/.claude/settings.json today")

    def test_a_full_stop_after_the_home_path_does_not_hide_it(self):
        for text, want in (
            ("found at /Users/alex. The", "found at ~. The"),
            ("found at /Users/alex.", "found at ~."),
            ("see /Users/alex...", "see ~..."),
            ("see /Users/alex.old/x", "see /Users/alex.old/x"),
            ("see /Users/alex-2/x", "see /Users/alex-2/x"),
        ):
            with self.subTest(text=text):
                self.assertEqual(redact_text(text), want)

    def test_embedded_sibling_user_is_preserved(self):
        out = redact_text("see /Users/alexandra/.claude for the other config")
        self.assertEqual(out, "see /Users/alexandra/.claude for the other config")


if __name__ == "__main__":
    unittest.main()
