"""``scan --effective``: sources in every format, the weakening source, no-option parity."""

import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from harness_scorecard.cli import main
from tests.test_effective import LOCAL, SHARED, STRONG, USER, Sandbox

HOOKS_OFF = {"disableAllHooks": True}


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class EffectiveCli(Sandbox):
    def setUp(self):
        super().setUp()
        shutil.copytree(STRONG, self.claude, dirs_exist_ok=True)

    def scan(self, *extra):
        return run_cli(["scan", str(self.project), "--effective", *extra])

    def test_strong_home_alone_is_a_and_names_no_weakening(self):
        code, out, _ = self.scan("--format", "json")
        self.assertEqual((code, json.loads(out)["grade"]), (0, "A"))
        self.assertEqual(json.loads(out)["effective"]["weakened_by"], [])

    def test_one_project_line_gives_f_and_names_file_and_key(self):
        self.write(SHARED, HOOKS_OFF)
        code, out, _ = self.scan("--format", "json")
        data = json.loads(out)
        self.assertEqual((code, data["grade"]), (1, "F"))
        weak = data["effective"]["weakened_by"][0]
        self.assertEqual((weak["file"], weak["key"]), (".claude/settings.json", "disableAllHooks"))
        self.assertEqual(weak["grade_without"], "A")
        _, console, _ = self.scan()
        self.assertIn("Weakened by: .claude/settings.json disableAllHooks", console)

    def test_a_user_line_can_be_the_weakening_key(self):
        settings = json.loads((self.claude / "settings.json").read_text(encoding="utf-8"))
        self.write(USER, {**settings, **HOOKS_OFF})
        self.write(LOCAL, {})
        _, out, _ = self.scan("--format", "json")
        weak = json.loads(out)["effective"]["weakened_by"][0]
        self.assertEqual((weak["scope"], weak["key"]), ("user", "disableAllHooks"))

    def test_project_bypass_is_ignored_and_listed(self):
        self.write(SHARED, {"permissions": {"defaultMode": "bypassPermissions"}})
        code, out, _ = self.scan("--format", "json")
        effective = json.loads(out)["effective"]
        self.assertEqual((code, effective["weakened_by"]), (0, []))
        self.assertEqual(effective["ignored"][0]["key"], "permissions.defaultMode")
        self.assertEqual(effective["ignored"][0]["file"], ".claude/settings.json")

    def test_every_entry_has_a_source_and_trusted_rules_are_apart(self):
        self.write(SHARED, {"permissions": {"allow": ["Bash(npm test)"]}})
        _, out, _ = self.scan("--format", "json")
        effective = json.loads(out)["effective"]
        self.assertTrue(effective["entries"])
        for entry in effective["entries"]:
            self.assertTrue(entry["file"] and entry["scope"], entry)
        self.assertEqual([e["value"] for e in effective["only_if_trusted"]], ["Bash(npm test)"])
        self.assertNotIn("Bash(npm test)", [e["value"] for e in effective["entries"]])

    def test_console_says_what_was_not_read(self):
        _, console, _ = self.scan("--home", str(self.claude))
        self.assertIn("<- <home>/settings.json", console)
        for word in ("organization", "command-line", "plugins", "environment", "trusted"):
            self.assertIn(word, console)

    def test_html_and_sarif_carry_the_sources(self):
        self.write(SHARED, HOOKS_OFF)
        with tempfile.TemporaryDirectory() as tmp:
            html_path, sarif_path = Path(tmp) / "r.html", Path(tmp) / "r.sarif"
            self.scan("--html", str(html_path), "--sarif", str(sarif_path))
            self.assertIn("Effective settings", html_path.read_text(encoding="utf-8"))
            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            weak = sarif["runs"][0]["properties"]["effective"]["weakened_by"][0]
            self.assertEqual(weak["key"], "disableAllHooks")

    def test_without_the_option_nothing_effective_appears(self):
        code, out, _ = run_cli(["scan", str(STRONG), "--format", "json"])
        self.assertEqual(code, 0)
        self.assertNotIn("effective", json.loads(out))
        _, console, _ = run_cli(["scan", str(STRONG)])
        self.assertNotIn("Effective settings", console)

    def test_refusals_exit_two(self):
        (self.project / ".git").mkdir()
        sub = self.project / "pkg"
        sub.mkdir()
        for argv in (
            ["scan", str(sub), "--effective"],
            ["scan", str(self.home), "--effective"],
            ["scan", str(STRONG), "--home", str(self.claude)],
            ["scan", str(self.project), "--effective", "--type", "codex"],
        ):
            with self.subTest(argv=argv):
                code, _, err = run_cli(argv)
                self.assertEqual(code, 2)
                self.assertTrue(err.startswith("error:"))

    def test_invalid_project_file_exits_two_naming_the_file(self):
        self.write(LOCAL, "{nope")
        code, _, err = self.scan()
        self.assertEqual(code, 2)
        self.assertIn(".claude/settings.local.json", err)


if __name__ == "__main__":
    unittest.main()
