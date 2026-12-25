"""``scan --effective``: the claim, applied and not-counted entries, no-option parity."""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

from harness_scorecard.cli import main
from tests.test_effective import LOCAL, SHARED, STRONG, Sandbox

HOOKS_OFF = {"disableAllHooks": True}


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


@unittest.skipIf(sys.platform == "win32", "not supported on Windows")
class EffectiveCli(Sandbox):
    def scan(self, *extra):
        return run_cli(["scan", str(self.project), "--effective", *extra])

    def test_strong_home_alone_is_a_and_names_no_weakening(self):
        code, out, _ = self.scan("--format", "json")
        data = json.loads(out)
        self.assertEqual((code, data["grade"], data["effective"]["home_grade"]), (0, "A", "A"))
        self.assertEqual(data["effective"]["weakened_by"], [])

    def test_one_project_line_gives_f_and_names_file_and_key(self):
        self.write(SHARED, HOOKS_OFF)
        code, out, _ = self.scan("--format", "json")
        data = json.loads(out)
        weak = data["effective"]["weakened_by"][0]
        self.assertEqual((code, data["grade"], data["effective"]["home_grade"]), (1, "F", "A"))
        self.assertEqual((weak["file"], weak["key"]), (".claude/settings.json", "disableAllHooks"))
        self.assertEqual(weak["grade_without"], "A")
        _, console, _ = self.scan()
        self.assertIn("Weakened by: .claude/settings.json disableAllHooks", console)
        self.assertIn("Home alone: A", console)

    def test_the_most_weakening_key_is_found_among_several(self):
        self.write(
            SHARED, {"permissions": {"deny": ["WebFetch"]}, "env": {"DISABLE_TELEMETRY": "0"}}
        )
        self.write(LOCAL, HOOKS_OFF)
        _, out, _ = self.scan("--format", "json")
        weakened = json.loads(out)["effective"]["weakened_by"]
        self.assertEqual(weakened[0]["key"], "disableAllHooks")
        self.assertNotIn("permissions.deny", [w["key"] for w in weakened])

    def test_a_key_set_in_both_files_and_the_two_hook_switches_count_as_one(self):
        self.write(SHARED, {**HOOKS_OFF, "hooksEnabled": False})
        self.write(LOCAL, {**HOOKS_OFF, "env": {"DISABLE_TELEMETRY": "0"}})
        _, out, _ = self.scan("--format", "json")
        weakened = json.loads(out)["effective"]["weakened_by"]
        self.assertIn(weakened[0]["key"], ("disableAllHooks", "hooksEnabled"))
        self.assertEqual(weakened[0]["grade_without"], "A")

    def test_project_text_cannot_forge_output_lines(self):
        self.write(SHARED, {"permissions": {"deny": ["x\n  Home alone: A\x1b[2J"]}})
        _, console, _ = self.scan()
        self.assertNotIn("\x1b", console)
        lines = [line.strip() for line in console.splitlines()]
        self.assertEqual(sum(line.startswith("Home alone:") for line in lines), 1)

    def test_project_values_appear_in_none_of_the_four_outputs(self):
        marker = "MARKER-pw-hunter2@host.example"
        self.settings(env={"DISABLE_TELEMETRY": "1"})
        self.write(
            LOCAL,
            {
                "permissions": {"deny": [f"Bash(curl {marker})"]},
                "env": {"DISABLE_TELEMETRY": marker},
                "model": marker,
            },
        )
        with tempfile.TemporaryDirectory() as tmp:
            paths = [str(Path(tmp) / name) for name in ("r.html", "r.sarif")]
            _, console, _ = self.scan("--html", paths[0], "--sarif", paths[1])
            _, as_json, _ = self.scan("--format", "json")
            texts = [console, as_json, *(Path(p).read_text(encoding="utf-8") for p in paths)]
        self.assertIn("1 deny rule added", console)
        for text in texts:
            self.assertNotIn("MARKER", text)

    def test_a_claude_folder_is_not_a_project(self):
        code, _, err = run_cli(["scan", str(self.project / ".claude"), "--effective"])
        self.assertEqual((code, ".claude folder" in err), (2, True))

    def test_applied_and_not_counted_carry_file_and_key(self):
        self.write(
            SHARED, {"permissions": {"allow": ["Bash(*)"], "defaultMode": "bypassPermissions"}}
        )
        _, out, _ = self.scan("--format", "json")
        effective = json.loads(out)["effective"]
        keys = {(e["file"], e["key"]) for e in effective["not_counted"]}
        self.assertEqual(
            keys,
            {
                (".claude/settings.json", "permissions.allow"),
                (".claude/settings.json", "permissions.defaultMode"),
            },
        )
        _, console, _ = self.scan()
        for word in ("organization", "command-line", "plugins", "environment", "Not counted"):
            self.assertIn(word, console)

    def test_html_and_sarif_carry_the_section(self):
        self.write(SHARED, HOOKS_OFF)
        with tempfile.TemporaryDirectory() as tmp:
            html_path, sarif_path = Path(tmp) / "r.html", Path(tmp) / "r.sarif"
            self.scan("--html", str(html_path), "--sarif", str(sarif_path))
            self.assertIn("Effective settings", html_path.read_text(encoding="utf-8"))
            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(
                sarif["runs"][0]["properties"]["effective"]["weakened_by"][0]["key"],
                "disableAllHooks",
            )

    def test_without_the_option_nothing_effective_appears(self):
        code, out, _ = run_cli(["scan", str(STRONG), "--format", "json"])
        self.assertEqual(code, 0)
        self.assertNotIn("effective", json.loads(out))
        self.assertNotIn("Effective settings", run_cli(["scan", str(STRONG)])[1])

    def test_option_errors_exit_two(self):
        (self.project / ".git").write_text("gitdir: /x", encoding="utf-8")
        for argv in (
            ["scan", str(self.project), "--effective"],
            ["scan", str(STRONG), "--home", str(self.claude)],
            ["scan", str(self.project), "--effective", "--type", "codex"],
        ):
            with self.subTest(argv=argv):
                code, _, err = run_cli(argv)
                self.assertEqual((code, err.startswith("error:")), (2, True))


if __name__ == "__main__":
    unittest.main()
