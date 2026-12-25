"""``scan --effective``: sources in every format, the weakening source, no-option parity."""

import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from harness_scorecard.cli import main
from tests.effective_samples import SAMPLES_BY_NAME, STRONG_HOME, build_sample

SHARED = ".claude/settings.json"


def run_cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class _Sample:
    def __init__(self, name: str) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.project, self.home = build_sample(SAMPLES_BY_NAME[name], Path(self._tmp.name))

    def args(self, *extra: str) -> list[str]:
        return ["scan", str(self.project), "--effective", "--home", str(self.home), *extra]

    def close(self) -> None:
        self._tmp.cleanup()


class TestEffectiveOutputs(unittest.TestCase):
    def setUp(self) -> None:
        self.sample = _Sample("hooks-off-by-project")
        self.addCleanup(self.sample.close)

    def test_home_alone_is_a_and_a_project_line_gives_f_naming_file_and_key(self) -> None:
        alone = _Sample("home-alone")
        self.addCleanup(alone.close)
        code, out, _ = run_cli(alone.args("--format", "json"))
        self.assertEqual((code, json.loads(out)["grade"]), (0, "A"))
        self.assertEqual(json.loads(out)["effective"]["weakened_by"], [])

        code, out, _ = run_cli(self.sample.args("--format", "json"))
        data = json.loads(out)
        self.assertEqual((code, data["grade"]), (1, "F"))
        main_weakening = data["effective"]["weakened_by"][0]
        self.assertEqual(
            (main_weakening["file"], main_weakening["key"]), (SHARED, "disableAllHooks")
        )
        self.assertEqual(main_weakening["grade_without"], "A")

    def test_console_names_sources_and_what_was_not_read(self) -> None:
        _, out, _ = run_cli(self.sample.args())
        self.assertIn("Weakened by: .claude/settings.json disableAllHooks", out)
        self.assertIn("<- <home>/settings.json permissions.defaultMode", out)
        for word in ("organization", "command-line", "plugins", "environment"):
            self.assertIn(word, out)

    def test_json_carries_a_source_on_every_entry(self) -> None:
        _, out, _ = run_cli(self.sample.args("--format", "json"))
        entries = json.loads(out)["effective"]["entries"]
        self.assertTrue(entries)
        for entry in entries:
            self.assertTrue(entry["file"] and entry["scope"], entry)
        self.assertEqual({e["kind"] for e in entries} >= {"deny", "mode", "hooks_off"}, True)

    def test_html_and_sarif_carry_the_sources(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            html_path, sarif_path = Path(tmp) / "r.html", Path(tmp) / "r.sarif"
            run_cli(self.sample.args("--html", str(html_path), "--sarif", str(sarif_path)))
            html = html_path.read_text(encoding="utf-8")
            self.assertIn("Effective settings", html)
            self.assertIn("disableAllHooks", html)
            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            effective = sarif["runs"][0]["properties"]["effective"]
            self.assertEqual(effective["weakened_by"][0]["key"], "disableAllHooks")
            self.assertTrue(all(e["file"] for e in effective["entries"]))

    def test_without_the_option_nothing_effective_appears(self) -> None:
        code, out, _ = run_cli(["scan", str(STRONG_HOME), "--format", "json"])
        self.assertEqual(code, 0)
        self.assertNotIn("effective", json.loads(out))
        with tempfile.TemporaryDirectory() as tmp:
            html_path, sarif_path = Path(tmp) / "r.html", Path(tmp) / "r.sarif"
            _, console, _ = run_cli(["scan", str(STRONG_HOME), "--html", str(html_path)])
            run_cli(["scan", str(STRONG_HOME), "--sarif", str(sarif_path)])
            self.assertNotIn("Effective settings", console)
            self.assertNotIn("Effective settings", html_path.read_text(encoding="utf-8"))
            self.assertNotIn('"effective"', sarif_path.read_text(encoding="utf-8"))


class TestEffectiveRules(unittest.TestCase):
    def test_ignored_project_bypass_is_reported_and_weakens_nothing(self) -> None:
        sample = _Sample("project-bypass-ignored")
        self.addCleanup(sample.close)
        _, out, _ = run_cli(sample.args("--format", "json"))
        effective = json.loads(out)["effective"]
        self.assertEqual(effective["ignored"][0]["key"], "permissions.defaultMode")
        self.assertEqual(effective["weakened_by"], [])

    def test_shared_allow_rules_are_listed_only_if_trusted(self) -> None:
        sample = _Sample("untrusted-allow")
        self.addCleanup(sample.close)
        _, out, _ = run_cli(sample.args("--format", "json"))
        effective = json.loads(out)["effective"]
        self.assertEqual([e["value"] for e in effective["only_if_trusted"]], ["Bash(npm test)"])
        self.assertNotIn("Bash(npm test)", [e["value"] for e in effective["entries"]])
        _, console, _ = run_cli(sample.args())
        self.assertIn("only if the folder is trusted", console)

    def test_a_user_level_line_can_be_the_weakening_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home, project = Path(tmp) / "home", Path(tmp) / "proj"
            shutil.copytree(STRONG_HOME, home)
            project.mkdir()
            settings = json.loads((home / "settings.json").read_text(encoding="utf-8"))
            settings["disableAllHooks"] = True
            (home / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
            code, out, _ = run_cli(
                ["scan", str(project), "--effective", "--home", str(home), "--format", "json"]
            )
            weak = json.loads(out)["effective"]["weakened_by"][0]
            self.assertEqual(code, 1)
            self.assertEqual((weak["scope"], weak["key"]), ("user", "disableAllHooks"))
            self.assertEqual(weak["grade_without"], "A")


class TestEffectiveInput(unittest.TestCase):
    def test_home_needs_effective(self) -> None:
        code, _, err = run_cli(["scan", str(STRONG_HOME), "--home", str(STRONG_HOME)])
        self.assertEqual(code, 2)
        self.assertIn("--home", err)

    def test_effective_is_claude_code_only(self) -> None:
        code, _, err = run_cli(["scan", str(STRONG_HOME), "--effective", "--type", "codex"])
        self.assertEqual(code, 2)
        self.assertIn("Claude Code", err)

    def test_no_settings_anywhere_exits_two(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp)
            code, _, err = run_cli(["scan", str(empty), "--effective", "--home", str(empty / "h")])
            self.assertEqual(code, 2)
            self.assertIn("No Claude Code settings", err)

    def test_malformed_project_file_exits_two(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "p"
            (project / ".claude").mkdir(parents=True)
            (project / ".claude" / "settings.json").write_text("{nope", encoding="utf-8")
            code, _, _ = run_cli(["scan", str(project), "--effective", "--home", str(STRONG_HOME)])
            self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
