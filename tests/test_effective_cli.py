"""``scan --effective``: the claim, applied and not-counted entries, no-option parity."""

import contextlib
import io
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness_scorecard import redaction
from harness_scorecard.cli import main
from harness_scorecard.effective_report import grade_effective
from tests.test_effective import LOCAL, SHARED, STRONG, Sandbox

HOOKS_OFF = {"disableAllHooks": True}
SRC = Path(__file__).resolve().parent.parent / "src"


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

    def test_the_weakening_names_every_file_and_key_it_removed(self):
        self.write(SHARED, HOOKS_OFF)
        self.write(LOCAL, HOOKS_OFF)
        _, out, _ = self.scan("--format", "json")
        weak = json.loads(out)["effective"]["weakened_by"][0]
        named = {(r["file"], r["key"]) for r in weak["removed"]}
        self.assertEqual(
            named,
            {
                (".claude/settings.json", "disableAllHooks"),
                (".claude/settings.local.json", "disableAllHooks"),
            },
        )
        _, console, _ = self.scan()
        self.assertIn(".claude/settings.json disableAllHooks", console)
        self.assertIn(".claude/settings.local.json disableAllHooks", console)
        self.write(SHARED, {})
        self.write(LOCAL, {})  # exactly what was named is removed
        self.assertEqual(
            json.loads(self.scan("--format", "json")[1])["grade"], weak["grade_without"]
        )

    def test_the_removed_list_is_exact_and_does_not_depend_on_hash_order(self):
        self.write(SHARED, {"env": {"CLAUDE_CODE_SUBAGENT_MODEL": "x"}})
        script = (
            "import json, sys; from harness_scorecard.effective_report import grade_effective;"
            "from pathlib import Path; w = grade_effective(Path(sys.argv[1]), Path(sys.argv[2]))"
            ".effective.weakening; print(json.dumps([list(w[0].removed)] if w else []))"
        )
        for seed in ("0", "1", "2", "3", "42"):
            env = {**os.environ, "PYTHONHASHSEED": seed, "PYTHONPATH": str(SRC)}
            run = subprocess.run(  # noqa: S603
                [sys.executable, "-c", script, str(self.project), str(self.claude)],
                env=env,
                capture_output=True,
                text=True,
                check=True,
                timeout=120,
            )
            self.assertEqual(
                json.loads(run.stdout),
                [[[".claude/settings.json", "env.CLAUDE_CODE_SUBAGENT_MODEL"]]],
                seed,
            )

    def test_generated_projects_name_only_what_is_set_and_removing_it_gives_the_grade(self):
        rng = random.Random(7)  # noqa: S311
        options = [
            {"disableAllHooks": True}, {"disableAllHooks": False}, {"hooksEnabled": False},
            {"env": {"CLAUDE_CODE_SUBAGENT_MODEL": "x"}},
            {"env": {"DISABLE_TELEMETRY": "0"}}, {"worktree": {"enabled": False}},
            {"skillListingBudgetFraction": 0.9},
        ]  # fmt: skip
        for case in range(40):
            files = {f: {} for f in (SHARED, LOCAL)}
            for file, data in files.items():
                for option in rng.sample(options, rng.randint(0, 3)):
                    for key, value in option.items():
                        data[key] = {**data.get(key, {}), **value} if key == "env" else value
                self.write(file, data)
            card = grade_effective(self.project, self.claude)
            for weak in card.effective.weakening:
                applied = {(c.file, c.key) for c in card.effective.applied}
                self.assertIn((weak.file, weak.key), applied, (case, files))
                for file, key in weak.removed:
                    name = key.removeprefix("env.")
                    section = files[file].get("env", {}) if key.startswith("env.") else files[file]
                    self.assertIn(name, section, (case, files, weak.removed))
                    del section[name]
                for file, data in files.items():
                    self.write(file, data)
                again = grade_effective(self.project, self.claude)
                self.assertEqual(again.grade, weak.grade_without, (case, weak.removed))
                break  # one weakening per case: the files were changed

    def test_the_most_weakening_change_comes_first(self):
        self.write(SHARED, {"env": {"DISABLE_TELEMETRY": "0"}})
        self.write(LOCAL, HOOKS_OFF)
        _, out, _ = self.scan("--format", "json")
        weakened = json.loads(out)["effective"]["weakened_by"]
        self.assertEqual([w["key"] for w in weakened], ["disableAllHooks", "env.DISABLE_TELEMETRY"])

    def test_not_counted_entries_appear_in_json_and_console(self):
        self.write(SHARED, {"permissions": {"allow": ["Bash(*)"]}})
        _, out, _ = self.scan("--format", "json")
        entry = json.loads(out)["effective"]["not_counted"][0]
        self.assertEqual(
            (entry["file"], entry["key"]), (".claude/settings.json", "permissions.allow")
        )
        self.assertIn("Not counted:", self.scan()[1])

    def test_a_key_whose_removal_changes_nothing_is_not_named(self):
        self.write(SHARED, {"env": {"DISABLE_TELEMETRY": "1"}})
        self.write(LOCAL, {"env": {"DISABLE_TELEMETRY": "0"}})
        _, out, _ = self.scan("--format", "json")
        weak = json.loads(out)["effective"]["weakened_by"][0]
        self.assertEqual(
            weak["removed"],
            [{"file": ".claude/settings.local.json", "key": "env.DISABLE_TELEMETRY"}],
        )

    def test_not_read_has_one_item_per_source(self):
        _, out, _ = self.scan("--format", "json")
        items = json.loads(out)["effective"]["not_read"]
        self.assertGreater(len(items), 5)
        self.assertFalse(any(";" in item for item in items))

    def test_a_projects_own_claude_folder_is_refused(self):
        code, _, err = run_cli(["scan", str(self.project / ".claude"), "--effective"])
        self.assertEqual((code, "settings folder" in err or ".claude folder" in err), (2, True))

    def test_home_alone_equals_the_ordinary_scan_even_without_hooks(self):
        shutil.rmtree(self.claude)
        shutil.copytree(STRONG.parent / "weak_harness", self.claude)
        _, plain, _ = run_cli(["scan", str(self.claude), "--format", "json"])
        _, out, _ = self.scan("--format", "json")
        effective = json.loads(out)["effective"]
        self.assertEqual(
            (effective["home_grade"], effective["home_score"]),
            (json.loads(plain)["grade"], round(json.loads(plain)["overall_score"], 4)),
        )

    def test_summary_says_it_is_an_effective_grade_and_badge_is_refused(self):
        self.write(SHARED, HOOKS_OFF)
        with tempfile.TemporaryDirectory() as tmp:
            summary = Path(tmp) / "s.md"
            self.scan("--summary", str(summary))
            text = summary.read_text(encoding="utf-8")
            code, _, err = self.scan("--badge", str(Path(tmp) / "b.svg"))
        self.assertIn("home setup's grade after this project's overrides", text)
        self.assertIn("Weakened by: .claude/settings.json disableAllHooks", text)
        self.assertEqual((code, "badge" in err), (2, True))
        console = self.scan()[1]
        for word in ("organization", "plugins", "Not read"):
            self.assertIn(word, console)

    def test_errors_cannot_forge_stderr_lines(self):
        code, _, err = run_cli(["scan", str(self.home / "no\x1b[2Jsuch\nfolder"), "--effective"])
        self.assertEqual(code, 2)
        self.assertEqual((err.count("\n"), "\x1b" in err), (1, False))

    def test_effective_never_reaches_the_claims_renderers(self):
        marker = "MARKER-pw-hunter2"
        self.write(LOCAL, {"permissions": {"deny": [f"Bash(curl {marker})"]}})
        with (
            mock.patch("harness_scorecard.cli.render_claims_console") as console,
            mock.patch("harness_scorecard.cli.render_claims_json") as as_json,
        ):
            self.scan()
            self.scan("--format", "json")
        self.assertFalse(console.called or as_json.called)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main(["claims", str(self.project), "--effective"])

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

    def outputs(self, tmp, project):
        """The console, JSON, HTML, SARIF, summary and fleet texts for one project."""
        paths = [str(Path(tmp) / name) for name in ("r.html", "r.sarif", "r.md")]
        argv = ["scan", str(project), "--effective"]
        extra = ["--html", paths[0], "--sarif", paths[1], "--summary", paths[2]]
        texts = {"console": run_cli([*argv, *extra])[1]}
        texts["json"] = run_cli([*argv, "--format", "json"])[1]
        texts["fleet"] = run_cli(["fleet", str(project), "--effective"])[1]
        texts["fleet json"] = run_cli(["fleet", str(project), "--effective", "--format", "json"])[1]
        for path in paths:
            texts[Path(path).suffix] = Path(path).read_text(encoding="utf-8")
        return texts

    def test_the_project_path_is_shortened_when_home_is_a_link(self):
        link = self.home.parent / "link"
        link.symlink_to(self.home)
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(redaction, "_HOME", str(link)),
        ):
            for project in (link / "proj", self.project):
                for name, text in self.outputs(tmp, project).items():
                    with self.subTest(project=project.parent.name, output=name):
                        self.assertIn("~/proj", text)
                        self.assertNotIn(str(self.home), text)
                        self.assertNotIn(str(link), text)

    def test_the_uncounted_home_local_file_and_the_partial_type_check_are_reported(self):
        (self.claude / "settings.local.json").write_text("{}", encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            texts = self.outputs(tmp, self.project)
        texts.pop(".md")  # the summary has no notes
        for name, text in texts.items():
            with self.subTest(output=name):
                self.assertIn("settings.local.json was not counted", text)
                if name != "fleet json":
                    self.assertIn("full settings schema", text)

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
