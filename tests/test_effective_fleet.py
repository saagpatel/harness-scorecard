"""``fleet --effective``: worst first with file and key; refused folders listed, not graded."""

import contextlib
import io
import json
import sys
import unittest

from harness_scorecard.cli import main
from tests.test_effective import STRONG, Sandbox


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


@unittest.skipIf(sys.platform == "win32", "not supported on Windows")
class FleetEffective(Sandbox):
    def project_named(self, name, shared=None, local=None):
        folder = self.home / name
        (folder / ".claude").mkdir(parents=True)
        for filename, data in (("settings.json", shared), ("settings.local.json", local)):
            if data is not None:
                (folder / ".claude" / filename).write_text(json.dumps(data), encoding="utf-8")
        return folder

    def run_fleet(self, folders, *extra):
        return run_cli(["fleet", *map(str, folders), "--effective", *extra])

    def test_three_projects_sort_worst_first_with_file_and_key(self):
        good = self.project_named("good", {})
        local_off = self.project_named("local-off", {}, {"disableAllHooks": True})
        shared_off = self.project_named("shared-off", {"disableAllHooks": True})
        code, out, _ = self.run_fleet([good, local_off, shared_off], "--format", "json")
        harnesses = json.loads(out)["harnesses"]
        self.assertEqual(code, 1)
        self.assertEqual([h["grade"] for h in harnesses], ["F", "F", "A"])
        self.assertIsNone(harnesses[2]["weakened_by"])
        self.assertEqual(
            {h["weakened_by"]["file"] for h in harnesses[:2]},
            {".claude/settings.json", ".claude/settings.local.json"},
        )
        self.assertEqual({h["weakened_by"]["key"] for h in harnesses[:2]}, {"disableAllHooks"})

    def test_console_ranks_and_names_what_was_not_read(self):
        good = self.project_named("good", {})
        bad = self.project_named("bad", {}, {"disableAllHooks": True})
        _, out, _ = self.run_fleet([good, bad])
        self.assertLess(out.index("bad"), out.index("good"))
        self.assertIn(".claude/settings.local.json disableAllHooks", out)
        self.assertIn("Not read: organization", out)

    def test_a_refused_folder_is_listed_with_its_reason_not_graded(self):
        good = self.project_named("good", {})
        (good / "pkg").mkdir()
        (good / ".git").mkdir()
        broken = self.project_named("broken2", {"env": {"A": None}})
        code, out, _ = self.run_fleet([good, good / "pkg", broken, self.home])
        self.assertEqual(code, 2)
        self.assertIn("Refused, not graded", out)
        for reason in ("inside a repository", "wrong value type", "home folder", "(1 harness)"):
            self.assertIn(reason, out)

    def test_project_values_and_odd_folder_names_do_not_reach_the_fleet_output(self):
        marker = "MARKER-pw-hunter2@host.example"
        loud = self.project_named(
            "odd\x1b[2Jname", {"permissions": {"deny": [f"Bash(curl {marker})"]}}, {"model": marker}
        )
        broken = self.project_named("broken", {"env": {"A": [marker]}})
        for extra in ((), ("--format", "json")):
            code, out, _ = self.run_fleet([loud, broken], *extra)
            self.assertEqual(code, 2)
            self.assertNotIn("MARKER", out)
            self.assertNotIn("\x1b", out)

    def test_an_unknown_user_in_a_path_is_listed_as_refused_and_the_rest_is_graded(self):
        good = self.project_named("good", {})
        code, out, _ = self.run_fleet(["~no-such-user-x/y", good])
        self.assertEqual(code, 2)
        self.assertIn("Refused, not graded", out)
        self.assertIn("(1 harness)", out)

    def test_the_weakening_column_names_every_removed_file_and_key(self):
        both = self.project_named("both", {"disableAllHooks": True}, {"disableAllHooks": True})
        _, out, _ = self.run_fleet([both])
        self.assertIn(".claude/settings.json disableAllHooks", out)
        self.assertIn(".claude/settings.local.json disableAllHooks", out)

    def test_a_home_with_only_the_local_file_grades_no_project(self):
        good = self.project_named("good", {})
        (self.claude / "settings.json").rename(self.claude / "settings.local.json")
        code, out, _ = self.run_fleet([good])
        self.assertEqual(code, 2)
        self.assertIn("(0 harnesses)", out)
        self.assertIn("No settings.json found", out)
        self.assertIn("settings.local.json was not counted", out)

    def test_a_missing_project_is_an_error_not_a_free_grade(self):
        code, out, _ = self.run_fleet([self.home / "missing"])
        self.assertEqual(code, 2)
        self.assertNotIn("Not read:", out)
        self.assertIn("no such file", out.lower())

    def test_without_the_option_the_fleet_output_has_no_effective_parts(self):
        code, out, _ = run_cli(["fleet", str(STRONG), "--format", "json"])
        data = json.loads(out)
        self.assertEqual(code, 0)
        self.assertNotIn("effective", data)
        self.assertNotIn("weakened_by", data["harnesses"][0])

    def test_option_checks(self):
        for argv in (
            ["fleet", str(STRONG), "--home", str(self.claude)],
            ["fleet", str(STRONG), "--effective", "--type", "codex"],
        ):
            self.assertEqual(run_cli(argv)[0], 2)


if __name__ == "__main__":
    unittest.main()
