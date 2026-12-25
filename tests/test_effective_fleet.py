"""``fleet --effective``: worst first with file and key; refused folders listed, not graded."""

import contextlib
import io
import json
import shutil
import unittest

from harness_scorecard.cli import main
from tests.test_effective import STRONG, Sandbox


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class FleetEffective(Sandbox):
    def setUp(self):
        super().setUp()
        shutil.copytree(STRONG, self.claude, dirs_exist_ok=True)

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
        broken = self.project_named("broken", "{nope")
        code, out, _ = self.run_fleet([good, good / "pkg", broken, self.home])
        self.assertEqual(code, 2)
        self.assertIn("Refused, not graded", out)
        self.assertIn("inside a repository", out)
        self.assertIn("JSON root must be an object", out)
        self.assertIn("home folder", out)
        self.assertIn("(1 harness)", out)
        _, as_json, _ = self.run_fleet([good, good / "pkg"], "--format", "json")
        self.assertEqual(len(json.loads(as_json)["errors"]), 1)

    def test_a_folder_with_no_settings_is_an_error_not_a_free_a(self):
        empty = self.home / "empty"
        empty.mkdir()
        (self.claude / "settings.json").unlink()
        code, out, _ = self.run_fleet([empty])
        self.assertEqual(code, 2)
        self.assertIn("No Claude Code settings", out)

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
