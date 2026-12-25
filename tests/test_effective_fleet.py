"""``fleet --effective``: projects ranked worst first, each with its weakening file and key."""

import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from harness_scorecard.cli import main
from tests.effective_samples import STRONG_HOME


def run_cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


def _project(root: Path, name: str, shared: dict | None = None, local: dict | None = None) -> Path:
    project = root / name
    (project / ".claude").mkdir(parents=True)
    for filename, content in (("settings.json", shared), ("settings.local.json", local)):
        if content is not None:
            (project / ".claude" / filename).write_text(json.dumps(content), encoding="utf-8")
    return project


class TestFleetEffective(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.home = root / "home"
        shutil.copytree(STRONG_HOME, self.home)
        # Listed best first on purpose, so a correct result has to reorder them.
        self.good = _project(root, "good", {"permissions": {"deny": ["Bash(curl *)"]}})
        self.local_off = _project(root, "local-off", {}, {"disableAllHooks": True})
        self.shared_off = _project(root, "shared-off", {"disableAllHooks": True})

    def _run(self, *extra: str) -> tuple[int, str]:
        paths = [str(self.good), str(self.local_off), str(self.shared_off)]
        code, out, _ = run_cli(["fleet", *paths, "--effective", "--home", str(self.home), *extra])
        return code, out

    def test_three_projects_sort_worst_first_with_file_and_key(self) -> None:
        code, out = self._run("--format", "json")
        harnesses = json.loads(out)["harnesses"]
        grades = [h["grade"] for h in harnesses]
        self.assertEqual(code, 1)
        self.assertEqual(grades, sorted(grades, reverse=True))
        self.assertEqual(harnesses[-1]["grade"], "A")
        self.assertIsNone(harnesses[-1]["weakened_by"])
        by_file = {h["weakened_by"]["file"] for h in harnesses[:-1]}
        self.assertEqual(by_file, {".claude/settings.json", ".claude/settings.local.json"})
        for harness in harnesses[:-1]:
            self.assertEqual(harness["weakened_by"]["key"], "disableAllHooks")

    def test_console_ranks_and_names_what_was_not_read(self) -> None:
        _, out = self._run()
        self.assertLess(out.index("shared-off"), out.index("good"))
        self.assertLess(out.index("local-off"), out.index("good"))
        self.assertIn("settings.local.json disableAllHooks", out)
        self.assertIn("Not read: organization", out)

    def test_without_the_option_the_fleet_output_has_no_effective_parts(self) -> None:
        code, out, _ = run_cli(["fleet", str(STRONG_HOME), "--format", "json"])
        data = json.loads(out)
        self.assertEqual(code, 0)
        self.assertNotIn("effective", data)
        self.assertNotIn("weakened_by", data["harnesses"][0])

    def test_a_missing_project_folder_is_an_error_not_a_free_a(self) -> None:
        code, out, _ = run_cli(
            ["fleet", "/nonexistent-project-folder", "--effective", "--home", str(self.home)]
        )
        self.assertEqual(code, 2)
        self.assertIn("Project folder not found", out)

    def test_home_needs_effective(self) -> None:
        code, _, err = run_cli(["fleet", str(STRONG_HOME), "--home", str(self.home)])
        self.assertEqual(code, 2)
        self.assertIn("--home", err)


if __name__ == "__main__":
    unittest.main()
