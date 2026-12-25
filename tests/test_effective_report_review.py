"""Report side of the review round: one entry per file for a hook named in several files."""

import json
import tempfile
import unittest
from pathlib import Path

from harness_scorecard.effective_render import weakening_line
from harness_scorecard.effective_report import grade_effective

HOOK = {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "echo same"}]}]}}


class TestReportReview(unittest.TestCase):
    def test_duplicate_hook_is_listed_once_per_file(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            (tmp / "home").mkdir()
            (tmp / "repo" / ".claude").mkdir(parents=True)
            (tmp / "home" / "settings.json").write_text(json.dumps(HOOK), encoding="utf-8")
            (tmp / "repo" / ".claude" / "settings.json").write_text(
                json.dumps(HOOK), encoding="utf-8"
            )
            card = grade_effective(tmp / "repo", tmp / "home")
        hooks = [e for e in card.effective.entries if e.kind == "hook"]
        self.assertEqual([e.file for e in hooks], ["<home>/settings.json", ".claude/settings.json"])

    def test_the_empty_weakening_line_does_not_claim_the_setup_is_fine(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            (tmp / "home").mkdir()
            (tmp / "repo" / ".claude").mkdir(parents=True)
            (tmp / "home" / "settings.json").write_text("{}", encoding="utf-8")
            card = grade_effective(tmp / "repo", tmp / "home")
        line = weakening_line(card.effective)
        self.assertIn("no single source found", line)
        self.assertNotIn("weakens", line)


if __name__ == "__main__":
    unittest.main()
