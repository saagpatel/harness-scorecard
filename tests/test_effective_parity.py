"""For a user-only setup, the existing loader and ``load_effective`` must agree.

Same ``HarnessConfig`` fields and grade over the fixtures and a table of accepted forms. Kept
differences are listed in the pull request text.
"""

import json
import shutil
import unittest

from harness_scorecard.checks import ALL_CHECKS
from harness_scorecard.discovery import load_harness
from harness_scorecard.effective import load_effective
from harness_scorecard.policy import EMPTY_POLICY
from harness_scorecard.scoring import score_harness
from tests.test_effective import STRONG, Sandbox

ROOT = STRONG.parent.parent.parent
HOOK = {"type": "command", "command": "guard.sh"}
FORMS = {
    "empty": {},
    "hooks off by hooksEnabled": {"hooksEnabled": False, "hooks": {"Stop": [{"hooks": [HOOK]}]}},
    "hooks off by switch": {"disableAllHooks": True, "hooks": {"Stop": [{"hooks": [HOOK]}]}},
    "hard_deny string": {"autoMode": {"hard_deny": "Bash(rm *)\n  WebFetch  \n"}},
    "scalar env": {"env": {"MAX_MCP_OUTPUT_TOKENS": 25000, "DISABLE_TELEMETRY": True, "X": "1"}},
    "async hooks": {
        "hooks": {
            "PreToolUse": [{"matcher": "Bash", "hooks": [{**HOOK, "async": True}, HOOK]}],
            "PostToolUse": [{"hooks": [{**HOOK, "async": True}]}],
        }
    },
    "group without hooks or matcher": {"hooks": {"Stop": [{}, {"hooks": [HOOK]}]}},
    "modes": {"permissions": {"defaultMode": "manual", "deny": ["Read(.env)"], "allow": ["Bash"]}},
    "worktree true": {"worktree": True},
    "worktree object": {"worktree": {"baseRef": "head"}},
    "skill keys": {"skillListingBudgetFraction": 0.5, "maxSkillDescriptionChars": 400},
}
FIELDS = ("default_mode", "env", "hard_deny", "rule_files", "agent_files", "skill_dirs")


def _once(items):
    return list(dict.fromkeys(items))


class Parity(Sandbox):
    def compare(self, name):
        old = load_harness(self.claude)
        new = load_effective(self.project, home=self.claude).config
        for field in FIELDS:
            self.assertEqual(getattr(new, field), getattr(old, field), f"{name}: {field}")
        self.assertEqual(new.has_claude_md, old.has_claude_md, name)
        self.assertEqual(new.deny, _once(old.deny), name)
        self.assertEqual(new.allow, _once(old.allow), name)
        self.assertEqual(
            new.hooks, [h for i, h in enumerate(old.hooks) if h not in old.hooks[:i]], name
        )
        grades = [score_harness(c, ALL_CHECKS, EMPTY_POLICY) for c in (old, new)]
        self.assertEqual(
            [(g.grade, g.overall_score) for g in grades[:1]],
            [(g.grade, g.overall_score) for g in grades[1:]],
            name,
        )

    def test_fixtures(self):
        for fixture in (
            STRONG,
            STRONG.parent / "weak_harness",
            ROOT / "examples" / "sample-harness",
        ):
            with self.subTest(fixture=fixture.name):
                shutil.copytree(fixture, self.claude, dirs_exist_ok=True)
                self.compare(fixture.name)
                shutil.rmtree(self.claude)

    def test_forms(self):
        for name, data in FORMS.items():
            with self.subTest(form=name):
                (self.claude / "settings.json").write_text(json.dumps(data), encoding="utf-8")
                self.compare(name)


if __name__ == "__main__":
    unittest.main()
