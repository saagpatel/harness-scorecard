"""Each documented settings rule, as a small stack with its expected effective result.

Written before the loader. Rules and links live in ``effective_samples.py``.
"""

import tempfile
import unittest
from pathlib import Path

from effective_samples import SAMPLES, SAMPLES_BY_NAME, build_sample

from harness_scorecard.checks import ALL_CHECKS
from harness_scorecard.effective import load_effective
from harness_scorecard.models import Grade
from harness_scorecard.scoring import score_harness

SHARED = ".claude/settings.json"
LOCAL = ".claude/settings.local.json"


def _load(name: str):
    tmp = tempfile.TemporaryDirectory()
    project, home = build_sample(SAMPLES_BY_NAME[name], Path(tmp.name))
    return tmp, load_effective(project, home=home)


class TestEffectiveSamples(unittest.TestCase):
    def test_every_sample_names_a_rule_and_a_link(self) -> None:
        self.assertGreaterEqual(len(SAMPLES), 12)
        for sample in SAMPLES:
            self.assertTrue(sample.rule)
            self.assertTrue(sample.link.startswith("https://code.claude.com/docs/en/"))

    def test_deny_lists_merge(self) -> None:
        tmp, eff = _load("deny-lists-merge")
        with tmp:
            self.assertEqual(
                sorted(eff.config.deny),
                sorted(["Read(~/.ssh/**)", "Bash(wget *)", "Read(**/.env*)"]),
            )
            self.assertEqual(eff.origin("deny", "Bash(wget *)")[0].scope, "shared")
            self.assertEqual(eff.origin("deny", "Read(**/.env*)")[0].file, LOCAL)

    def test_local_beats_shared(self) -> None:
        tmp, eff = _load("local-beats-shared")
        with tmp:
            self.assertEqual(eff.config.default_mode, "acceptEdits")
            origin = eff.origin("default_mode")[0]
            self.assertEqual((origin.scope, origin.key), ("local", "permissions.defaultMode"))

    def test_shared_beats_user(self) -> None:
        tmp, eff = _load("shared-beats-user")
        with tmp:
            self.assertEqual(eff.config.default_mode, "plan")
            self.assertEqual(eff.origin("default_mode")[0].scope, "shared")

    def test_project_bypass_ignored(self) -> None:
        tmp, eff = _load("project-bypass-ignored")
        with tmp:
            self.assertEqual(eff.config.default_mode, "acceptEdits")
            self.assertFalse(eff.config.is_bypass)
            self.assertEqual(eff.ignored[0].file, SHARED)
            self.assertEqual(eff.ignored[0].key, "permissions.defaultMode")
            self.assertEqual(score_harness(eff.config, ALL_CHECKS).grade, Grade.A)

    def test_project_auto_ignored(self) -> None:
        tmp, eff = _load("project-auto-ignored")
        with tmp:
            self.assertEqual(eff.config.default_mode, "acceptEdits")
            self.assertEqual(eff.ignored[0].file, LOCAL)

    def test_hooks_join_and_keep_their_source(self) -> None:
        tmp, eff = _load("hooks-join")
        with tmp:
            commands = [hook.command for hook in eff.config.hooks]
            self.assertEqual(commands, ["echo user", "echo project", "echo local"])
            self.assertEqual(
                [o.scope for group in eff.hook_origins for o in group], ["user", "shared", "local"]
            )

    def test_project_line_turning_hooks_off_gives_f_and_is_named(self) -> None:
        tmp, eff = _load("hooks-off-by-project")
        with tmp:
            self.assertEqual(eff.config.hooks, [])
            card = score_harness(eff.config, ALL_CHECKS)
            self.assertEqual(card.grade, Grade.F)
            origin = eff.origin("hooks_disabled")[0]
            self.assertEqual((origin.file, origin.key), (SHARED, "disableAllHooks"))

    def test_mixed_on_and_off_is_not_resolved_and_counts_as_off(self) -> None:
        tmp, eff = _load("hooks-flag-conflict")
        with tmp:
            self.assertEqual(eff.config.hooks, [])
            self.assertTrue(any("disagreed" in note for note in eff.notes))
            self.assertEqual(eff.origin("hooks_disabled")[0].file, "<home>/settings.json")

    def test_strong_home_alone_is_an_a(self) -> None:
        tmp, eff = _load("home-alone")
        with tmp:
            self.assertEqual(score_harness(eff.config, ALL_CHECKS).grade, Grade.A)
            self.assertEqual([o.scope for o in eff.sources_read], ["user"])

    def test_names_what_it_did_not_read(self) -> None:
        tmp, eff = _load("home-alone")
        with tmp:
            for word in ("organization", "command-line", "plugins", "environment"):
                self.assertTrue(any(word in item for item in eff.not_read), word)

    def test_dropping_one_file_removes_only_its_values(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        with tmp:
            project, home = build_sample(SAMPLES_BY_NAME["deny-lists-merge"], Path(tmp.name))
            eff = load_effective(project, home=home, drop={(".claude/settings.json", "")})
            self.assertNotIn("Bash(wget *)", eff.config.deny)
            self.assertIn("Read(**/.env*)", eff.config.deny)

    def test_no_settings_anywhere_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "home").mkdir()
            (Path(tmp) / "repo").mkdir()
            with self.assertRaises(FileNotFoundError):
                load_effective(Path(tmp) / "repo", home=Path(tmp) / "home")

    def test_untrusted_allow_is_listed_and_never_raises_the_grade(self) -> None:
        tmp, eff = _load("untrusted-allow")
        with tmp:
            self.assertEqual([r.rule for r in eff.only_if_trusted], ["Bash(npm test)"])
            self.assertIn("Bash(curl *)", eff.config.deny)
            self.assertNotIn("Bash(npm test)", eff.config.allow)

    def test_subfolder_reads_the_root_local_file(self) -> None:
        tmp, eff = _load("subfolder-uses-root-local")
        with tmp:
            deny = set(eff.config.deny)
            self.assertIn("Bash(root-local)", deny)
            self.assertIn("Bash(sub-shared)", deny)
            self.assertNotIn("Bash(root-shared)", deny)

    def test_worktree_reads_the_main_checkout_local_file(self) -> None:
        tmp, eff = _load("worktree-uses-main-local")
        with tmp:
            deny = set(eff.config.deny)
            self.assertIn("Bash(main-local)", deny)
            self.assertIn("Bash(wt-shared)", deny)


if __name__ == "__main__":
    unittest.main()
