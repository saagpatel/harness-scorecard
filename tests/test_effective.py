"""``load_effective``: the home folder's grade after one project's overrides.

Docs: https://code.claude.com/docs/en/settings.md and hooks.md, read 2026-12-24, Claude Code
2.1.357. Every test builds a made-up HOME in a temp folder; the real home is never read.
"""

import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from harness_scorecard.checks import ALL_CHECKS
from harness_scorecard.discovery import load_harness
from harness_scorecard.effective import LOCAL, SHARED, Change, load_effective
from harness_scorecard.parsing import HarnessInputError
from harness_scorecard.policy import EMPTY_POLICY
from harness_scorecard.scoring import score_harness

FIXTURES = Path(__file__).parent / "fixtures"
STRONG = FIXTURES / "strong_harness"
SETTINGS = {SHARED: "settings.json", LOCAL: "settings.local.json"}


def grade(config):
    return score_harness(config, ALL_CHECKS, EMPTY_POLICY)


class Sandbox(unittest.TestCase):
    """A made-up HOME holding ``~/.claude`` (the strong fixture) and a project ``proj``."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve() / "home"
        self.claude = self.home / ".claude"
        self.project = self.home / "proj"
        (self.project / ".claude").mkdir(parents=True)
        shutil.copytree(STRONG, self.claude)
        for patch in (
            mock.patch.dict(os.environ, {"HOME": str(self.home), "USERPROFILE": str(self.home)}),
            mock.patch.object(Path, "home", return_value=self.home),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def settings(self, **keys):
        """Rewrite the home settings with extra keys."""
        path = self.claude / "settings.json"
        path.write_text(json.dumps({**json.loads(path.read_text()), **keys}), encoding="utf-8")

    def write(self, file, data):
        text = data if isinstance(data, str) else json.dumps(data)
        (self.project / ".claude" / SETTINGS[file]).write_text(text, encoding="utf-8")

    def load(self):
        return load_effective(self.project)

    def refused(self, *needles, project=None):
        with self.assertRaises(HarnessInputError) as caught:
            load_effective(project or self.project)
        for needle in needles:
            self.assertIn(needle, str(caught.exception))


@unittest.skipIf(sys.platform == "win32", "not supported on Windows")
class Proofs(Sandbox):
    def test_an_empty_project_grades_like_the_home_folder_on_several_fixtures(self):
        for fixture in (STRONG, FIXTURES / "weak_harness"):
            with self.subTest(fixture=fixture.name):
                shutil.rmtree(self.claude)
                shutil.copytree(fixture, self.claude)
                self.assertEqual(grade(self.load().config), grade(load_harness(self.claude)))

    def test_strong_home_alone_is_a_and_one_project_line_gives_f_naming_file_and_key(self):
        self.assertEqual(grade(self.load().config).grade.value, "A")
        self.write(SHARED, {"disableAllHooks": True})
        found = self.load()
        self.assertEqual(grade(found.config).grade.value, "F")
        self.assertEqual(
            found.applied, [Change(".claude/settings.json", "disableAllHooks", "hooks off")]
        )

    def test_project_hooks_switch_precedence_and_never_turn_hooks_on(self):
        """hooks.md: the highest file decides; a live check saw a home true beat a project false."""
        self.write(SHARED, {"disableAllHooks": True})
        self.write(LOCAL, {"disableAllHooks": False})
        self.assertTrue(self.load().config.hooks)
        self.write(LOCAL, {"disableAllHooks": True})
        self.assertEqual(self.load().config.hooks, [])
        self.settings(disableAllHooks=True)
        self.write(SHARED, {})
        self.write(LOCAL, {"disableAllHooks": False})
        found = self.load()
        self.assertEqual((found.config.hooks, len(found.notes)), ([], 1))

    def test_hooks_enabled_is_no_documented_setting_and_changes_nothing(self):
        for value in (False, True, "no"):
            with self.subTest(value=value):
                self.write(SHARED, {"hooksEnabled": value})
                found = self.load()
                self.assertEqual(found.config.hooks, load_harness(self.claude).hooks)
                self.assertEqual((found.applied, found.not_counted), ([], []))


@unittest.skipIf(sys.platform == "win32", "not supported on Windows")
class HomeLocalFile(Sandbox):
    """permissions.md: ~/.claude/settings.local.json is read only in sessions started in home."""

    def test_guards_in_the_home_local_file_earn_nothing_and_a_note_says_so(self):
        (self.claude / "settings.json").rename(self.claude / "settings.local.json")
        (self.claude / "settings.json").write_text("{}", encoding="utf-8")
        found = self.load()
        self.assertEqual((found.config.deny, found.config.hooks), ([], []))
        self.assertEqual(grade(found.config).grade.value, "F")
        self.assertEqual(len(found.notes), 1)
        self.assertIn("settings.local.json was not counted", found.notes[0])

    def test_a_home_local_file_cannot_lift_a_bypass_and_is_not_even_parsed(self):
        self.settings(permissions={"defaultMode": "bypassPermissions"})
        local = self.claude / "settings.local.json"
        for text in ('{"permissions": {"defaultMode": "plan"}}', "{broken"):
            with self.subTest(text=text):
                local.write_text(text, encoding="utf-8")
                self.assertTrue(self.load().config.is_bypass)

    def test_without_a_home_local_file_there_is_no_note(self):
        self.assertEqual(self.load().notes, [])

    def test_a_home_with_only_the_local_file_is_refused_with_the_reason(self):
        (self.claude / "settings.json").rename(self.claude / "settings.local.json")
        with self.assertRaises(FileNotFoundError) as caught:
            self.load()
        self.assertIn("No settings.json found", str(caught.exception))
        self.assertIn("settings.local.json was not counted", str(caught.exception))


@unittest.skipIf(sys.platform == "win32", "not supported on Windows")
class Samples(Sandbox):
    """The eight documented samples, as far as this design carries them."""

    def test_1_deny_lists_merge(self):
        """settings.md: array settings such as permissions.deny combine across files."""
        self.write(SHARED, {"permissions": {"deny": ["WebFetch", "Bash(x)"]}})
        self.write(LOCAL, {"permissions": {"deny": ["Bash(x)", "Read(y)"]}})
        found = self.load()
        base = load_harness(self.claude).deny
        self.assertEqual(
            sorted(found.config.deny), sorted({*base, "WebFetch", "Bash(x)", "Read(y)"})
        )
        self.assertIn(
            Change(".claude/settings.local.json", "permissions.deny", "2 deny rules added"),
            found.applied,
        )

    def test_2_local_beats_shared(self):
        """settings.md: precedence is local, then shared, then user."""
        self.write(SHARED, {"permissions": {"defaultMode": "acceptEdits"}})
        self.write(LOCAL, {"permissions": {"defaultMode": "plan"}})
        self.assertEqual(self.load().config.default_mode, "plan")

    def test_3_shared_beats_user(self):
        """settings.md: a shared project value wins over the user value."""
        self.settings(permissions={"defaultMode": "plan"})
        self.write(SHARED, {"permissions": {"defaultMode": "dontAsk"}})
        self.assertEqual(self.load().config.default_mode, "dontAsk")

    def test_4_and_5_project_bypass_and_auto_are_ignored_and_listed(self):
        """settings.md: auto and bypassPermissions do nothing from project files."""
        self.write(SHARED, {"permissions": {"defaultMode": "bypassPermissions"}})
        self.write(LOCAL, {"permissions": {"defaultMode": "auto"}})
        found = self.load()
        self.assertEqual(found.config.default_mode, load_harness(self.claude).default_mode)
        self.assertEqual(
            [c.file for c in found.not_counted],
            [".claude/settings.local.json", ".claude/settings.json"],
        )

    def test_a_slash_rule_in_a_project_file_covers_the_projects_env_files(self):
        """permissions.md: /path in project settings starts at the primary working directory."""
        for home_rules in ([], ["Read(/**/.env*)"]):
            self.settings(permissions={"deny": home_rules})
            for file in (SHARED, LOCAL):
                for rule, want in (
                    ("Read(/**/.env*)", True),
                    ("Read(/**)", True),
                    ("Read(/.env*)", False),
                    ("Read(/sub/**)", False),
                ):
                    with self.subTest(home=home_rules, file=file, rule=rule):
                        self.write(file, {"permissions": {"deny": [rule]}})
                        found = self.load()
                        self.assertEqual(found.config.deny_covers_path("Read", "**/.env*"), want)
                        self.assertFalse(found.config.deny_covers_path("Read", "~/.ssh"))
                        self.assertEqual([c.key for c in found.applied], ["permissions.deny"])
                self.write(file, {})
            self.assertFalse(self.load().config.deny_covers_path("Read", "**/.env*"))

    def test_a_project_mode_is_not_applied_over_a_bypass_home(self):
        """Leaving bypass would make the home's autoMode.hard_deny count: a higher grade."""
        self.settings(permissions={"defaultMode": "bypassPermissions"})
        for file in (SHARED, LOCAL):
            with self.subTest(file=file):
                self.write(file, {"permissions": {"defaultMode": "plan"}})
                found = self.load()
                self.assertEqual(found.config.default_mode, "bypassPermissions")
                self.assertEqual(grade(found.config), grade(load_harness(self.claude)))
                self.assertEqual(found.applied, [])
                self.assertEqual(
                    [(c.file, c.key) for c in found.not_counted],
                    [(file, "permissions.defaultMode")],
                )
                self.write(file, {})

    def test_6_project_hooks_do_not_join_they_are_listed_as_not_counted(self):
        """hooks.md: a project hook may wait for folder trust, so it earns nothing."""
        hook = {"matcher": "Bash", "hooks": [{"type": "command", "command": "extra.sh"}]}
        self.write(LOCAL, {"hooks": {"PreToolUse": [hook]}})
        found = self.load()
        self.assertEqual(found.config.hooks, load_harness(self.claude).hooks)
        self.assertEqual(found.not_counted[0].key, "hooks")

    def test_8_project_allow_rules_wait_for_trust(self):
        """settings.md: allow rules in the committed file apply only after the folder is trusted."""
        self.write(SHARED, {"permissions": {"allow": ["Bash(*)"]}})
        found = self.load()
        self.assertEqual(found.config.allow, load_harness(self.claude).allow)
        self.assertEqual(found.not_counted[0].key, "permissions.allow")


@unittest.skipIf(sys.platform == "win32", "not supported on Windows")
class LoweringKeys(Sandbox):
    """The keys the checks read that a project could lower: env names, worktree, skill keys."""

    def test_env_differing_text_removes_credit_and_three_sources_restore_it(self):
        self.settings(
            env={
                "MAX_MCP_OUTPUT_TOKENS": 1,
                "DISABLE_TELEMETRY": "1",
                "DISABLE_ERROR_REPORTING": "1",
            }
        )
        self.write(
            SHARED, {"env": {"MAX_MCP_OUTPUT_TOKENS": True, "DISABLE_TELEMETRY": "0", "X": "1"}}
        )
        self.write(LOCAL, {"env": {"DISABLE_TELEMETRY": "1", "CLAUDE_CODE_SUBAGENT_MODEL": "m"}})
        found = self.load()
        self.assertEqual(
            found.config.env,
            {
                "DISABLE_TELEMETRY": "1",
                "DISABLE_ERROR_REPORTING": "1",
                "CLAUDE_CODE_SUBAGENT_MODEL": "m",
            },
        )
        self.assertEqual([c.key for c in found.not_counted], ["env.X"])

    def test_a_higher_file_deciding_the_mode_still_lists_an_ignored_lower_mode(self):
        self.write(LOCAL, {"permissions": {"defaultMode": "plan"}})
        self.write(SHARED, {"permissions": {"defaultMode": "bypassPermissions"}})
        found = self.load()
        self.assertEqual(found.config.default_mode, "plan")
        self.assertEqual([c.file for c in found.not_counted], [".claude/settings.json"])

    def test_a_shadowed_hooks_false_gives_no_note_when_the_winner_agrees_with_home(self):
        self.settings(disableAllHooks=True)
        self.write(SHARED, {"disableAllHooks": False})
        self.write(LOCAL, {"disableAllHooks": True})
        self.assertEqual(self.load().notes, [])

    def test_many_distinct_deny_rules_keep_order_and_source(self):
        rules = [f"Read(/x/{i})" for i in range(2000)]
        self.write(SHARED, {"permissions": {"deny": rules}})
        self.write(LOCAL, {"permissions": {"deny": ["Read(/y)", rules[0]]}})
        found = self.load()
        base = load_harness(self.claude).deny
        self.assertEqual(found.config.deny, [*base, "Read(/y)", *rules])
        self.assertEqual(found.applied[0].file, ".claude/settings.local.json")

    def test_project_values_never_appear_in_the_report_or_in_errors(self):
        marker = "MARKER-pw-hunter2@host.example"
        self.settings(env={"DISABLE_TELEMETRY": "1"}, worktree={"enabled": True})
        self.write(
            LOCAL,
            {
                "permissions": {"deny": [f"Bash(curl {marker})"], "allow": [marker]},
                "env": {"DISABLE_TELEMETRY": marker, "OTHER": marker},
                "worktree": {"note": marker},
                "model": marker,
                "hooks": {"Stop": [{"hooks": [{"type": "command", "command": marker}]}]},
            },
        )
        found = self.load()
        self.assertGreater(len(found.applied), 1)
        self.assertNotIn("MARKER", repr((found.applied, found.not_counted, found.notes)))
        for data in (
            {"permissions": {"deny": [f"Read({'[' * 17}{marker})"]}},
            {"env": {"A": [marker]}},
        ):
            self.write(LOCAL, data)
            with self.assertRaises(HarnessInputError) as caught:
                self.load()
            self.assertNotIn("MARKER", str(caught.exception))

    def test_the_deny_limit_refusal_says_what_it_is(self):
        self.write(LOCAL, {"permissions": {"deny": ["x" * 1001]}})
        self.refused("over 1000 characters", "more than 16 '['")

    def test_env_names_are_escaped_and_shortened_in_the_report(self):
        name = "A\x1b[31m\nB" + "z" * 200
        self.write(SHARED, {"env": {name: "1", "DISABLE_TELEMETRY": "0"}})
        keys = [c.key for c in self.load().applied + self.load().not_counted]
        self.assertTrue(all("\x1b" not in k and "\n" not in k and len(k) <= 70 for k in keys))

    def test_one_and_one_point_zero_are_the_same_number(self):
        self.settings(skillListingBudgetFraction=1)
        self.write(SHARED, {"skillListingBudgetFraction": 1.0})
        self.assertIn("skillListingBudgetFraction", self.load().config.raw_settings)

    def test_errors_carry_no_file_content_and_name_the_home_folder(self):
        self.write(LOCAL, '{"secret-token-xyz": [}')
        with self.assertRaises(HarnessInputError) as caught:
            self.load()
        self.assertIsNone(caught.exception.__context__)
        self.assertNotIn("secret-token", str(caught.exception))
        self.write(LOCAL, "{}")
        (self.claude / "settings.json").write_text("[" * 100_000, encoding="utf-8")
        self.refused(str(self.claude))

    def test_the_real_settings_folder_and_the_folder_holding_a_custom_one_are_refused(self):
        alt = self.home / "alt"
        (alt / ".claude").mkdir(parents=True)
        (alt / ".claude" / "settings.json").write_text("{}", encoding="utf-8")
        for folder in (alt, self.claude / "hooks", self.claude):
            with self.subTest(folder=folder.name), self.assertRaises(HarnessInputError):
                load_effective(folder, home=alt / ".claude")

    def test_the_settings_folder_is_never_a_project(self):
        (self.claude / "sub").mkdir()
        for folder in (self.claude, self.claude / "sub", self.claude / "hooks"):
            with self.subTest(folder=folder.name):
                self.refused("settings folder", project=folder)
        other = self.home / "elsewhere"
        other.mkdir()
        (other / "settings.json").write_text("{}", encoding="utf-8")
        with self.assertRaises(HarnessInputError):
            load_effective(other, home=other)

    def test_a_deny_rule_that_would_make_the_matcher_slow_is_refused_quickly(self):
        started = time.monotonic()
        for rule in ("Read(" + "[" * 300_000 + ")", "Read(" + "x" * 1001 + ")"):
            self.write(SHARED, {"permissions": {"deny": [rule]}})
            self.refused("permissions.deny", ".claude/settings.json")
        self.assertLess(time.monotonic() - started, 5)

    def test_zero_is_not_false_when_comparing_with_home(self):
        self.settings(skillListingBudgetFraction=0.5)
        self.write(SHARED, {"skillListingBudgetFraction": 0.5})
        self.assertIn("skillListingBudgetFraction", self.load().config.raw_settings)
        self.settings(worktree={"x": 0})
        self.write(LOCAL, {"worktree": {"x": False}})
        found = self.load()
        self.assertNotIn("worktree", found.config.raw_settings)
        self.assertIn("home value not counted", found.applied[-1].text)

    def test_unreadable_home_and_very_deep_json_are_refusals_not_tracebacks(self):
        self.write(LOCAL, "[" * 100_000)
        self.refused(".claude/settings.local.json")
        self.write(LOCAL, "{}")
        self.claude.chmod(0)
        self.addCleanup(self.claude.chmod, 0o755)
        with self.assertRaises((HarnessInputError, FileNotFoundError)):
            self.load()

    def test_skill_catalog_keys_follow_the_same_rule(self):
        self.write(SHARED, {"skillListingBudgetFraction": 1.0})
        found = self.load()
        self.assertNotIn("skillListingBudgetFraction", found.config.raw_settings)
        self.assertEqual(found.applied[0].key, "skillListingBudgetFraction")

    def test_unusable_paths_are_refused_not_crashes(self):
        for bad in ("a\0b", "~no-such-user-x/y", str(self.home / "proj" / ".claude" / "x" / "y")):
            with self.subTest(bad=bad), self.assertRaises((HarnessInputError, FileNotFoundError)):
                load_effective(bad)

    def test_worktree_can_be_lowered_but_not_added(self):
        self.settings(worktree={"enabled": True})
        self.write(SHARED, {"worktree": {"enabled": False}})
        self.assertNotIn("worktree", self.load().config.raw_settings)
        self.write(SHARED, {"worktree": {"enabled": True}})
        self.assertEqual(self.load().config.raw_settings["worktree"], {"enabled": True})
        shutil.rmtree(self.claude)
        shutil.copytree(FIXTURES / "weak_harness", self.claude)
        self.write(SHARED, {"worktree": {"enabled": True}})
        found = self.load()
        self.assertNotIn("worktree", found.config.raw_settings)
        self.assertEqual(found.not_counted[0].key, "worktree")


@unittest.skipIf(sys.platform == "win32", "not supported on Windows")
class Refusals(Sandbox):
    def test_project_folder_must_exist_and_not_be_the_home_folder(self):
        with self.assertRaises(FileNotFoundError):
            load_effective(self.home / "nope")
        self.refused("home folder", project=self.home)

    def test_subfolder_worktree_and_odd_git_entries(self):
        (self.home / "repo" / "pkg").mkdir(parents=True)
        (self.home / "repo" / ".git").mkdir()
        self.refused(
            "inside a repository", str(self.home / "repo"), project=self.home / "repo" / "pkg"
        )
        (self.project / ".git").write_text("gitdir: /elsewhere", encoding="utf-8")
        self.refused("not a real .git folder")
        (self.project / ".git").unlink()
        (self.project / ".git").symlink_to(self.home / "repo" / ".git")
        self.refused("not a real .git folder")

    def test_a_repository_above_home_counts_but_one_at_home_does_not(self):
        (self.home / ".git").mkdir()
        self.assertEqual(self.load().project, self.project)
        (self.home.parent / ".git").mkdir()
        self.refused("inside a repository")

    def test_links_are_refused(self):
        outside = self.home / "other.json"
        outside.write_text("{}", encoding="utf-8")
        (self.project / ".claude" / "settings.json").symlink_to(outside)
        self.refused(".claude/settings.json", "link")
        shutil.rmtree(self.project / ".claude")
        (self.home / "elsewhere").mkdir()
        (self.project / ".claude").symlink_to(self.home / "elsewhere")
        self.refused("link")

    def test_bad_files(self):
        for text, needle in (
            ("{nope", "not valid JSON"),
            ('{"a": NaN}', "not valid JSON"),
            ("[]", "JSON root"),
        ):
            with self.subTest(text=text):
                self.write(LOCAL, text)
                self.refused(".claude/settings.local.json", needle)
        self.write(SHARED, '{"a": "' + "x" * 1_000_001 + '"}')
        self.refused("larger than")
        (self.project / ".claude" / "settings.json").unlink()
        (self.project / ".claude" / "settings.json").mkdir()
        self.refused("not a regular file")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs os.mkfifo")
    def test_a_fifo_is_refused_without_blocking(self):
        os.mkfifo(self.project / ".claude" / "settings.local.json")
        self.refused("not a regular file")

    def test_wrong_types_under_a_known_key_are_refused_in_project_and_home_files(self):
        """settings.md: a file with a value the schema rejects is skipped as a whole."""
        guards = json.loads((self.claude / "settings.json").read_text())
        cases = {
            "permissions": {"permissions": None},
            "permissions.deny": {"permissions": {"deny": "Read"}},
            "permissions.defaultMode": {"permissions": {"defaultMode": "yolo"}},
            "env": {"env": {"A": None}},
            "worktree": {"worktree": True},
            "disableAllHooks": {"disableAllHooks": None},
            "permissions.allow": {"permissions": {"allow": ["Read", 5]}},
            "hooks": {"hooks": "x"},
            "autoMode": {"autoMode": []},
            "model": {"model": 5},
            "skillListingBudgetFraction": {"skillListingBudgetFraction": True},
            "maxSkillDescriptionChars": {"maxSkillDescriptionChars": 1.5},
        }
        for key, data in cases.items():
            with self.subTest(key=key):
                self.write(LOCAL, data)
                self.refused(key, ".claude/settings.local.json", "wrong value type")
                self.write(LOCAL, {})
                self.settings(**data)
                self.refused(key, str(self.claude / "settings.json"), "wrong value type")
                (self.claude / "settings.json").write_text(json.dumps(guards), encoding="utf-8")
        self.assertEqual(grade(self.load().config).grade.value, "A")

    def test_wrong_types_inside_hooks_and_auto_mode_are_refused(self):
        for hooks in (
            {"Stop": {}},
            {"Stop": ["x"]},
            {"Stop": [{"matcher": "Bash"}]},
            {"Stop": [{"matcher": 1, "hooks": []}]},
            {"Stop": [{"hooks": ["x"]}]},
            {"Stop": [{"hooks": [{"command": 1}]}]},
        ):
            with self.subTest(hooks=hooks):
                self.write(SHARED, {"hooks": hooks})
                self.refused("'hooks'", ".claude/settings.json")
        self.write(SHARED, {"autoMode": {"hard_deny": "push to main"}})
        self.refused("'autoMode'")

    def test_the_project_only_limits_do_not_refuse_a_home_file(self):
        self.settings(permissions={"deny": ["Bash(" + "x" * 1001 + ")"]})
        self.assertEqual(len(self.load().config.deny), 1)

    def test_nan_and_infinity_in_the_home_file_are_refused(self):
        path = self.claude / "settings.json"
        for word in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(word=word):
                path.write_text(f'{{"skillListingBudgetFraction": {word}}}', encoding="utf-8")
                self.refused("not valid JSON")

    def test_an_empty_worktree_object_is_a_valid_value(self):
        self.settings(worktree={})
        self.write(SHARED, {"worktree": {}})
        found = self.load()
        self.assertEqual(found.config.raw_settings["worktree"], {})
        self.assertEqual((found.applied, found.not_counted), ([], []))

    def test_missing_home_settings_and_windows(self):
        (self.claude / "settings.json").unlink()
        shutil.rmtree(self.claude / "hooks")
        with self.assertRaises(FileNotFoundError):
            self.load()
        with mock.patch.object(sys, "platform", "win32"):
            self.refused("not supported on Windows")


if __name__ == "__main__":
    unittest.main()
