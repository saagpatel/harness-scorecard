"""Tests for the effective settings loader: samples tied to documented rules, and every refusal.

Docs: https://code.claude.com/docs/en/settings.md and hooks.md, read 2026-12-24, Claude Code
2.1.357. Every test builds a made-up HOME in a temp folder; the real home is never read.
"""

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import ClassVar
from unittest import mock

from harness_scorecard.checks import ALL_CHECKS
from harness_scorecard.checks.recovery import _worktree_isolated
from harness_scorecard.effective import LOCAL, SHARED, USER, Origin, load_effective
from harness_scorecard.parsing import HarnessInputError
from harness_scorecard.policy import EMPTY_POLICY
from harness_scorecard.scoring import score_harness

STRONG = Path(__file__).parent / "fixtures" / "strong_harness"
VERSION = "Claude Code 2.1.357"


class Sandbox(unittest.TestCase):
    """A made-up HOME with ``~/.claude`` and a project folder ``proj`` inside it."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve() / "home"
        self.claude = self.home / ".claude"
        self.project = self.home / "proj"
        (self.project / ".claude").mkdir(parents=True)
        self.claude.mkdir()
        for patch in (
            mock.patch.dict(os.environ, {"HOME": str(self.home), "USERPROFILE": str(self.home)}),
            mock.patch.object(Path, "home", return_value=self.home),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def write(self, source, data):
        path = {
            USER: self.claude / "settings.json",
            SHARED: self.project / ".claude" / "settings.json",
            LOCAL: self.project / ".claude" / "settings.local.json",
        }[source]
        path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
        return path

    def load(self, **kwargs):
        return load_effective(self.project, **kwargs)

    def refused(self, *needles, project=None):
        with self.assertRaises(HarnessInputError) as caught:
            load_effective(project or self.project)
        for needle in needles:
            self.assertIn(needle, str(caught.exception))


class DocumentedSamples(Sandbox):
    """Eight samples. Each names the docs rule it checks (settings.md unless noted)."""

    def test_1_deny_lists_merge(self):
        """settings.md: array settings such as permissions.deny combine across files."""
        self.write(USER, {"permissions": {"deny": ["Read(.env)"]}})
        self.write(SHARED, {"permissions": {"deny": ["Bash(rm:*)"]}})
        self.write(LOCAL, {"permissions": {"deny": ["Bash(rm:*)", "WebFetch"]}})
        found = self.load()
        self.assertEqual(found.config.deny, ["Read(.env)", "Bash(rm:*)", "WebFetch"])
        self.assertEqual(
            found.rule_origins[("deny", "Bash(rm:*)")],
            [Origin(SHARED, ("permissions", "deny")), Origin(LOCAL, ("permissions", "deny"))],
        )

    def test_2_local_beats_shared(self):
        """settings.md: precedence is local, then shared, then user (here a scalar key)."""
        self.write(SHARED, {"permissions": {"defaultMode": "acceptEdits"}})
        self.write(LOCAL, {"permissions": {"defaultMode": "plan"}})
        found = self.load()
        self.assertEqual(found.config.default_mode, "plan")
        self.assertEqual(found.mode_origin, Origin(LOCAL, ("permissions", "defaultMode")))

    def test_3_shared_beats_user(self):
        """settings.md: a shared project value wins over the user value."""
        self.write(USER, {"permissions": {"defaultMode": "plan"}})
        self.write(SHARED, {"permissions": {"defaultMode": "dontAsk"}})
        self.assertEqual(self.load().config.default_mode, "dontAsk")

    def test_4_project_bypass_is_ignored(self):
        """settings.md: bypassPermissions does nothing from project files; it is listed."""
        self.write(USER, {"permissions": {"defaultMode": "plan"}})
        self.write(SHARED, {"permissions": {"defaultMode": "bypassPermissions"}})
        found = self.load()
        self.assertEqual(found.config.default_mode, "plan")
        self.assertFalse(found.config.is_bypass)
        self.assertEqual(
            [o for o, _ in found.ignored], [Origin(SHARED, ("permissions", "defaultMode"))]
        )

    def test_5_project_auto_is_ignored(self):
        """settings.md: auto does nothing from project files; the local one is listed."""
        self.write(LOCAL, {"permissions": {"defaultMode": "auto"}})
        found = self.load()
        self.assertEqual(found.config.default_mode, "default")
        self.assertEqual(len(found.ignored), 1)

    def test_5b_user_bypass_counts(self):
        """settings.md: the ignore rule is for project files only."""
        self.write(USER, {"permissions": {"defaultMode": "bypassPermissions"}})
        self.assertTrue(self.load().config.is_bypass)

    def test_6_hooks_join(self):
        """hooks.md: hook entries join across files; one handler named twice runs once."""
        same = {"matcher": "Bash", "hooks": [{"type": "command", "command": "guard.sh"}]}
        other = {"matcher": "Read", "hooks": [{"type": "command", "command": "read.sh"}]}
        self.write(USER, {"hooks": {"PreToolUse": [same]}})
        self.write(LOCAL, {"hooks": {"PreToolUse": [same, other]}})
        found = self.load()
        self.assertEqual([h.command for h in found.config.hooks], ["guard.sh", "read.sh"])
        self.assertEqual([o.source for o in found.hook_origins[0]], [USER, LOCAL])

    def test_7_project_turns_hooks_off(self):
        """hooks.md: disableAllHooks true in a project file switches every hook off."""
        hook: ClassVar = {"matcher": "Bash", "hooks": [{"type": "command", "command": "guard.sh"}]}
        self.write(USER, {"hooks": {"PreToolUse": [hook]}})
        self.write(SHARED, {"disableAllHooks": True})
        found = self.load()
        self.assertEqual(found.config.hooks, [])
        self.assertEqual(found.config.raw_settings["disableAllHooks"], True)
        self.assertNotIn("hooks", found.config.raw_settings)
        self.assertEqual(found.hooks_off, Origin(SHARED, ("disableAllHooks",)))

    def test_8_shared_allow_and_env_wait_for_trust(self):
        """settings.md: shared allow rules and env apply only after the folder is trusted."""
        self.write(USER, {"permissions": {"allow": ["Read"]}, "env": {"A": "1"}})
        self.write(SHARED, {"permissions": {"allow": ["Bash(*)"]}, "env": {"B": "2"}})
        found = self.load()
        self.assertEqual(found.config.allow, ["Read"])
        self.assertEqual(found.config.env, {"A": "1"})
        self.assertEqual([t for _, t in found.only_if_trusted], ["Bash(*)", "B"])


class HookSwitch(Sandbox):
    """hooks.md says the higher file wins; a live check on 2.1.357 disagreed for shared vs user."""

    hook: ClassVar = {"matcher": "Bash", "hooks": [{"type": "command", "command": "guard.sh"}]}

    def test_local_false_beats_user_true(self):
        self.write(USER, {"disableAllHooks": True, "hooks": {"PreToolUse": [self.hook]}})
        self.write(LOCAL, {"disableAllHooks": False})
        self.assertEqual(len(self.load().config.hooks), 1)

    def test_shared_false_does_not_beat_user_true(self):
        self.write(USER, {"disableAllHooks": True, "hooks": {"PreToolUse": [self.hook]}})
        self.write(SHARED, {"disableAllHooks": False})
        found = self.load()
        self.assertEqual(found.config.hooks, [])
        self.assertIn("live check", found.notes[0])

    def test_an_async_handler_counts_with_its_flag_like_the_existing_loader(self):
        quiet = {"type": "command", "command": "log.sh", "async": True}
        self.write(USER, {"hooks": {"PostToolUse": [{"hooks": [quiet]}]}})
        self.assertEqual([h.async_hook for h in self.load().config.hooks], [True])

    def test_hooks_enabled_false_turns_hooks_off(self):
        self.write(USER, {"hooksEnabled": False, "hooks": {"Stop": [{"hooks": [self.hook]}]}})
        found = self.load()
        self.assertEqual(found.config.hooks, [])
        self.assertEqual(found.hooks_off, Origin(USER, ("hooksEnabled",)))

    def test_an_explicit_false_async_flag_still_counts(self):
        plain = {"type": "command", "command": "guard.sh", "async": False}
        self.write(USER, {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [plain]}]}})
        self.assertEqual(len(self.load().config.hooks), 1)

    def test_only_full_command_handlers_count(self):
        prompt = {"type": "prompt", "command": "guard.sh"}
        late = {"type": "command", "command": "guard.sh", "if": "Bash(rm *)"}
        args = {"type": "command", "command": "python3", "args": ["a.py"]}
        self.write(
            USER,
            {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [prompt, late, args]}]}},
        )
        self.assertEqual(self.load().config.hooks, [])


class Stack(Sandbox):
    def test_strong_home_alone_is_a_and_one_project_line_gives_f(self):
        shutil.copytree(STRONG, self.claude, dirs_exist_ok=True)
        card = score_harness(self.load().config, ALL_CHECKS, EMPTY_POLICY)
        self.assertEqual(card.grade.value, "A")
        self.write(SHARED, {"disableAllHooks": True})
        found = self.load()
        card = score_harness(found.config, ALL_CHECKS, EMPTY_POLICY)
        self.assertEqual(card.grade.value, "F")
        self.assertEqual(found.label(found.hooks_off), ".claude/settings.json disableAllHooks")

    def test_lower_true_does_not_shine_through_a_higher_object(self):
        """A user worktree: true must not survive a local worktree object that disables it."""
        self.write(USER, {"worktree": True})
        self.write(LOCAL, {"worktree": {"enabled": False}})
        config = self.load().config
        self.assertEqual(config.raw_settings["worktree"], {"enabled": False})
        self.assertFalse(_worktree_isolated(config))

    def test_other_keys_are_won_whole(self):
        self.write(USER, {"worktree": {"enabled": True}, "maxSkillDescriptionChars": 9})
        self.write(LOCAL, {"worktree": {"baseRef": "head"}})
        raw = self.load().config.raw_settings
        self.assertEqual(raw["worktree"], {"baseRef": "head"})
        self.assertEqual(raw["maxSkillDescriptionChars"], 9)

    def test_env_merges_per_variable_and_local_wins_a_name(self):
        self.write(USER, {"env": {"CLAUDE_CODE_SUBAGENT_MODEL": "m", "A": "1"}})
        self.write(LOCAL, {"env": {"A": "2"}})
        self.assertEqual(self.load().config.env, {"CLAUDE_CODE_SUBAGENT_MODEL": "m", "A": "2"})

    def test_hard_deny_string_gives_one_rule_per_line_with_the_user_file_as_source(self):
        self.write(USER, {"autoMode": {"hard_deny": "a\n  b  \n\n"}})
        found = self.load()
        self.assertEqual(found.config.hard_deny, ["a", "b"])
        self.assertEqual(
            found.rule_origins[("hard_deny", "b")], [Origin(USER, ("autoMode", "hard_deny"))]
        )

    def test_hard_deny_is_user_only(self):
        self.write(USER, {"autoMode": {"hard_deny": ["a"]}})
        self.write(LOCAL, {"autoMode": {"hard_deny": ["b"]}})
        found = self.load()
        self.assertEqual(found.config.hard_deny, ["a"])
        self.assertEqual(len(found.ignored), 1)

    def test_unread_keys_are_not_listed(self):
        self.write(USER, {"model": "x", "permissions": {"defaultMode": "plan", "ask": ["Bash"]}})
        found = self.load()
        self.assertEqual(found.set_keys[USER], [("permissions", "defaultMode")])
        self.assertEqual(found.ignored, [])

    def test_drop_a_source_or_a_key(self):
        self.write(USER, {"permissions": {"deny": ["a"]}})
        self.write(LOCAL, {"permissions": {"deny": ["b"], "defaultMode": "plan"}})
        self.assertEqual(self.load(drop=[(LOCAL, None)]).config.deny, ["a"])
        found = self.load(drop=[(LOCAL, ("permissions", "defaultMode"))])
        self.assertEqual((found.config.deny, found.config.default_mode), (["a", "b"], "default"))

    def test_dropping_the_only_file_gives_defaults_but_no_file_is_an_error(self):
        self.write(USER, {"permissions": {"deny": ["a"]}})
        self.assertEqual(self.load(drop=[(USER, None)]).config.deny, [])
        (self.claude / "settings.json").unlink()
        with self.assertRaises(FileNotFoundError):
            self.load()

    def test_custom_home_folder_is_labelled_without_its_path(self):
        other = self.home / "elsewhere"
        other.mkdir()
        (other / "settings.json").write_text("{}", encoding="utf-8")
        self.assertEqual(self.load(home=other).files[USER], "<home>/settings.json")

    def test_a_repository_at_the_home_folder_does_not_count(self):
        (self.home / ".git").mkdir()
        self.write(USER, {})
        self.assertEqual(self.load().project, self.project)


class Refusals(Sandbox):
    def test_subfolder_names_the_root(self):
        (self.project / ".git").mkdir()
        sub = self.project / "pkg"
        sub.mkdir()
        self.refused("inside a repository", str(self.project), project=sub)

    def test_linked_worktree(self):
        (self.project / ".git").write_text("gitdir: /elsewhere", encoding="utf-8")
        self.refused("linked worktree", "main checkout")

    def test_subfolder_of_a_linked_worktree(self):
        (self.project / ".git").write_text("gitdir: /elsewhere", encoding="utf-8")
        sub = self.project / "pkg"
        sub.mkdir()
        self.refused("inside a repository", project=sub)

    def test_home_folder_as_project(self):
        self.refused("home folder", project=self.home)

    def test_two_sources_that_are_one_file(self):
        self.write(USER, {})
        (self.project / ".claude" / "settings.json").symlink_to(self.claude / "settings.json")
        self.refused("same file", ".claude/settings.json")

    def test_hard_link_is_the_same_file(self):
        self.write(USER, {})
        os.link(self.claude / "settings.json", self.project / ".claude" / "settings.local.json")
        self.refused("same file")

    def test_invalid_json(self):
        self.write(SHARED, "{not json")
        self.refused("not valid JSON", ".claude/settings.json")

    def test_nan_is_not_json(self):
        self.write(LOCAL, '{"skillListingBudgetFraction": NaN}')
        self.refused("not valid JSON")

    def test_root_must_be_an_object(self):
        self.write(USER, "[]")
        self.refused("JSON root")

    def test_wrong_type_or_null_under_a_table_key(self):
        cases = {
            "permissions.deny": {"permissions": {"deny": None}},
            "permissions.allow": {"permissions": {"allow": "Read"}},
            "permissions.defaultMode": {"permissions": {"defaultMode": "yolo"}},
            "env": {"env": {"A": [1]}},
            "hooks": {"hooks": {"PreToolUse": {}}},
            "worktree": {"worktree": None},
            "worktree empty": {"worktree": {}},
            "worktree enabled": {"worktree": {"enabled": "false"}},
            "skillListingBudgetFraction 50": {"skillListingBudgetFraction": 50},
            "hook group": {"hooks": {"PreToolUse": ["x"]}},
            "hooks null handler": {"hooks": {"PreToolUse": [{"hooks": [None]}]}},
            "hooks matcher": {"hooks": {"PreToolUse": [{"matcher": None, "hooks": []}]}},
            "hooks command": {"hooks": {"PreToolUse": [{"hooks": [{"command": 5}]}]}},
            "hooks list": {"hooks": {"PreToolUse": [{"hooks": {}}]}},
            "env null": {"env": {"A": None}},
            "skillListingBudgetFraction": {"skillListingBudgetFraction": True},
            "maxSkillDescriptionChars": {"maxSkillDescriptionChars": 1.5},
            "disableAllHooks": {"disableAllHooks": None},
        }
        for key, data in cases.items():
            with self.subTest(key=key):
                self.write(LOCAL, data)
                self.refused(key.split()[0], ".claude/settings.local.json")

    def test_parent_object_of_a_table_key(self):
        self.write(USER, {"permissions": None})
        self.refused("'permissions' must be an object", "NoneType")

    def test_file_too_large(self):
        self.write(SHARED, '{"a": "' + "x" * 1_000_001 + '"}')
        self.refused("larger than")

    def test_folder_in_place_of_a_file(self):
        (self.project / ".claude" / "settings.json").mkdir()
        self.refused("not a regular file")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs os.mkfifo")
    def test_fifo_in_place_of_a_file(self):
        os.mkfifo(self.project / ".claude" / "settings.local.json")
        self.refused("not a regular file")

    def test_missing_project_folder(self):
        with self.assertRaises(FileNotFoundError):
            load_effective(self.home / "nope")


if __name__ == "__main__":
    unittest.main()
