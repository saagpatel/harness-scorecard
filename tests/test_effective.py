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

    def test_6_hooks_join_but_project_hooks_wait_for_trust(self):
        """hooks.md: hook entries join across files, and settings hooks wait for folder trust."""
        same = {"matcher": "Bash", "hooks": [{"type": "command", "command": "guard.sh"}]}
        other = {"matcher": "Read", "hooks": [{"type": "command", "command": "read.sh"}]}
        self.write(USER, {"hooks": {"PreToolUse": [same, same]}})
        self.write(SHARED, {"hooks": {"PreToolUse": [other]}})
        self.write(LOCAL, {"hooks": {"PreToolUse": [same, other]}})
        found = self.load()
        self.assertEqual([h.command for h in found.config.hooks], ["guard.sh"])
        self.assertEqual([o.source for o in found.hook_origins[0]], [USER])
        waiting = [(o.source, text) for o, text in found.only_if_trusted]
        self.assertIn((SHARED, "PreToolUse [Read] read.sh"), waiting)
        self.assertEqual(len(waiting), 3)

    def test_a_shared_hook_is_the_only_guard_and_earns_no_credit(self):
        guard = {"matcher": "Bash", "hooks": [{"type": "command", "command": "bash-egress-guard"}]}
        self.write(SHARED, {"hooks": {"PreToolUse": [guard]}})
        config = self.load().config
        self.assertFalse(config.has_hook("PreToolUse", "bash-egress-guard", matcher="Bash"))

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
        self.write(LOCAL, {"permissions": {"allow": ["WebFetch"]}})
        found = self.load()
        self.assertEqual(found.config.allow, ["Read"])
        self.assertEqual(found.config.env, {"A": "1"})
        self.assertEqual([t for _, t in found.only_if_trusted], ["Bash(*)", "B", "WebFetch"])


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

    def test_async_rewake_runs_in_the_background_so_it_is_not_blocking(self):
        rewake = {"type": "command", "command": "git-safety.sh", "asyncRewake": True}
        self.write(USER, {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [rewake]}]}})
        self.assertEqual([h.async_hook for h in self.load().config.hooks], [True])

    def test_hooks_enabled_is_decided_by_the_highest_file_that_sets_it(self):
        self.write(USER, {"hooksEnabled": False, "hooks": {"Stop": [self.hook]}})
        self.write(LOCAL, {"hooksEnabled": True})
        self.assertEqual(len(self.load().config.hooks), 1)

    def test_hooks_enabled_false_turns_hooks_off(self):
        self.write(USER, {"hooksEnabled": False, "hooks": {"Stop": [self.hook]}})
        found = self.load()
        self.assertEqual(found.config.hooks, [])
        self.assertEqual(found.hooks_off, Origin(USER, ("hooksEnabled",)))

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
        self.assertEqual(found.hooks_off, Origin(SHARED, ("disableAllHooks",)))
        self.assertEqual(found.files[SHARED], ".claude/settings.json")

    def test_lower_true_does_not_shine_through_a_higher_object(self):
        """A user worktree: true must not survive a local worktree object that disables it."""
        self.write(USER, {"worktree": {"enabled": True, "baseRef": "head"}})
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

    def test_project_env_waits_but_the_penalty_variable_counts(self):
        self.write(USER, {"env": {"A": "1", "B": "1"}})
        self.write(SHARED, {"env": {"A": "2", "B": "1", "DISABLE_TELEMETRY": "1"}})
        self.write(LOCAL, {"env": {"CLAUDE_CODE_SUBAGENT_MODEL": "m"}})
        found = self.load()  # a project value that differs from the user's removes the credit
        self.assertEqual(found.config.env, {"B": "1", "CLAUDE_CODE_SUBAGENT_MODEL": "m"})
        self.assertEqual(len(found.only_if_trusted), 3)

    def test_project_env_is_resolved_first_and_compared_as_text(self):
        self.write(USER, {"env": {"MAX_MCP_OUTPUT_TOKENS": 1, "DISABLE_TELEMETRY": "1"}})
        self.write(SHARED, {"env": {"MAX_MCP_OUTPUT_TOKENS": True, "DISABLE_TELEMETRY": "0"}})
        self.write(LOCAL, {"env": {"DISABLE_TELEMETRY": "1"}})
        self.assertEqual(self.load().config.env, {"DISABLE_TELEMETRY": "1"})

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

    def test_hard_deny_is_user_only(self):
        self.write(USER, {"autoMode": {"hard_deny": ["a"]}})
        self.write(LOCAL, {"autoMode": {"hard_deny": ["b"]}})
        found = self.load()
        self.assertEqual(found.config.hard_deny, ["a"])
        self.assertEqual(len(found.ignored), 1)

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

    def test_a_repository_above_the_home_folder_counts(self):
        (self.home.parent / ".git").mkdir()
        self.refused("inside a repository", str(self.home.parent))

    def test_unusable_paths_are_refused_not_crashes(self):
        for bad in ("a\0b", "~no-such-user-x/y"):
            with self.subTest(bad=bad), self.assertRaises(HarnessInputError):
                load_effective(bad)

    def test_home_folder_as_project(self):
        self.refused("home folder", project=self.home)

    def test_two_sources_that_are_one_file(self):
        self.write(USER, {})
        os.link(self.claude / "settings.json", self.project / ".claude" / "settings.local.json")
        self.refused("same file", ".claude/settings.local.json")

    def test_a_project_file_that_is_a_link_is_refused_but_the_user_file_may_be_one(self):
        outside = self.home / "other.json"
        outside.write_text('{"permissions": {"deny": ["x"]}}', encoding="utf-8")
        (self.project / ".claude" / "settings.json").symlink_to(outside)
        self.refused(".claude/settings.json", "link")
        (self.project / ".claude" / "settings.json").unlink()
        (self.claude / "settings.json").symlink_to(outside)
        self.assertEqual(load_effective(self.project).config.deny, ["x"])

    def test_a_project_claude_folder_that_is_a_link_is_refused(self):
        elsewhere = self.home / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "settings.json").write_text("{}", encoding="utf-8")
        shutil.rmtree(self.project / ".claude")
        (self.project / ".claude").symlink_to(elsewhere)
        self.refused(".claude/settings.json", "link")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs os.mkfifo")
    def test_a_git_entry_that_is_not_a_folder_is_refused_even_inside_a_repository(self):
        (self.home / "repo" / "pkg").mkdir(parents=True)
        (self.home / "repo" / ".git").mkdir()
        os.mkfifo(self.home / "repo" / "pkg" / ".git")
        self.refused("not a plain folder", project=self.home / "repo" / "pkg")
        (self.project / ".git").symlink_to(self.home / "repo" / ".git")
        self.refused("not a plain folder")

    def test_invalid_json(self):
        self.write(SHARED, "{not json")
        self.refused("not valid JSON", ".claude/settings.json")

    def test_wrong_type_or_null_under_a_table_key(self):
        cases = {
            "permissions.deny": {"permissions": {"deny": None}},
            "permissions.allow": {"permissions": {"allow": "Read"}},
            "permissions.defaultMode": {"permissions": {"defaultMode": "yolo"}},
            "env": {"env": {"A": [1]}},
            "hooks": {"hooks": {"PreToolUse": {}}},
            "worktree": {"worktree": None},
            "worktree true": {"worktree": True},
            "autoMode.hard_deny": {"autoMode": {"hard_deny": "a\nb"}},
            "worktree empty": {"worktree": {}},
            "worktree enabled": {"worktree": {"enabled": "false"}},
            "skillListingBudgetFraction 50": {"skillListingBudgetFraction": 50},
            "hook group": {"hooks": {"PreToolUse": ["x"]}},
            "hooks null handler": {"hooks": {"PreToolUse": [{"hooks": [None]}]}},
            "hooks matcher": {"hooks": {"PreToolUse": [{"matcher": None, "hooks": []}]}},
            "hooks command": {"hooks": {"PreToolUse": [{"hooks": [{"command": 5}]}]}},
            "hooks list": {"hooks": {"PreToolUse": [{"hooks": {}}]}},
            "env null": {"env": {"A": None}},
            "hooks async string": {"hooks": {"Stop": [{"hooks": [{"async": "true"}]}]}},
            "hooks async null": {"hooks": {"Stop": [{"hooks": [{"asyncRewake": None}]}]}},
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


if __name__ == "__main__":
    unittest.main()
