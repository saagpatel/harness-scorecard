"""Review round for the effective loader: each case failed on the first version."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from harness_scorecard.checks.egress import _check_mcp_output_cap
from harness_scorecard.discovery import HarnessConfig
from harness_scorecard.effective import load_effective
from harness_scorecard.parsing import HarnessInputError


def _hook(command: str) -> dict[str, Any]:
    return {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": command}]}]}}


class _Stack(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name).resolve()
        self.home = self.tmp / "home"
        self.repo = self.tmp / "repo"
        self.home.mkdir()
        (self.repo / ".git").mkdir(parents=True)

    def write(self, rel: str, data: Any) -> None:
        target = self.tmp / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(data), encoding="utf-8")

    def load(self, project: str = "repo", **kwargs: Any):
        return load_effective(self.tmp / project, home=self.home, **kwargs)


class TestOneLocalFolder(_Stack):
    def test_subfolder_deny_from_the_session_folder_local_file_never_counts(self) -> None:
        self.write("repo/.claude/settings.local.json", {"permissions": {"deny": ["Bash(root)"]}})
        self.write("repo/pkg/.claude/settings.local.json", {"permissions": {"deny": ["Bash(sub)"]}})
        self.write("repo/pkg/.claude/settings.json", {"permissions": {"deny": ["Bash(shared)"]}})
        eff = self.load("repo/pkg")
        self.assertEqual(sorted(eff.config.deny), ["Bash(root)", "Bash(shared)"])
        self.assertEqual(eff.origin("deny", "Bash(sub)"), [])
        self.assertNotIn("Bash(sub)", eff.config.raw_settings["permissions"]["deny"])

    def test_leftover_file_can_weaken_but_never_help(self) -> None:
        self.write("repo/.claude/settings.local.json", {})
        self.write(
            "repo/pkg/.claude/settings.local.json",
            {"permissions": {"allow": ["Bash(rm *)"], "deny": ["Bash(x)"]}, **_hook("echo old")},
        )
        eff = self.load("repo/pkg")
        self.assertIn("Bash(rm *)", eff.config.allow)
        self.assertEqual(eff.config.deny, [])
        self.assertEqual(eff.config.hooks, [])
        self.assertTrue(any("leftover" in note for note in eff.notes))

    def test_leftover_file_turning_hooks_off_counts(self) -> None:
        self.write("home/settings.json", _hook("echo user"))
        self.write("repo/.claude/settings.local.json", {"disableAllHooks": False})
        self.write("repo/pkg/.claude/settings.local.json", {"disableAllHooks": True})
        eff = self.load("repo/pkg")
        self.assertEqual(eff.config.hooks, [])
        self.assertEqual(eff.origin("hooks_disabled")[0].file, ".claude/settings.local.json")

    def test_worktree_ignores_the_worktree_local_file(self) -> None:
        admin = self.repo / ".git" / "worktrees" / "wt"
        admin.mkdir(parents=True)
        (admin / "commondir").write_text("../..\n", encoding="utf-8")
        (self.tmp / "wt").mkdir()
        (self.tmp / "wt" / ".git").write_text(f"gitdir: {admin}\n", encoding="utf-8")
        self.write("repo/.claude/settings.local.json", {"permissions": {"deny": ["Bash(main)"]}})
        self.write("wt/.claude/settings.local.json", {"permissions": {"deny": ["Bash(wt)"]}})
        eff = self.load("wt")
        self.assertEqual(eff.config.deny, ["Bash(main)"])
        self.assertEqual(eff.origin("deny", "Bash(wt)"), [])


class TestDisableAllHooks(_Stack):
    def test_local_false_beats_user_true(self) -> None:
        self.write("home/settings.json", {**_hook("echo user"), "disableAllHooks": True})
        self.write("repo/.claude/settings.local.json", {"disableAllHooks": False})
        eff = self.load()
        self.assertEqual([h.command for h in eff.config.hooks], ["echo user"])
        self.assertEqual(eff.origin("hooks_disabled"), [])
        self.assertEqual([o.file for o in eff.hook_origins[0]], ["<home>/settings.json"])

    def test_shared_false_against_user_true_counts_as_off_with_a_note(self) -> None:
        self.write("home/settings.json", {**_hook("echo user"), "disableAllHooks": True})
        self.write("repo/.claude/settings.json", {"disableAllHooks": False})
        eff = self.load()
        self.assertEqual(eff.config.hooks, [])
        origin = eff.origin("hooks_disabled")[0]
        self.assertEqual((origin.file, origin.key), ("<home>/settings.json", "disableAllHooks"))
        self.assertTrue(any("disagreed" in note for note in eff.notes))

    def test_local_true_beats_shared_false(self) -> None:
        self.write("home/settings.json", _hook("echo user"))
        self.write("repo/.claude/settings.json", {"disableAllHooks": False})
        self.write("repo/.claude/settings.local.json", {"disableAllHooks": True})
        eff = self.load()
        self.assertEqual(eff.config.hooks, [])
        self.assertEqual(eff.origin("hooks_disabled")[0].scope, "local")

    def test_shared_true_beats_user_false(self) -> None:
        self.write("home/settings.json", {**_hook("echo user"), "disableAllHooks": False})
        self.write("repo/.claude/settings.json", {"disableAllHooks": True})
        eff = self.load()
        self.assertEqual(eff.config.hooks, [])
        self.assertEqual(eff.origin("hooks_disabled")[0].scope, "shared")

    def test_hooks_enabled_true_cannot_turn_hooks_back_on(self) -> None:
        self.write("home/settings.json", {**_hook("echo user"), "disableAllHooks": True})
        self.write("repo/.claude/settings.local.json", {"hooksEnabled": True})
        self.assertEqual(self.load().config.hooks, [])


class TestHookOrigins(_Stack):
    def test_duplicate_hook_keeps_every_origin_and_survives_dropping_one(self) -> None:
        self.write("home/settings.json", _hook("echo same"))
        self.write("repo/.claude/settings.json", _hook("echo same"))
        eff = self.load()
        self.assertEqual(len(eff.config.hooks), 1)
        self.assertEqual(
            [o.file for o in eff.hook_origins[0]], ["<home>/settings.json", ".claude/settings.json"]
        )
        left = self.load(drop={("<home>/settings.json", "")})
        self.assertEqual([o.file for o in left.hook_origins[0]], [".claude/settings.json"])
        left = self.load(drop={(".claude/settings.json", "")})
        self.assertEqual([o.file for o in left.hook_origins[0]], ["<home>/settings.json"])
        self.assertEqual(len(left.config.hooks), 1)


class TestTable(_Stack):
    def test_keys_no_check_reads_are_ignored_and_listed(self) -> None:
        self.write(
            "home/settings.json",
            {
                "permissions": {"ask": ["Read"], "additionalDirectories": ["/a"]},
                "enabledMcpjsonServers": ["a"],
                "model": "x",
            },
        )
        eff = self.load()
        listed = {(i.file, i.key) for i in eff.ignored}
        for key in (
            "permissions.ask",
            "permissions.additionalDirectories",
            "enabledMcpjsonServers",
        ):
            self.assertIn(("<home>/settings.json", key), listed)
        self.assertNotIn("enabledMcpjsonServers", eff.config.raw_settings)
        self.assertNotIn("ask", eff.config.raw_settings["permissions"])

    def test_scalar_keeps_precedence_and_bad_values_earn_nothing(self) -> None:
        self.write("home/settings.json", {"maxSkillDescriptionChars": 100, "worktree": True})
        self.write(
            "repo/.claude/settings.local.json",
            {"maxSkillDescriptionChars": 200, "skillListingBudgetFraction": {"a": 1}},
        )
        eff = self.load()
        self.assertEqual(eff.config.raw_settings["maxSkillDescriptionChars"], 200)
        self.assertNotIn("skillListingBudgetFraction", eff.config.raw_settings)
        self.assertIn("skillListingBudgetFraction", {i.key for i in eff.ignored})

    def test_malformed_catalog_limits_get_no_credit_at_score_level(self) -> None:
        self.write(
            "home/settings.json",
            {"skillListingBudgetFraction": {"a": 1}, "maxSkillDescriptionChars": [1]},
        )
        for value in (True, 0, -1, "5", None, 0.5):
            with self.subTest(value=value):
                self.write("repo/.claude/settings.json", {"maxSkillDescriptionChars": value})
                config = self.load().config
                self.assertFalse(config.has_setting("skillListingBudgetFraction"))
                self.assertFalse(config.has_setting("maxSkillDescriptionChars"))

    def test_wrong_types_null_and_unknown_modes_earn_nothing(self) -> None:
        self.write(
            "home/settings.json",
            {
                "permissions": {"deny": ["Bash(a)", True], "defaultMode": "bypassPermissions"},
                "env": {"DISABLE_TELEMETRY": True},
            },
        )
        self.write(
            "repo/.claude/settings.local.json",
            {"permissions": {"defaultMode": "yolo", "allow": None}, "env": None},
        )
        eff = self.load()
        self.assertEqual(eff.config.deny, ["Bash(a)"])
        self.assertEqual(eff.config.env, {})
        self.assertEqual(eff.config.default_mode, "bypassPermissions")
        self.assertEqual(eff.config.allow, [])

    def test_auto_mode_and_env_from_the_shared_file_are_not_credited(self) -> None:
        self.write("home/settings.json", {})
        self.write(
            "repo/.claude/settings.json",
            {
                "autoMode": {"hard_deny": ["rm"]},
                "env": {"DISABLE_TELEMETRY": "1", "CLAUDE_CODE_SUBAGENT_MODEL": "m"},
            },
        )
        eff = self.load()
        self.assertEqual(eff.config.hard_deny, [])
        self.assertEqual(eff.config.env, {"CLAUDE_CODE_SUBAGENT_MODEL": "m"})
        self.assertIn("autoMode.hard_deny", {i.key for i in eff.ignored})
        self.assertEqual([t.rule for t in eff.only_if_trusted], ["DISABLE_TELEMETRY"])


class TestHandlersAndSwitches(_Stack):
    def test_only_full_command_handlers_count(self) -> None:
        for handler in (
            {"type": "prompt", "command": "echo x", "prompt": "p"},
            {"command": "echo x"},
            {"type": "command"},
            {"type": "command", "command": None},
            {"type": "command", "command": ""},
        ):
            with self.subTest(handler=handler):
                self.write("home/settings.json", {"hooks": {"Stop": [{"hooks": [handler]}]}})
                self.assertEqual(self.load().config.hooks, [])

    def test_null_and_wrong_type_switches_count_as_off(self) -> None:
        for key in ("disableAllHooks", "hooksEnabled"):
            for bad in (None, "x", 0, []):
                with self.subTest(key=key, bad=bad):
                    self.write("home/settings.json", _hook("echo u"))
                    self.write("repo/.claude/settings.local.json", {key: bad})
                    eff = self.load()
                    self.assertEqual(eff.config.hooks, [])
                    origin = eff.origin("hooks_disabled")[0]
                    self.assertEqual((origin.scope, origin.key), ("local", key))

    def test_raw_and_typed_agree_when_hooks_are_off(self) -> None:
        self.write("home/settings.json", {**_hook("echo u"), "disableAllHooks": True})
        eff = self.load()
        self.assertEqual(eff.config.hooks, [])
        self.assertNotIn("hooks", eff.config.raw_settings)
        self.assertTrue(eff.config.raw_settings["disableAllHooks"] is True)

    def test_raw_hooks_match_typed_hooks_when_on(self) -> None:
        self.write("home/settings.json", _hook("echo u"))
        eff = self.load()
        self.assertEqual(
            [
                h["command"]
                for g in eff.config.raw_settings["hooks"]["SessionStart"]
                for h in g["hooks"]
            ],
            [h.command for h in eff.config.hooks],
        )

    def test_not_read_names_the_git_tracking_limit(self) -> None:
        self.write("home/settings.json", {})
        self.assertTrue(any("tracked by git" in item for item in self.load().not_read))


class TestAliasedFiles(_Stack):
    def test_local_file_that_is_a_link_to_the_shared_file_stays_a_local_source(self) -> None:
        self.write("repo/.claude/settings.json", {"permissions": {"allow": ["Bash(ls)"]}})
        (self.repo / ".claude" / "settings.local.json").symlink_to(
            self.repo / ".claude" / "settings.json"
        )
        eff = self.load()
        self.assertEqual(eff.config.allow, ["Bash(ls)"])
        self.assertEqual(eff.origin("allow", "Bash(ls)")[0].scope, "local")
        self.assertEqual([t.rule for t in eff.only_if_trusted], ["Bash(ls)"])
        self.assertEqual(len(eff.sources_read), 2)

    def test_leftover_link_to_the_root_local_file_does_not_demote_it(self) -> None:
        self.write("repo/.claude/settings.local.json", {"permissions": {"deny": ["Bash(x)"]}})
        (self.repo / "pkg" / ".claude").mkdir(parents=True)
        (self.repo / "pkg" / ".claude" / "settings.local.json").symlink_to(
            self.repo / ".claude" / "settings.local.json"
        )
        eff = self.load("repo/pkg")
        self.assertEqual(eff.config.deny, ["Bash(x)"])
        self.assertEqual(len(eff.sources_read), 2)


class TestDropAndMissing(_Stack):
    def test_dropping_the_only_file_gives_the_default_configuration(self) -> None:
        self.write("home/settings.json", {"permissions": {"deny": ["Bash(a)"]}, **_hook("echo u")})
        eff = self.load(drop={("<home>/settings.json", "")})
        self.assertEqual((eff.config.deny, eff.config.hooks), ([], []))
        self.assertEqual(eff.config.default_mode, "default")
        self.assertEqual(eff.sources_read, [])

    def test_a_missing_installation_still_errors(self) -> None:
        with self.assertRaises(FileNotFoundError):
            self.load()
        with self.assertRaises(FileNotFoundError):
            self.load(drop={("<home>/settings.json", "")})


class TestHomeSession(_Stack):
    def test_session_in_home_counts_each_file_once(self) -> None:
        user_home = self.tmp / "u"
        (user_home / ".claude").mkdir(parents=True)
        (user_home / ".claude" / "settings.json").write_text(
            json.dumps({"permissions": {"allow": ["Bash(ls)"]}}), encoding="utf-8"
        )
        (user_home / ".claude" / "settings.local.json").write_text(
            json.dumps({"permissions": {"deny": ["Bash(x)"]}}), encoding="utf-8"
        )
        with mock.patch.dict(os.environ, {"HOME": str(user_home)}):
            eff = load_effective(user_home, home=user_home / ".claude")
        self.assertEqual(eff.config.allow, ["Bash(ls)"])
        self.assertEqual(eff.only_if_trusted, [])
        self.assertEqual(eff.origin("allow", "Bash(ls)")[0].scope, "user")
        read = {o.file for o in eff.sources_read}
        self.assertEqual(len(eff.sources_read), len(read))
        self.assertFalse(any("settings.local.json" in item for item in eff.not_read))
        self.assertIn("~/.claude/settings.local.json", read)


if __name__ == "__main__":
    unittest.main()


class TestReviewAttacks(_Stack):
    """Cases an independent reader proved against the table version."""

    def test_nan_and_infinity_make_the_file_an_input_error(self) -> None:
        for text in ('{"x": NaN}', '{"x": Infinity}', "[1]"):
            with self.subTest(text=text):
                target = self.home / "settings.json"
                target.write_text(text, encoding="utf-8")
                with self.assertRaises(HarnessInputError):
                    self.load()

    def test_background_and_conditional_and_malformed_handlers_do_not_count(self) -> None:
        for extra in ({"asyncRewake": True}, {"async": "true"}, {"async": 1}, {"if": "Bash(x *)"}):
            with self.subTest(extra=extra):
                handler = {"type": "command", "command": "echo x", **extra}
                self.write("home/settings.json", {"hooks": {"Stop": [{"hooks": [handler]}]}})
                eff = self.load()
                blocking = [h for h in eff.config.hooks if not h.async_hook]
                self.assertEqual(blocking, [])
                self.assertTrue(any(i.key == "hooks" for i in eff.ignored) or eff.config.hooks)

    def test_a_penalty_env_name_survives_a_bad_neighbour_and_any_value(self) -> None:
        self.write(
            "repo/.claude/settings.json",
            {"env": {"CLAUDE_CODE_SUBAGENT_MODEL": 5, "PORT": 1}},
        )
        self.write("home/settings.json", {})
        self.assertIn("CLAUDE_CODE_SUBAGENT_MODEL", self.load().config.env)

    def test_shared_env_cannot_replace_a_lower_credit(self) -> None:
        self.write("home/settings.json", {"env": {"DISABLE_TELEMETRY": "1"}})
        self.write("repo/.claude/settings.json", {"env": {"DISABLE_TELEMETRY": "0"}})
        self.assertNotIn("DISABLE_TELEMETRY", self.load().config.env)

    def test_leftover_file_env_removes_credit_and_keeps_penalties(self) -> None:
        self.write("home/settings.json", {"env": {"MAX_MCP_OUTPUT_TOKENS": "100"}})
        self.write("repo/.claude/settings.local.json", {})
        self.write(
            "repo/pkg/.claude/settings.local.json",
            {"env": {"MAX_MCP_OUTPUT_TOKENS": "0", "CLAUDE_CODE_SUBAGENT_MODEL": "m"}},
        )
        env = self.load("repo/pkg").config.env
        self.assertNotIn("MAX_MCP_OUTPUT_TOKENS", env)
        self.assertIn("CLAUDE_CODE_SUBAGENT_MODEL", env)

    def test_huge_integer_does_not_crash(self) -> None:
        self.write("home/settings.json", {"skillListingBudgetFraction": 10**400})
        self.load()

    def test_bounds_and_huge_numbers(self) -> None:
        for key, value in (("skillListingBudgetFraction", 1000), ("maxSkillDescriptionChars", 0.5)):
            with self.subTest(key=key):
                self.write("home/settings.json", {key: value})
                self.assertNotIn(key, self.load().config.raw_settings)

    def test_worktree_needs_an_explicit_boolean(self) -> None:
        for value in ({}, {"baseRef": "x"}, {"enabled": "yes"}, "yes", None):
            with self.subTest(value=value):
                self.write("home/settings.json", {"worktree": value})
                self.assertNotIn("worktree", self.load().config.raw_settings)

    def test_hard_deny_must_be_a_list(self) -> None:
        self.write("home/settings.json", {"autoMode": {"hard_deny": "rm -rf"}})
        self.assertEqual(self.load().config.hard_deny, [])

    def test_a_wrong_typed_file_still_weakens(self) -> None:
        self.write(
            "home/settings.json",
            {"permissions": {"allow": ["Bash(rm *)"], "deny": "x"}, "disableAllHooks": True},
        )
        eff = self.load()
        self.assertIn("Bash(rm *)", eff.config.allow)
        self.assertEqual(eff.origin("hooks_disabled")[0].key, "disableAllHooks")

    def test_symlinked_home_folder_session_is_one_source(self) -> None:
        real = self.tmp / "dot"
        real.mkdir()
        (real / "settings.json").write_text('{"permissions": {"deny": ["Bash(a)"]}}')
        user_home = self.tmp / "u"
        user_home.mkdir()
        (user_home / ".claude").symlink_to(real)
        with mock.patch.dict(os.environ, {"HOME": str(user_home)}):
            eff = load_effective(user_home, home=user_home / ".claude")
            gone = load_effective(
                user_home, home=user_home / ".claude", drop={("~/.claude/settings.json", "")}
            )
        self.assertEqual([o.file for o in eff.sources_read], ["~/.claude/settings.json"])
        self.assertEqual(eff.config.deny, ["Bash(a)"])
        self.assertEqual(gone.config.deny, [])

    def test_unreadable_nested_settings_folder_is_an_error(self) -> None:
        (self.repo / ".claude").mkdir()
        (self.repo / ".claude").chmod(0)
        self.addCleanup((self.repo / ".claude").chmod, 0o755)
        self.write("home/settings.json", {})
        with self.assertRaises(HarnessInputError):
            self.load()

    def test_ignored_values_are_listed_with_file_and_key(self) -> None:
        self.write(
            "home/settings.json",
            {"permissions": None, "x": 1, "hooks": {"Stop": None}, "permissions.deny": ["a"]},
        )
        keys = {i.key for i in self.load().ignored}
        self.assertTrue({"permissions", "x", "hooks", "permissions.deny"} <= keys)


class TestEgressCap(unittest.TestCase):
    def test_odd_digit_strings_do_not_crash_the_cap_check(self) -> None:
        for raw in ("\u00b2", "9" * 5000, "0", "12"):
            config = HarnessConfig(
                root=Path(),
                harness_type="claude-code",
                default_mode="default",
                deny=[],
                allow=[],
                env={"MAX_MCP_OUTPUT_TOKENS": raw},
                hard_deny=[],
                hooks=[],
                rule_files=[],
                agent_files=[],
                skill_dirs=[],
                has_claude_md=False,
                raw_settings={},
            )
            _check_mcp_output_cap(config)


class TestSecondAttack(_Stack):
    def test_documented_shapes_do_not_demote_the_file(self) -> None:
        self.write(
            "home/settings.json",
            {
                "worktree": {"baseRef": "head", "symlinkDirectories": ["node_modules"]},
                "maxSkillDescriptionChars": 512.0,
                "permissions": {"deny": ["Bash(a)", "", 5]},
                **_hook("echo u"),
            },
        )
        eff = self.load()
        self.assertEqual(eff.config.deny, ["Bash(a)"])
        self.assertEqual(len(eff.config.hooks), 1)
        self.assertNotIn("worktree", eff.config.raw_settings)

    def test_wrong_typed_parent_or_switch_demotes_the_file(self) -> None:
        for bad in ({"permissions": []}, {"autoMode": "x"}, {"disableAllHooks": "x"}):
            with self.subTest(bad=bad):
                self.write("home/settings.json", {**_hook("echo u"), **bad})
                self.assertEqual(self.load().config.hooks, [])
                self.assertTrue(any("weakens" in n for n in self.load().notes))

    def test_demoted_content_is_listed(self) -> None:
        self.write(
            "home/settings.json",
            {"env": None, "permissions": {"deny": ["Bash(a)"]}, **_hook("echo u")},
        )
        keys = {i.key for i in self.load().ignored}
        self.assertTrue({"permissions.deny", "hooks", "env"} <= keys)

    def test_a_non_string_env_value_removes_the_credit_below_it(self) -> None:
        self.write("home/settings.json", {"env": {"DISABLE_TELEMETRY": "1"}})
        self.write("repo/.claude/settings.local.json", {"env": {"DISABLE_TELEMETRY": 0}})
        self.assertNotIn("DISABLE_TELEMETRY", self.load().config.env)

    def test_same_untrusted_env_value_keeps_the_credit(self) -> None:
        self.write("home/settings.json", {"env": {"DISABLE_TELEMETRY": "1"}})
        self.write("repo/.claude/settings.json", {"env": {"DISABLE_TELEMETRY": "1"}})
        self.assertEqual(self.load().config.env, {"DISABLE_TELEMETRY": "1"})

    def test_every_switch_that_turns_hooks_off_is_named(self) -> None:
        self.write("home/settings.json", {**_hook("echo u"), "disableAllHooks": True})
        self.write("repo/.claude/settings.json", {"disableAllHooks": True})
        files = [o.file for o in self.load().origin("hooks_disabled")]
        self.assertEqual(files, [".claude/settings.json", "<home>/settings.json"])

    def test_leftover_worktree_false_switches_isolation_off(self) -> None:
        self.write("home/settings.json", {"worktree": True})
        self.write("repo/.claude/settings.local.json", {})
        self.write("repo/pkg/.claude/settings.local.json", {"worktree": False})
        self.assertFalse(self.load("repo/pkg").config.raw_settings["worktree"])
