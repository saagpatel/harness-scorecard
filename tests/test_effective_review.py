"""Review round for the effective loader: each case failed on the first version."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from harness_scorecard.effective import load_effective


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

    def test_a_value_that_is_not_a_boolean_never_leaves_hooks_on(self) -> None:
        self.write("home/settings.json", _hook("echo user"))
        for bad in ("false", 0, "no"):
            with self.subTest(bad=bad):
                self.write("repo/.claude/settings.json", {"disableAllHooks": bad})
                eff = self.load()
                self.assertEqual(eff.config.hooks, [])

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

    def test_hook_without_a_real_command_is_not_registered(self) -> None:
        bad = {"hooks": {"Stop": [{"hooks": [{"command": None}, {"command": ""}, {"command": 5}]}]}}
        self.write("home/settings.json", bad)
        self.assertEqual(self.load().config.hooks, [])


class TestListsAndScalars(_Stack):
    def test_ask_and_additional_directories_merge(self) -> None:
        self.write(
            "home/settings.json",
            {"permissions": {"ask": ["Read"], "additionalDirectories": ["/a"]}},
        )
        self.write(
            "repo/.claude/settings.local.json",
            {"permissions": {"ask": ["Bash"], "additionalDirectories": ["/b"]}},
        )
        perms = self.load().config.raw_settings["permissions"]
        self.assertEqual(perms["ask"], ["Read", "Bash"])
        self.assertEqual(perms["additionalDirectories"], ["/a", "/b"])

    def test_shared_additional_directories_wait_for_trust(self) -> None:
        self.write("home/settings.json", {"permissions": {"additionalDirectories": ["/a"]}})
        self.write("repo/.claude/settings.json", {"permissions": {"additionalDirectories": ["/b"]}})
        eff = self.load()
        self.assertEqual(eff.config.raw_settings["permissions"]["additionalDirectories"], ["/a"])
        self.assertEqual([t.rule for t in eff.only_if_trusted], ["/b"])

    def test_scalars_keep_precedence_and_restrictive_booleans_stay(self) -> None:
        self.write(
            "home/settings.json",
            {"model": "a", "permissions": {"blockReadsOutsideWorkingDirectories": True, "x": 1}},
        )
        self.write(
            "repo/.claude/settings.local.json",
            {"model": "b", "permissions": {"blockReadsOutsideWorkingDirectories": False, "x": 2}},
        )
        eff = self.load()
        self.assertEqual(eff.config.raw_settings["model"], "b")
        perms = eff.config.raw_settings["permissions"]
        self.assertTrue(perms["blockReadsOutsideWorkingDirectories"] is True)
        self.assertEqual(perms["x"], 2)

    def test_wrong_types_earn_nothing(self) -> None:
        self.write(
            "home/settings.json",
            {
                "permissions": {
                    "deny": ["Bash(a)", True, 5, "", None],
                    "ask": "Bash",
                    "defaultMode": "bypassPermissions",
                },
                "env": {"DISABLE_TELEMETRY": True, "OTHER": "1"},
            },
        )
        self.write("repo/.claude/settings.local.json", {"permissions": {"defaultMode": "yolo"}})
        eff = self.load()
        self.assertEqual(eff.config.deny, ["Bash(a)"])
        self.assertNotIn("ask", eff.config.raw_settings["permissions"])
        self.assertEqual(eff.config.env, {"OTHER": "1"})
        self.assertEqual(eff.config.default_mode, "bypassPermissions")

    def test_auto_mode_and_env_from_the_shared_file_are_not_credited(self) -> None:
        self.write("home/settings.json", {})
        self.write(
            "repo/.claude/settings.json",
            {"autoMode": {"hard_deny": ["rm"]}, "env": {"DISABLE_TELEMETRY": "1"}},
        )
        eff = self.load()
        self.assertEqual(eff.config.hard_deny, [])
        self.assertEqual(eff.config.env, {})
        self.assertEqual(eff.ignored[0].key, "autoMode")
        self.assertEqual([t.rule for t in eff.only_if_trusted], ["DISABLE_TELEMETRY"])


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
