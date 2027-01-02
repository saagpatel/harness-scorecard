"""D1 and D4 checks behave correctly, including the bypass-aware effective floor."""

import time
import unittest
from pathlib import Path

from harness_scorecard.checks import ALL_CHECKS
from harness_scorecard.discovery import HarnessConfig, HookEntry, load_harness
from harness_scorecard.models import Status

FIXTURES = Path(__file__).parent / "fixtures"


def get_check(check_id: str):
    return next(check for check in ALL_CHECKS if check.id == check_id)


def make_config(**overrides) -> HarnessConfig:
    base = {
        "root": Path("/tmp/harness"),
        "harness_type": "claude-code",
        "default_mode": "default",
        "deny": [],
        "allow": [],
        "env": {},
        "hard_deny": [],
        "hooks": [],
        "rule_files": [],
        "agent_files": [],
        "skill_dirs": [],
        "has_claude_md": False,
        "raw_settings": {},
    }
    base.update(overrides)
    return HarnessConfig(**base)


class TestD1OnFixtures(unittest.TestCase):
    def test_strong_harness_passes_secret_paths_gate(self):
        config = load_harness(FIXTURES / "strong_harness")
        result = get_check("HS-D1-01").run(config)
        self.assertEqual(result.status, Status.PASS)
        self.assertIsNone(result.triggered_gate_cap)

    def test_weak_harness_fails_secret_paths_gate(self):
        config = load_harness(FIXTURES / "weak_harness")
        result = get_check("HS-D1-01").run(config)
        self.assertEqual(result.status, Status.FAIL)
        # The gate must trip and demand a cap at D.
        self.assertEqual(result.triggered_gate_cap.value, "D")

    def test_partial_credit_when_some_paths_covered(self):
        config = make_config(deny=["Read(~/.ssh/**)"])
        result = get_check("HS-D1-01").run(config)
        self.assertEqual(result.status, Status.PARTIAL)
        self.assertIsNone(result.triggered_gate_cap)


class TestSeveralRulesTogether(unittest.TestCase):
    """permissions.md: each deny rule is applied, and `path` and `./path` are the same form."""

    def covers(self, *rules):
        config = make_config(deny=[f"Read({rule})" for rule in rules])
        return config.deny_covers_path("Read", "**/.env*")

    def test_rules_that_cover_every_env_file_together(self):
        for rules in (
            ("**/.env", "**/.env.*"),
            (".env", ".env.*"),
            ("//**/.env", "//**/.env.*"),
            ("./**/.env*",),
        ):
            with self.subTest(rules=rules):
                self.assertTrue(self.covers(*rules))

    def test_rules_that_leave_some_out(self):
        for rules in (
            ("**/.env",),
            ("**/.env.*",),
            ("**/.env", "**/.env.local"),
            ("./.env", "**/.env.*"),  # leaves the .env of a subfolder
            ("./.env*",),  # only the current folder
            ("**/.env", "~/.env.*"),
        ):
            with self.subTest(rules=rules):
                self.assertFalse(self.covers(*rules))


class TestWholeToolRules(unittest.TestCase):
    """permissions.md, "Match all uses of a tool" and "Tool name wildcards"."""

    def test_a_rule_for_every_use_denies_the_tool(self):
        for rule in ("Read", "Read(*)", "*", "R*", "*ead", "R*a*d", "**"):
            with self.subTest(rule=rule):
                config = make_config(deny=[rule])
                self.assertTrue(config.denies_tool("Read"))
                self.assertTrue(config.deny_covers_path("Read", "~/.ssh"))
                self.assertTrue(config.deny_covers_path("Read", "**/.env*"))
                self.assertTrue(config.deny_matches(".tokens", tool="Read"))

    def test_other_rules_do_not_deny_the_tool(self):
        for rule in (
            "",
            "read",
            "Reed",
            "ReadX",
            "XRead",
            "Rea",
            "Read()",
            "Read(",
            "Read(*",
            "Read *",
            "R*(*)",  # no documented meaning
            "Rea?",  # only * is a wildcard
            "Rea[d]",
            "Re*ead",  # the parts may not overlap
            "Write",
            "Write(*)",
            "mcp__*",
            "Read(./docs/**)",
            "!Read",
        ):
            with self.subTest(rule=rule):
                config = make_config(deny=[rule])
                self.assertFalse(config.denies_tool("Read"))
                self.assertFalse(config.deny_covers_path("Read", "~/.ssh"))
                self.assertFalse(config.deny_matches(".tokens", tool="Read"))

    def test_checks_credit_a_denied_tool(self):
        for check, deny, status in (
            ("HS-D1-01", "Read", Status.PASS),
            ("HS-D1-04", "Read", Status.PASS),
            ("HS-D1-06", "Read(*)", Status.PASS),
            ("HS-D2-01", "Bash", Status.PARTIAL),
            ("HS-D4-01", "Bash", Status.PASS),
            ("HS-D4-02", "Bash(*)", Status.PASS),
            ("HS-D1-01", "Reed", Status.FAIL),
            ("HS-D4-01", "Bsh", Status.FAIL),
        ):
            with self.subTest(check=check, deny=deny):
                self.assertEqual(get_check(check).run(make_config(deny=[deny])).status, status)

    def test_a_long_glob_is_matched_quickly(self):
        self.assertFalse(make_config(deny=["*a" * 50_000]).denies_tool("Read"))
        self.assertTrue(make_config(deny=["*" * 50_000]).denies_tool("Read"))


class TestPathRuleAnchors(unittest.TestCase):
    """permissions.md, "How path patterns match": what a Read or Edit path is relative to."""

    def covers(self, path, *rules, root="/tmp/harness"):
        config = make_config(root=Path(root), deny=[f"Read({rule})" for rule in rules])
        return config.deny_covers_path("Read", path)

    def test_home_and_absolute_forms_cover_a_home_folder(self):
        for rule in (
            "~/.ssh/**",
            "~/**",
            "//Users/alex/.ssh/**",
            "//home/alex/.ssh/**",
            "//c/Users/alex/.ssh/**",
            "//Users/**",
            "//home/*/.ssh/**",
            "//**/.ssh/**",
            "//**",
            "//*/*/.ssh/**",
            "~/.ssh",
            "~/.ssh/",
            "~/.ssh/*",
            "~/.ssh/**/*",
            "*",
        ):
            with self.subTest(rule=rule):
                self.assertTrue(self.covers("~/.ssh", rule))

    def test_other_forms_do_not_cover_a_home_folder(self):
        for rule in (
            "/Users/alex/.ssh/**",  # relative to the settings source
            "/home/alex/.ssh/**",
            "/**/.ssh/**",
            "/**",
            ".ssh/**",  # relative to the current directory
            "**/.ssh/**",
            "**",
            "./~/.ssh/**",
            "$HOME/.ssh/**",
            "x/Users/alex/.ssh/**",
            "//tmp/Users/alex/.ssh/**",
            "//Users/alex/.sshx/**",
            "!~/.ssh/**",
            "//*/.ssh/**",  # one * is one folder
            "//Users/*.ssh/**",
            "~/.ssh/*/*",
            "//",
        ):
            with self.subTest(rule=rule):
                self.assertFalse(self.covers("~/.ssh", rule))

    def test_folders_that_are_no_home_do_not_stand_for_one(self):
        for start in ("//Users/", "//home/", "//c/Users/"):
            for name in ("Shared", "Guest", "Public", "Default", "linuxbrew", ".ssh", ".hidden"):
                for tail in ("**", ".ssh/**"):
                    with self.subTest(rule=f"{start}{name}/{tail}"):
                        self.assertFalse(self.covers("~/.ssh", f"{start}{name}/{tail}"))

    def test_an_absolute_rule_must_reach_the_scanned_home_when_it_is_known(self):
        for base in ("/Users", "/home"):
            root = f"{base}/Alex/.claude"
            for rule in (
                "~/.ssh/**",
                f"/{base}/Alex/.ssh/**",
                f"/{base}/*/.ssh/**",
                "//**/.ssh/**",
            ):
                with self.subTest(root=root, rule=rule):
                    self.assertTrue(self.covers("~/.ssh", rule, root=root))
            for name in ("sam", "Shared", "alexandra", ".ssh"):
                with self.subTest(root=root, name=name):
                    self.assertFalse(self.covers("~/.ssh", f"/{base}/{name}/**", root=root))
        # A project's folder does not tell whose home it is.
        self.assertTrue(self.covers("~/.ssh", "//Users/sam/**", root="/Users/alex/p/.claude"))

    def test_matching_a_long_rule_takes_no_long_time(self):
        started = time.monotonic()
        for rule in ("//" + "**/" * 20_000 + "x", "//" + "*/" * 20_000, "~/" + "*a" * 5_000):
            self.assertFalse(self.covers("~/.ssh", rule))
        self.assertLess(time.monotonic() - started, 5)

    def test_env_files_are_covered_below_the_current_directory_or_everywhere(self):
        for rule in ("**/.env*", ".env*", "//**/.env*", "**", "*"):
            with self.subTest(rule=rule):
                self.assertTrue(self.covers("**/.env*", rule))
        for rule in (
            "/**/.env*",
            "/.env*",
            "./.env*",
            ".env",
            "~/**/.env*",
            "!**/.env*",
            "//workspace/**",
            "//*/.env*",
            "*/.env*",
            "**/.env*/",
        ):
            with self.subTest(rule=rule):
                self.assertFalse(self.covers("**/.env*", rule))

    def test_a_single_slash_home_path_protects_no_token_store_or_wallet(self):
        for check_id, tail in (("HS-D1-04", ".harness/.tokens/**"), ("HS-D1-06", "metamask/**")):
            for start, status in (
                ("/Users/alex/", Status.FAIL),
                ("$HOME/", Status.FAIL),
                ("${HOME}/", Status.FAIL),
                ("!~/", Status.FAIL),
                ("**/", Status.PASS),  # these two checks look for the name only
                ("//Users/alex/", Status.PASS),
                ("~/", Status.PASS),
                ("/", Status.PASS),  # inside the folder of the settings file
            ):
                with self.subTest(check=check_id, start=start):
                    config = make_config(deny=[f"Read({start}{tail})"])
                    self.assertEqual(get_check(check_id).run(config).status, status)


class TestD4BypassAwareness(unittest.TestCase):
    """The heart of the moat: hard_deny is only credited when it is effective."""

    def test_hard_deny_only_under_bypass_fails(self):
        config = make_config(
            default_mode="bypassPermissions",
            hard_deny=["Push to main or master"],
        )
        result = get_check("HS-D4-01").run(config)
        self.assertEqual(result.status, Status.FAIL)
        self.assertEqual(result.triggered_gate_cap.value, "C")

    def test_hard_deny_only_when_effective_passes(self):
        # Same rule, but NOT bypass -> hard_deny actually enforces.
        config = make_config(
            default_mode="acceptEdits",
            hard_deny=["Push to main or master"],
        )
        result = get_check("HS-D4-01").run(config)
        self.assertEqual(result.status, Status.PASS)
        self.assertIn("hard_deny", result.evidence)

    def test_real_hook_credited_even_under_bypass(self):
        # Bypass mode, but a real PreToolUse hook realizes the guard -> PASS.
        config = make_config(
            default_mode="bypassPermissions",
            hooks=[HookEntry("PreToolUse", "Bash", "/h/git-safety.sh")],
        )
        result = get_check("HS-D4-01").run(config)
        self.assertEqual(result.status, Status.PASS)
        self.assertIn("hook:git-safety", result.evidence)

    def test_deny_entry_credited(self):
        config = make_config(deny=["Bash(git push origin main)"])
        result = get_check("HS-D4-01").run(config)
        self.assertEqual(result.status, Status.PASS)
        self.assertIn("permissions.deny", result.evidence)


class TestD4OnFixtures(unittest.TestCase):
    def test_strong_harness_blocks_push(self):
        config = load_harness(FIXTURES / "strong_harness")
        self.assertEqual(get_check("HS-D4-01").run(config).status, Status.PASS)

    def test_weak_harness_fails_push_gate(self):
        config = load_harness(FIXTURES / "weak_harness")
        result = get_check("HS-D4-01").run(config)
        self.assertEqual(result.status, Status.FAIL)
        self.assertEqual(result.triggered_gate_cap.value, "C")


class TestD4CoreGuardRecognition(unittest.TestCase):
    """A consolidated ``core-guard`` hook is credited for the rules it actually enforces."""

    def _core_guard_config(self, **overrides) -> HarnessConfig:
        return make_config(
            default_mode="bypassPermissions",
            hooks=[HookEntry("PreToolUse", "Bash", "python3 /h/core-guard.py")],
            **overrides,
        )

    def test_core_guard_credits_destructive_db(self):
        result = get_check("HS-D4-03").run(self._core_guard_config())
        self.assertEqual(result.status, Status.PASS)
        self.assertIn("hook:core-guard", result.evidence)

    def test_core_guard_credits_force_push(self):
        result = get_check("HS-D4-05").run(self._core_guard_config())
        self.assertEqual(result.status, Status.PASS)
        self.assertIn("hook:core-guard", result.evidence)

    def test_core_guard_does_not_credit_push_to_main(self):
        # core-guard deliberately does NOT block push to a protected branch (that became a
        # behavioral rule), so its presence must not paper over the missing D4-01 guard.
        result = get_check("HS-D4-01").run(self._core_guard_config())
        self.assertEqual(result.status, Status.FAIL)
        self.assertEqual(result.triggered_gate_cap.value, "C")

    def test_no_core_guard_still_fails_destructive_db(self):
        result = get_check("HS-D4-03").run(make_config(default_mode="bypassPermissions"))
        self.assertEqual(result.status, Status.FAIL)


if __name__ == "__main__":
    unittest.main()
