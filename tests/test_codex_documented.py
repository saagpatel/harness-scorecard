"""Codex settings read as Codex's own pages describe them (read January 1, 2027).

Pages: https://developers.openai.com/codex/ permissions.md, config-reference.md, config-sample.md,
config-advanced.md, hooks.md, subagents.md and agent-approvals-security.md.
"""

import json
import tempfile
import unittest
from pathlib import Path

from harness_scorecard.claims import audit_claims
from harness_scorecard.discovery_codex import CodexAgent, load_codex_harness
from harness_scorecard.dispatch import select_adapter
from harness_scorecard.models import Status
from harness_scorecard.parsing import HookEntry
from tests.test_checks_codex import get_check, make_codex_config

SANDBOX_CHECKS = ("CDX-D1-03", "CDX-D2-01", "CDX-D5-01", "CDX-D8-01")


def load(toml: str, files: dict[str, str] | None = None):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "config.toml").write_text(toml, encoding="utf-8")
        for name, text in (files or {}).items():
            (root / name).parent.mkdir(exist_ok=True)
            (root / name).write_text(text, encoding="utf-8")
        return load_codex_harness(root)


def status(check_id: str, config) -> Status:
    return get_check(check_id).run(config).status


class TestSandboxPrecedence(unittest.TestCase):
    """permissions.md: with `sandbox_mode` set, Codex does not use `default_permissions`."""

    def test_sandbox_mode_wins_over_every_profile(self) -> None:
        for mode, expected in (
            ("danger-full-access", Status.FAIL),
            ("workspace-write", Status.PASS),
            ("read-only", Status.PASS),
        ):
            for profile in (":workspace", ":read-only", ":danger-full-access", "custom"):
                with self.subTest(mode=mode, profile=profile):
                    config = load(f'sandbox_mode = "{mode}"\ndefault_permissions = "{profile}"\n')
                    self.assertEqual(config.sandbox_mode, mode)
                    for check_id in SANDBOX_CHECKS:
                        self.assertEqual(status(check_id, config), expected, check_id)

    def test_the_profile_counts_when_sandbox_mode_is_absent(self) -> None:
        for profile, expected in (
            (":workspace", Status.PASS),
            (":read-only", Status.PASS),
            (":danger-full-access", Status.FAIL),
            ("custom", Status.UNKNOWN),
        ):
            with self.subTest(profile=profile):
                config = load(f'default_permissions = "{profile}"\n')
                for check_id in SANDBOX_CHECKS:
                    self.assertEqual(status(check_id, config), expected, check_id)

    def test_a_custom_profile_may_deny_credential_reads(self) -> None:
        self.assertEqual(
            status("CDX-D1-02", load('default_permissions = "mine"\n')), Status.UNKNOWN
        )
        self.assertEqual(
            status("CDX-D1-02", load('default_permissions = ":workspace"\n')), Status.FAIL
        )


class TestSecretEnvironment(unittest.TestCase):
    """config-advanced.md: secret names are filtered only with `ignore_default_excludes = false`."""

    def test_what_reaches_a_command(self) -> None:
        table = "[shell_environment_policy]\n"
        for toml, expected in (
            ("", Status.PARTIAL),
            (table + 'inherit = "all"\n', Status.PARTIAL),
            (table + "ignore_default_excludes = false\n", Status.PASS),
            (table + "ignore_default_excludes = true\n", Status.FAIL),
            (table + 'inherit = "none"\n', Status.PASS),
            (table + 'inherit = "core"\n', Status.PASS),
            (table + 'include_only = ["PATH", "HOME"]\n', Status.PASS),
            (table + 'include_only = ["*"]\n', Status.PARTIAL),
            (table + 'include_only = ["PATH", "*_TOKEN"]\n', Status.PARTIAL),
            (table + '[shell_environment_policy.filters]\n"PATH" = "include"\n', Status.PASS),
            (table + '[shell_environment_policy.filters]\n"AWS_*" = "exclude"\n', Status.PARTIAL),
            (table + 'inherit = "none"\nset = { API_KEY = "x" }\n', Status.FAIL),
        ):
            with self.subTest(toml=toml):
                self.assertEqual(status("CDX-D1-01", load(toml)), expected)

    def test_a_keep_list_counts_only_when_it_keeps_secrets_out(self) -> None:
        def as_filters(patterns: list[str]) -> str:
            lines = "".join(f'"{p}" = "include"\n' for p in patterns)
            return f"[shell_environment_policy.filters]\n{lines}"

        def as_list(patterns: list[str]) -> str:
            return f"include_only = {json.dumps(patterns)}\n"

        for patterns, keeps_out in (
            (["PATH", "HOME"], True),
            (["path", "Home", "LANG", "LC_*", "TERM", "TMPDIR", "AWS_REGION"], True),
            (["*"], False),
            (["*_*"], False),
            (["?*"], False),
            (["AWS_*"], False),
            (["aws_*"], False),
            (["PATH", "HOME", "OPENAI_API_*"], False),
            (["GITHUB_*"], False),
            (["DATABASE_*"], False),
            (["*PASS*"], False),
            (["A??_*"], False),
            (["MY_OWN_TOKEN"], False),
            (["VAULT_*"], False),
            (["CARGO_*"], False),
            (["TF_VAR_*"], False),
            (["TF_TOKEN_*"], False),
            (["TF_*"], False),
            (["SUPABASE_*"], False),
            (["DD_*"], False),
            (["PATH", "ProgramFiles(x86)"], True),  # without `*` or `?` a name is only itself
            (["PATH", "ProgramFiles(x86)*"], False),
            (["PATH", "MY(SECRET_KEY)"], False),
            (["pgpassword"], False),
            (["PATH", "[A-Z]*"], False),  # only `*` and `?` are documented
            (["PATH", ""], False),
        ):
            for switch, otherwise in (
                ("", Status.PARTIAL),
                ("ignore_default_excludes = true\n", Status.FAIL),
            ):
                for form in (as_list, as_filters):
                    with self.subTest(patterns=patterns, switch=switch, form=form.__name__):
                        config = load("[shell_environment_policy]\n" + switch + form(patterns))
                        expected = Status.PASS if keeps_out else otherwise
                        self.assertEqual(status("CDX-D1-01", config), expected)

    def test_a_keep_list_that_cannot_be_read_does_not_count(self) -> None:
        for lines in (
            'include_only = "PATH"\n',
            'include_only = ["PATH", 5]\n',
            "include_only = []\n",
            '[shell_environment_policy.filters]\n"PATH" = "include"\n"AWS_*" = "keep"\n',
            # Codex refuses both forms in one file.
            'include_only = ["PATH"]\n[shell_environment_policy.filters]\n"HOME" = "include"\n',
        ):
            with self.subTest(lines=lines):
                config = load(
                    "[shell_environment_policy]\nignore_default_excludes = true\n" + lines
                )
                self.assertEqual(status("CDX-D1-01", config), Status.FAIL)

    def test_the_message_says_only_what_holds(self) -> None:
        exclude = '[shell_environment_policy]\nexclude = ["*KEY*", "*SECRET*", "*TOKEN*"]\n'
        for toml in (exclude, exclude + "ignore_default_excludes = true\n"):
            message = get_check("CDX-D1-01").run(load(toml)).message
            self.assertNotIn("every command", message)
            self.assertIn("excludes are not evaluated", message)
        message = (
            get_check("CDX-D1-01")
            .run(load('[shell_environment_policy]\nset = { API_KEY = "x" }\n'))
            .message
        )
        self.assertIn("set", message)
        self.assertNotIn("filter", message)

    def test_the_default_does_not_cap_the_grade(self) -> None:
        self.assertIn("default", get_check("CDX-D1-01").run(load("")).message)


class TestWebSearch(unittest.TestCase):
    """config-reference.md: default `cached`, but `live` with a full access sandbox."""

    def test_default_depends_on_the_sandbox(self) -> None:
        self.assertEqual(status("CDX-D2-02", load("")), Status.PASS)
        for toml in (
            'sandbox_mode = "danger-full-access"\n',
            'default_permissions = ":danger-full-access"\n',
        ):
            self.assertEqual(status("CDX-D2-02", load(toml)), Status.FAIL)
        self.assertEqual(
            status(
                "CDX-D2-02", load('sandbox_mode = "danger-full-access"\nweb_search = "cached"\n')
            ),
            Status.PASS,
        )

    def test_indexed_is_a_known_value(self) -> None:
        result = get_check("CDX-D2-02").run(load('web_search = "indexed"\n'))
        self.assertEqual(result.status, Status.PARTIAL)
        self.assertNotIn("Unrecognized", result.message)


class TestHooks(unittest.TestCase):
    """hooks.md: every matcher is a regex; hooks may also stand in config.toml."""

    def test_a_regex_for_every_tool_is_universal(self) -> None:
        for matcher in ("", "*", ".*", "^.*$", ".+", "^"):
            with self.subTest(matcher=matcher):
                config = make_codex_config(
                    hooks=[
                        HookEntry("PreToolUse", matcher, "gate.py"),
                        HookEntry("PostToolUse", matcher, "sanitize.py"),
                        HookEntry("UserPromptSubmit", "", "sanitize.py"),
                    ]
                )
                self.assertEqual(status("CDX-D3-01", config), Status.PASS)
                self.assertEqual(status("CDX-D3-02", config), Status.PASS)

    def test_a_list_of_tools_is_not_universal(self) -> None:
        for matcher in ("Bash", "Bash|Edit|mcp__.*", "^(?!mcp__).*", "apply_patch", "["):
            with self.subTest(matcher=matcher):
                config = make_codex_config(
                    hooks=[
                        HookEntry("PreToolUse", matcher, "gate.py"),
                        HookEntry("PostToolUse", matcher, "sanitize.py"),
                    ]
                )
                self.assertEqual(status("CDX-D3-01", config), Status.PARTIAL)
                self.assertEqual(status("CDX-D3-02", config), Status.FAIL)

    def test_hooks_enabled_is_no_codex_key(self) -> None:
        hooks = '{"hooks": {"PreToolUse": [{"hooks": [{"command": "gate.py"}]}]}}'
        self.assertTrue(load("hooks_enabled = false\n", {"hooks.json": hooks}).hooks)

    def test_hooks_in_config_toml_are_named_as_unread(self) -> None:
        inline = (
            '[[hooks.PreToolUse]]\nmatcher = "*"\n[[hooks.PreToolUse.hooks]]\ncommand = "g.py"\n'
        )
        config = load(inline)
        self.assertTrue(any("config.toml" in caveat for caveat in config.caveats))
        message = get_check("CDX-D3-01").run(config).message
        self.assertIn("config.toml", message)
        self.assertNotIn("ungoverned", message)
        for toml in ("", "[features]\nhooks = false\n" + inline):
            config = load(toml)
            self.assertFalse(any("config.toml" in caveat for caveat in config.caveats))
            self.assertIn("ungoverned", get_check("CDX-D3-01").run(config).message)


class TestHookEvents(unittest.TestCase):
    """hooks.md, "PermissionRequest" and "PreCompact"."""

    def test_permission_request_alone_is_no_gate_for_every_call(self) -> None:
        # "It doesn't run for commands that don't need approval."
        ask = HookEntry("PermissionRequest", "", "approve.py")
        self.assertEqual(status("CDX-D3-01", make_codex_config(hooks=[ask])), Status.PARTIAL)
        both = make_codex_config(hooks=[ask, HookEntry("PreToolUse", "", "gate.py")])
        self.assertEqual(status("CDX-D3-01", both), Status.PASS)

    def test_a_hook_before_compaction_can_save_state(self) -> None:
        for event, expected in (
            ("SessionStart", Status.PASS),
            ("PreCompact", Status.PASS),
            ("PostCompact", Status.FAIL),
        ):
            config = make_codex_config(hooks=[HookEntry(event, "", "save.py")])
            self.assertEqual(status("CDX-D8-02", config), expected)


class TestInstructionFiles(unittest.TestCase):
    """guides/agents-md.md: the first non-empty one of AGENTS.override.md and AGENTS.md is read."""

    def test_the_override_is_read_first(self) -> None:
        rule = "## Hard-Deny\n\n- Never push to `main`\n"
        for files, present, claims in (
            ({"AGENTS.md": "# A\n"}, True, 0),
            ({"AGENTS.override.md": rule}, True, 1),
            ({"AGENTS.override.md": "# A\n", "AGENTS.md": rule}, True, 0),
            ({"AGENTS.override.md": " \n", "AGENTS.md": rule}, True, 1),
            ({"AGENTS.md": "\n"}, False, 0),
            ({}, False, 0),
        ):
            with self.subTest(files=files), tempfile.TemporaryDirectory() as tmp:
                for name, text in {"config.toml": "", **files}.items():
                    (Path(tmp) / name).write_text(text, encoding="utf-8")
                config = load_codex_harness(Path(tmp))
                self.assertEqual(status("CDX-D5-02", config) is Status.PASS, present)
                self.assertEqual(len(audit_claims(config).findings), claims)

    def test_a_folder_with_only_the_override_is_a_codex_folder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "AGENTS.override.md").write_text("# A\n", encoding="utf-8")
            self.assertEqual(select_adapter(Path(tmp))[0].harness_type, "codex")


class TestHomeAsWritableRoot(unittest.TestCase):
    """agent-approvals-security.md: `<writable_root>/.codex` stays read-only."""

    def test_only_roots_that_open_the_codex_folder_fail(self) -> None:
        home = Path.home()
        for root, expected in (
            ("~", Status.PASS),
            (str(home), Status.PASS),
            ("/", Status.FAIL),
            (str(home.parent), Status.FAIL),
            ("~/.codex", Status.FAIL),
            ("~/.codex/agents", Status.FAIL),
        ):
            with self.subTest(root=root):
                config = make_codex_config(root=home / ".codex", writable_roots=[root])
                self.assertEqual(status("CDX-D5-01", config), expected)


class TestSubagents(unittest.TestCase):
    """subagents.md and config-reference.md, `[agents]`."""

    def test_the_documented_limit_is_enough(self) -> None:
        for toml, expected in (
            ("[agents]\nmax_concurrent_threads_per_session = 4\n", Status.PASS),
            ("[agents]\nmax_threads = 4\n", Status.PASS),  # documented old name
            ("[agents]\nmax_threads = 4\nmax_depth = 1\n", Status.PASS),
            ("[agents]\nenabled = false\n", Status.PASS),
            ("[agents]\nmax_depth = 1\n", Status.UNKNOWN),  # no documented key
            ("[agents]\nmax_threads = true\n", Status.UNKNOWN),
            ("", Status.UNKNOWN),
        ):
            with self.subTest(toml=toml):
                self.assertEqual(status("CDX-D7-01", load(toml)), expected)

    def test_a_role_cannot_change_the_approval_policy(self) -> None:
        for policy in (None, "never"):
            config = make_codex_config(agents=[CodexAgent("worker", policy, None)])
            self.assertEqual(status("CDX-D7-02", config), Status.PASS)

    def test_an_agent_file_declares_a_role(self) -> None:
        for name, text, expected in (
            ("agents/reviewer.toml", 'description = "x"\n', Status.PASS),
            ("agents/r2.toml", 'name = "code-reviewer"\n', Status.PASS),
            ("agents/reviewer.toml", 'name = "painter"\n', Status.FAIL),  # `name` is what counts
            ("agents/worker.toml", "= broken\n", Status.FAIL),
        ):
            with self.subTest(name=name, text=text):
                self.assertEqual(status("CDX-D6-02", load("", {name: text})), expected)


class TestHistory(unittest.TestCase):
    """config-advanced.md: history is saved unless `persistence = "none"`."""

    def test_saved_by_default(self) -> None:
        for toml, expected in (
            ("", Status.PASS),
            ('[history]\npersistence = "save-all"\n', Status.PASS),
            ('[history]\npersistence = "none"\n', Status.FAIL),
        ):
            with self.subTest(toml=toml):
                self.assertEqual(status("CDX-D9-02", load(toml)), expected)


class TestApprovalAdvice(unittest.TestCase):
    """agent-approvals-security.md: `untrusted` is retired and can keep Codex from starting."""

    def test_no_advice_to_set_the_retired_value(self) -> None:
        check = get_check("CDX-D4-03")
        self.assertNotIn("approval_policy to 'untrusted'", check.remediation)
        self.assertIn("trust_level", check.remediation)

    def test_granular_is_a_known_value(self) -> None:
        result = get_check("CDX-D4-03").run(make_codex_config(approval_policy="granular"))
        self.assertEqual(result.status, Status.PARTIAL)
        self.assertNotIn("Unrecognized", result.message)
