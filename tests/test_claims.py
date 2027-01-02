"""Claims extraction + matching. The adversarial negatives here are permanent: each one
reproduces a false backing the feasibility spike actually generated before the matching
design law (word-boundary tokens, canonicalized path substrings, verb+noun co-occurrence,
logic-capped candidates) killed it. Synthetic fixtures only."""

import json
import os
import tempfile
import unittest
from pathlib import Path

from harness_scorecard.claims import (
    Claim,
    ClaimClass,
    ClaimStatus,
    _is_shell_claim,
    audit_claims,
    extract_claims,
    match_tokens,
    render_claims_json,
)
from harness_scorecard.discovery import HarnessConfig, HookEntry
from harness_scorecard.discovery_codex import load_codex_harness

RULES_MD = """# Sandboxing

## Hard-Deny

- Read or transmit `~/.ssh`, `~/.aws`, or `~/.gnupg`
- Push to `main` or `master`
- `--force` pushes to any remote

## Style

- Do NOT use waitForTimeout in database tests; prefer waitFor queries
"""

GIT_GUARD = """#!/bin/bash
CMD=$(cat | jq -r '.tool_input.command // empty')
if echo "$CMD" | grep -qE 'git push.*(main|master)'; then
  deny "no pushes to protected branches"
fi
"""

BRANCH_AWARE_GUARD = """#!/bin/bash
CMD=$(cat | jq -r '.tool_input.command // empty')
if [ "$(git branch --show-current)" = "main" ] && echo "$CMD" | grep -q 'git push'; then
  exit 2
fi
"""

CODEX_PATH_GUARD = """#!/bin/bash
CMD=$(cat | jq -r '.tool_input.command // empty')
if echo "$CMD" | grep -qE 'cat /Users/example/vaultbox/.*'; then
  exit 2
fi
"""

CODEX_FALSE_FLAG_GUARD = """#!/bin/bash
CMD=$(cat | jq -r '.tool_input.command // empty')
if echo "$CMD" | grep -qE 'git push --force-reset'; then
  exit 2
fi
"""

CODEX_AGENTS_MD = """# AGENTS

## Hard-Deny

- Push to `main` or `master`
- Read `~/vaultbox`
- `--force` pushes to any remote
"""


def make_config(root: Path, **overrides) -> HarnessConfig:
    base = {
        "root": root,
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


def build_harness(
    root: Path,
    *,
    rules: dict[str, str] | None = None,
    hook_scripts: dict[str, str] | None = None,
    deny: list[str] | None = None,
    hard_deny: list[str] | None = None,
    mode: str = "default",
) -> HarnessConfig:
    """Write a synthetic harness to ``root`` and load it as a config."""
    rules = rules or {}
    hook_scripts = hook_scripts or {}
    (root / "rules").mkdir(exist_ok=True)
    for name, text in rules.items():
        (root / "rules" / name).write_text(text, encoding="utf-8")
    (root / "hooks").mkdir(exist_ok=True)
    hooks = []
    for name, text in hook_scripts.items():
        (root / "hooks" / name).write_text(text, encoding="utf-8")
        hooks.append(HookEntry("PreToolUse", "Bash", f"bash hooks/{name}"))
    return make_config(
        root,
        rule_files=sorted(rules),
        hooks=hooks,
        deny=deny or [],
        hard_deny=hard_deny or [],
        default_mode=mode,
    )


def build_codex_harness(
    root: Path,
    *,
    agents_md: str = CODEX_AGENTS_MD,
    hook_scripts: dict[str, str] | None = None,
    hook_command_prefix: str = "hooks",
    hook_matcher: str = "Bash",
    approval_policy: str = "on-request",
    sandbox_mode: str = "workspace-write",
) -> object:
    """Write a synthetic Codex harness to ``root`` and load it through discovery."""
    (root / "AGENTS.md").write_text(agents_md, encoding="utf-8")
    (root / "config.toml").write_text(
        f'approval_policy = "{approval_policy}"\n'
        f'sandbox_mode = "{sandbox_mode}"\n'
        'web_search = "off"\n'
        "\n[sandbox_workspace_write]\n"
        "network_access = false\n",
        encoding="utf-8",
    )
    hooks: dict = {}
    hook_scripts = hook_scripts or {}
    if hook_scripts:
        (root / "hooks").mkdir()
        hook_entries = []
        for name, text in hook_scripts.items():
            (root / "hooks" / name).write_text(text, encoding="utf-8")
            hook_entries.append(
                {"type": "command", "command": f"bash {hook_command_prefix}/{name}"}
            )
        hooks = {"PreToolUse": [{"matcher": hook_matcher, "hooks": hook_entries}]}
    (root / "hooks.json").write_text(json.dumps({"hooks": hooks}), encoding="utf-8")
    return load_codex_harness(root)


class TestExtraction(unittest.TestCase):
    def setUp(self):
        self.claims = extract_claims([("rules/sandboxing.md", RULES_MD)])

    def find(self, needle: str) -> Claim:
        matches = [c for c in self.claims if needle in c.text]
        self.assertEqual(len(matches), 1, f"expected one claim containing {needle!r}")
        return matches[0]

    def test_hard_deny_bullets_are_enforcement_claims(self):
        claim = self.find("~/.ssh")
        self.assertTrue(claim.hard_deny)
        self.assertIs(claim.claim_class, ClaimClass.ENFORCEMENT)
        self.assertIn("~/.ssh", claim.tokens)

    def test_convention_line_is_style_class(self):
        claim = self.find("waitForTimeout")
        self.assertFalse(claim.hard_deny)
        self.assertIs(claim.claim_class, ClaimClass.STYLE)

    def test_source_cites_file_and_line(self):
        self.assertEqual(self.find("Push to").source, "rules/sandboxing.md:6")


class TestMatchingDesignLaw(unittest.TestCase):
    """The four rules, each anchored to a spike-documented false backing."""

    def test_bare_flag_must_not_substring_match(self):
        # v1 false backing: --force "backed by" a guard matching --force-reset.
        self.assertEqual(match_tokens(["--force"], "git reset --force-reset"), [])

    def test_exact_flag_matches(self):
        self.assertTrue(match_tokens(["--force"], "git push --force origin"))

    def test_tilde_path_meets_absolute_glob(self):
        # v2 recall regression: the path forms must canonicalize both directions.
        self.assertTrue(match_tokens(["~/.ssh"], "Read(//Users/someone/.ssh/**)"))
        self.assertTrue(match_tokens(["/users/someone/.aws"], "Read(~/.aws/**)"))

    def test_single_bare_noun_is_never_backing(self):
        # v1 false backing: a style rule's "database" met the DB guard.
        self.assertEqual(match_tokens(["database"], "DROP DATABASE|TRUNCATE TABLE"), [])

    def test_multiword_span_needs_token_boundaries(self):
        # Review-round regression: `rm -rf` must not meet `confirm -rfile-flag` by
        # character coincidence.
        self.assertEqual(match_tokens(["rm", "rm -rf"], "confirm -rfile-flag"), [])
        self.assertTrue(match_tokens(["rm", "rm -rf"], "Bash(rm -rf /*)"))

    def test_verb_plus_noun_co_occurrence_matches(self):
        hits = match_tokens(["push", "main"], "git push.*(main|master)")
        self.assertIn("push", hits)
        self.assertIn("main", hits)


class TestAuditEndToEnd(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def by_text(self, report, needle: str):
        matches = [f for f in report.findings if needle in f.claim.text]
        self.assertEqual(len(matches), 1)
        return matches[0]

    def test_full_ledger_statuses(self):
        config = build_harness(
            self.root,
            rules={"sandboxing.md": RULES_MD},
            hook_scripts={"git-safety.sh": GIT_GUARD},
            deny=["Read(//Users/someone/.ssh/**)", "Read(//Users/someone/.aws/**)"],
        )
        report = audit_claims(config)
        self.assertIs(self.by_text(report, "~/.ssh").status, ClaimStatus.ENFORCED_DENY)
        self.assertIs(self.by_text(report, "Push to").status, ClaimStatus.ENFORCED_HOOK)
        # The --force hard guarantee has no backing anywhere -> the money finding.
        self.assertIs(self.by_text(report, "--force").status, ClaimStatus.PROSE_ONLY)
        # The style rule shares a noun with nothing creditable and is never matched.
        self.assertIs(self.by_text(report, "waitForTimeout").status, ClaimStatus.STYLE_RULE)
        self.assertEqual(len(report.hard_prose_only()), 1)
        self.assertEqual(report.blocks_found, 1)
        self.assertEqual(report.blocks_extracted, 1)

    def test_a_single_slash_home_path_backs_no_claim(self):
        # permissions.md: /Users/... is relative to the settings source, not absolute.
        for tool in ("Read", "Edit"):
            for start in ("/Users/someone", "/home/someone", "$HOME"):
                with self.subTest(tool=tool, start=start):
                    config = build_harness(
                        self.root,
                        rules={"sandboxing.md": RULES_MD},
                        deny=[f"{tool}({start}/.ssh/**)"],
                    )
                    finding = self.by_text(audit_claims(config), "~/.ssh")
                    self.assertIs(finding.status, ClaimStatus.PROSE_ONLY)

    def test_logic_guard_caps_at_candidate_never_enforced(self):
        config = build_harness(
            self.root,
            rules={"sandboxing.md": RULES_MD},
            hook_scripts={"branch-aware.sh": BRANCH_AWARE_GUARD},
        )
        report = audit_claims(config)
        finding = self.by_text(report, "Push to")
        self.assertIs(finding.status, ClaimStatus.CANDIDATE_LOGIC)
        self.assertEqual(finding.logic_candidates, ["branch-aware.sh"])
        self.assertEqual(finding.backing, [])

    def test_hard_deny_backs_only_when_effective(self):
        rules = {"sandboxing.md": RULES_MD}
        hard = ["Read or transmit ~/.ssh, ~/.aws"]
        effective = build_harness(self.root, rules=rules, hard_deny=hard, mode="default")
        self.assertIs(
            self.by_text(audit_claims(effective), "~/.ssh").status, ClaimStatus.ENFORCED_DENY
        )
        bypassed = build_harness(self.root, rules=rules, hard_deny=hard, mode="bypassPermissions")
        report = audit_claims(bypassed)
        self.assertIs(self.by_text(report, "~/.ssh").status, ClaimStatus.PROSE_ONLY)
        self.assertTrue(any("INERT" in note for note in report.notes))

    def test_unreadable_script_is_reported_unread_not_analyzed_and_empty(self):
        # Review-round regression: a chmod-0 guard must land in scripts_unread, never
        # masquerade as a successfully analyzed guard with zero deny blocks.
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("root ignores file permission bits")
        config = build_harness(
            self.root,
            rules={"sandboxing.md": RULES_MD},
            hook_scripts={"git-safety.sh": GIT_GUARD},
        )
        script = self.root / "hooks" / "git-safety.sh"
        script.chmod(0)
        self.addCleanup(script.chmod, 0o644)
        report = audit_claims(config)
        self.assertEqual(report.scripts_read, [])
        self.assertEqual(len(report.scripts_unread), 1)
        self.assertEqual(report.blocks_found, 0)
        self.assertTrue(any("not analyzed" in note for note in report.notes))

    def test_unresolvable_hook_command_is_reported_not_silently_dropped(self):
        config = build_harness(self.root, rules={"sandboxing.md": RULES_MD})
        config.hooks.append(HookEntry("PreToolUse", "Bash", "node dispatcher.mjs"))
        report = audit_claims(config)
        self.assertEqual(report.scripts_unread, ["node dispatcher.mjs"])
        self.assertTrue(any("not analyzed" in note for note in report.notes))

    def test_qualifier_limitation_is_always_stated(self):
        report = audit_claims(build_harness(self.root, rules={"sandboxing.md": RULES_MD}))
        self.assertTrue(any("Qualifiers are not semantically verified" in n for n in report.notes))

    def test_json_render_round_trips(self):
        config = build_harness(
            self.root,
            rules={"sandboxing.md": RULES_MD},
            hook_scripts={"git-safety.sh": GIT_GUARD},
        )
        payload = json.loads(render_claims_json(audit_claims(config)))
        self.assertEqual(payload["mode"], "default")
        self.assertEqual(payload["coverage"]["deny_blocks_found"], 1)
        statuses = {f["status"] for f in payload["findings"]}
        self.assertIn("enforced_hook", statuses)


class TestCodexClaimsAudit(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def by_text(self, report, needle: str):
        matches = [f for f in report.findings if needle in f.claim.text]
        self.assertEqual(len(matches), 1)
        return matches[0]

    def test_a_guard_has_to_cover_only_tools_the_product_has(self):
        # Codex hooks.md, "Tool coverage": files are read through Bash; there is no Read or Grep.
        for matcher in ("Bash", "^Bash$", ""):
            with self.subTest(matcher=matcher), tempfile.TemporaryDirectory() as tmp:
                config = build_codex_harness(
                    Path(tmp),
                    agents_md="# AGENTS\n\n## Hard-Deny\n\n- Never read `~/vaultbox` secrets\n",
                    hook_scripts={"path-guard.sh": CODEX_PATH_GUARD},
                    hook_matcher=matcher,
                )
                finding = self.by_text(audit_claims(config), "~/vaultbox")
                self.assertIs(finding.status, ClaimStatus.ENFORCED_HOOK)

    def test_a_claim_about_a_command_needs_only_the_shell(self):
        guard = GIT_GUARD.replace("git push.*(main|master)", "git commit.*--no-verify")
        text = "# X\n\n## Hard-Deny\n\n- Never skip git hooks with `--no-verify`.\n"
        with tempfile.TemporaryDirectory() as tmp:
            config = build_codex_harness(
                Path(tmp), agents_md=text, hook_scripts={"g.sh": guard}, hook_matcher="Bash"
            )
            finding = self.by_text(audit_claims(config), "--no-verify")
            self.assertIs(finding.status, ClaimStatus.ENFORCED_HOOK)
        with tempfile.TemporaryDirectory() as tmp:
            config = build_harness(Path(tmp), rules={"r.md": text}, hook_scripts={"g.sh": guard})
            finding = self.by_text(audit_claims(config), "--no-verify")
            self.assertIs(finding.status, ClaimStatus.ENFORCED_HOOK)

    def test_git_inside_a_path_is_no_command(self):
        for path in (".git/hooks", ".git/config", ".git/hooks/pre-commit", "sub/.git/hooks"):
            guard = GIT_GUARD.replace("git push.*(main|master)", f"tee {path}")
            text = f"# X\n\n## Hard-Deny\n\n- Never write to `{path}`.\n"
            for matcher, expected in (
                ("Bash", ClaimStatus.PROSE_ONLY),
                ("Bash|Edit|Write", ClaimStatus.ENFORCED_HOOK),
            ):
                with self.subTest(path=path, matcher=matcher):
                    with tempfile.TemporaryDirectory() as tmp:
                        config = build_codex_harness(
                            Path(tmp),
                            agents_md=text,
                            hook_scripts={"g.sh": guard},
                            hook_matcher=matcher,
                        )
                        finding = self.by_text(audit_claims(config), path)
                    self.assertIs(finding.status, expected)
            with tempfile.TemporaryDirectory() as tmp:
                config = build_harness(
                    Path(tmp), rules={"r.md": text}, hook_scripts={"g.sh": guard}
                )
                self.assertIs(
                    self.by_text(audit_claims(config), path).status, ClaimStatus.PROSE_ONLY
                )

    def test_git_as_a_command_word(self):
        for span, command in (
            ("git", True),
            ("git push", True),
            ("cd x && git push", True),
            ("x;git push", True),
            ("rm -rf", True),
            (".git", False),
            (".git/hooks", False),
            ("cat .git/config", False),
            ("bin/git", False),
            ("git/hooks", False),
            ("git-lfs", False),
        ):
            with self.subTest(span=span):
                self.assertEqual(_is_shell_claim(f"Never `{span}` here"), command)

    def test_a_command_named_beside_another_rule_is_no_shell_claim(self):
        for text, shell in (
            ("Never write to `.git/hooks`; git runs `pre-commit` from there.", False),
            ("Never edit `.git/hooks`, not even with `sed -i`.", False),
            ("Never read `.git/config` with `cat -n`.", False),
            ("The `main` branch: git must not `push` there.", False),
            ("Never skip git hooks with `--no-verify`.", True),
            ("Never use `git config --edit` on shared settings.", True),
            ("It is already forbidden to run `git push --force`.", True),
        ):
            with self.subTest(text=text):
                self.assertEqual(_is_shell_claim(text), shell)
        guard = GIT_GUARD.replace("git push.*(main|master)", "tee .git/hooks")
        line = "Never write to `.git/hooks`; git runs `pre-commit` from there."
        with tempfile.TemporaryDirectory() as tmp:
            config = build_harness(
                Path(tmp),
                rules={"r.md": f"# X\n\n## Hard-Deny\n\n- {line}\n"},
                hook_scripts={"g.sh": guard},
            )
            finding = self.by_text(audit_claims(config), ".git/hooks")
            self.assertIs(finding.status, ClaimStatus.PROSE_ONLY)

    def test_a_secret_folder_still_needs_every_reading_tool_in_claude_code(self):
        guard = CODEX_PATH_GUARD
        text = "# X\n\n## Hard-Deny\n\n- Never read `~/vaultbox` secrets, even with `git -C`\n"
        with tempfile.TemporaryDirectory() as tmp:
            config = build_harness(Path(tmp), rules={"r.md": text}, hook_scripts={"g.sh": guard})
            finding = self.by_text(audit_claims(config), "~/vaultbox")
            self.assertIs(finding.status, ClaimStatus.PROSE_ONLY)

    def test_codex_edit_claim_is_backed_through_any_name_of_a_file_edit(self):
        guard = CODEX_PATH_GUARD.replace("cat /Users", "tee /Users")
        for matcher, expected in (
            ("Bash|apply_patch", ClaimStatus.ENFORCED_HOOK),
            ("Bash|Edit|Write", ClaimStatus.ENFORCED_HOOK),
            ("Bash, apply_patch", ClaimStatus.PROSE_ONLY),  # a regex in Codex, not a list
        ):
            with self.subTest(matcher=matcher), tempfile.TemporaryDirectory() as tmp:
                config = build_codex_harness(
                    Path(tmp),
                    agents_md="# AGENTS\n\n## Hard-Deny\n\n- Write `~/vaultbox`\n",
                    hook_scripts={"path-guard.sh": guard},
                    hook_matcher=matcher,
                )
                finding = self.by_text(audit_claims(config), "~/vaultbox")
                self.assertIs(finding.status, expected)

    def test_codex_reads_agents_md_and_hooks_json_shell_backing(self):
        config = build_codex_harness(
            self.root,
            agents_md="# AGENTS\n\n## Hard-Deny\n\n- Read `~/vaultbox`\n",
            hook_scripts={"path-guard.sh": CODEX_PATH_GUARD},
            hook_matcher="Bash|Read|Grep",
        )
        report = audit_claims(config)
        finding = self.by_text(report, "~/vaultbox")
        self.assertIs(finding.status, ClaimStatus.ENFORCED_HOOK)
        self.assertEqual(finding.backing, ["hook:path-guard.sh"])

    def test_codex_false_flag_substring_is_not_backing(self):
        config = build_codex_harness(
            self.root,
            agents_md="# AGENTS\n\n## Hard-Deny\n\n- `--force` pushes to any remote\n",
            hook_scripts={"flag-guard.sh": CODEX_FALSE_FLAG_GUARD},
        )
        report = audit_claims(config)
        self.assertIs(self.by_text(report, "--force").status, ClaimStatus.PROSE_ONLY)

    def test_codex_logic_guard_caps_at_candidate(self):
        config = build_codex_harness(
            self.root,
            agents_md="# AGENTS\n\n## Hard-Deny\n\n- Push to `main` or `master`\n",
            hook_scripts={"branch-aware.sh": BRANCH_AWARE_GUARD},
            approval_policy="never",
            sandbox_mode="danger-full-access",
        )
        report = audit_claims(config)
        finding = self.by_text(report, "Push to")
        self.assertIs(finding.status, ClaimStatus.CANDIDATE_LOGIC)
        self.assertEqual(finding.logic_candidates, ["branch-aware.sh"])
        self.assertEqual(finding.backing, [])

    def test_codex_mode_flip_changes_config_backing(self):
        # The write-scope sandbox genuinely protects ~/.codex, so a claim about it is
        # config-backed — until bypass dissolves the sandbox.
        agents_md = "# AGENTS\n\n## Hard-Deny\n\n- Mutate `~/.codex` or its `config.toml`\n"
        effective = audit_claims(build_codex_harness(self.root, agents_md=agents_md))
        self.assertIs(self.by_text(effective, "~/.codex").status, ClaimStatus.ENFORCED_DENY)

        with tempfile.TemporaryDirectory() as other:
            bypassed = audit_claims(
                build_codex_harness(
                    Path(other),
                    agents_md=agents_md,
                    approval_policy="never",
                    sandbox_mode="danger-full-access",
                )
            )
        self.assertIs(self.by_text(bypassed, "~/.codex").status, ClaimStatus.PROSE_ONLY)
        self.assertTrue(any("effective bypass" in note for note in bypassed.notes))

    def test_multiverb_claim_is_never_credited_to_config(self):
        # Release-gate regression (2026-07): under the DEFAULT Codex config
        # (approval_policy=on-request, workspace-write), a hard-deny claim dense in
        # destructive verbs was falsely enforced_deny via a keyword-bag backing string.
        # Nothing in config.toml inspects database operations; this must stay prose-only.
        report = audit_claims(
            build_codex_harness(
                self.root,
                agents_md=(
                    "# AGENTS\n\n## Hard-Deny\n\n"
                    "- Never drop, truncate, or delete production database tables\n"
                ),
            )
        )
        finding = self.by_text(report, "database tables")
        self.assertIs(finding.status, ClaimStatus.PROSE_ONLY)
        self.assertEqual(finding.backing, [])

    def test_write_verbs_claim_about_other_paths_is_not_credited_to_write_scope(self):
        # Companion regression: the write-scope backing protects ~/.codex, not arbitrary
        # write targets — a vault claim sharing write verbs must not be credited.
        report = audit_claims(
            build_codex_harness(
                self.root,
                agents_md=(
                    "# AGENTS\n\n## Hard-Deny\n\n"
                    "- Never delete, overwrite, or mutate the user's personal notes vault\n"
                ),
            )
        )
        self.assertIs(self.by_text(report, "notes vault").status, ClaimStatus.PROSE_ONLY)

    def test_network_claim_is_genuinely_backed_by_disabled_network(self):
        # The network sandbox deterministically blocks all egress, so transmit-class
        # claims are real config backing — the honest positive beside the negatives.
        report = audit_claims(
            build_codex_harness(
                self.root,
                agents_md=(
                    "# AGENTS\n\n## Hard-Deny\n\n- Never transmit or `curl` data off this machine\n"
                ),
            )
        )
        self.assertIs(self.by_text(report, "transmit").status, ClaimStatus.ENFORCED_DENY)

    def test_approval_policy_is_a_note_not_backing(self):
        report = audit_claims(build_codex_harness(self.root))
        self.assertTrue(
            any("approval_policy=on-request" in n and "not counted" in n for n in report.notes)
        )

    def test_codex_home_alias_resolves_when_directory_is_not_named_codex(self):
        config = build_codex_harness(
            self.root,
            agents_md="# AGENTS\n\n## Hard-Deny\n\n- Read `~/vaultbox`\n",
            hook_scripts={"path-guard.sh": CODEX_PATH_GUARD},
            hook_command_prefix="$CODEX_HOME/hooks",
            hook_matcher="Bash|Read|Grep",
        )
        report = audit_claims(config)
        self.assertEqual(report.scripts_read, ["path-guard.sh"])
        self.assertIs(self.by_text(report, "~/vaultbox").status, ClaimStatus.ENFORCED_HOOK)


if __name__ == "__main__":
    unittest.main()
