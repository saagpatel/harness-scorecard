"""Sample settings stacks for ``--effective``, each tied to one documented Claude Code rule.

Rules were read on 2026-12-24 against Claude Code 2.1.357. Recheck them when Claude Code
changes its settings rules. Every sample is a few JSON files; ``build_sample`` writes them
into a scratch folder and returns the folder to scan plus the home folder.
"""

from __future__ import annotations

import json
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CLAUDE_CODE_VERSION = "2.1.357"
DOCS = "https://code.claude.com/docs/en"
STRONG_HOME = Path(__file__).parent / "fixtures" / "strong_harness"


def _hook(command: str) -> dict[str, Any]:
    return {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": command}]}]}}


@dataclass(frozen=True, slots=True)
class Sample:
    name: str
    rule: str
    link: str
    # Files to write, keyed by path under the scratch folder. "home/..." is the home folder.
    files: dict[str, dict[str, Any]]
    # The folder to scan, under the scratch folder.
    project: str = "repo"
    # Use the strong example harness as the home folder instead of writing "home/" files.
    strong_home: bool = False
    # Extra layout: "subfolder" or "worktree".
    layout: str = "plain"
    note: str = ""
    tags: tuple[str, ...] = field(default=())


SAMPLES: tuple[Sample, ...] = (
    Sample(
        name="deny-lists-merge",
        rule="List keys such as permissions.deny combine across files instead of overriding.",
        link=f"{DOCS}/settings.md#lists-merge-instead-of-overriding",
        files={
            "home/settings.json": {"permissions": {"deny": ["Read(~/.ssh/**)"]}},
            "repo/.claude/settings.json": {"permissions": {"deny": ["Bash(wget *)"]}},
            "repo/.claude/settings.local.json": {"permissions": {"deny": ["Read(**/.env*)"]}},
        },
    ),
    Sample(
        name="local-beats-shared",
        rule="Project local settings sit above shared project settings for a single-value key.",
        link=f"{DOCS}/settings.md#settings-precedence",
        files={
            "home/settings.json": {"permissions": {"defaultMode": "default"}},
            "repo/.claude/settings.json": {"permissions": {"defaultMode": "plan"}},
            "repo/.claude/settings.local.json": {"permissions": {"defaultMode": "acceptEdits"}},
        },
    ),
    Sample(
        name="shared-beats-user",
        rule="Shared project settings sit above user settings for a single-value key.",
        link=f"{DOCS}/settings.md#settings-precedence",
        files={
            "home/settings.json": {"permissions": {"defaultMode": "acceptEdits"}},
            "repo/.claude/settings.json": {"permissions": {"defaultMode": "plan"}},
        },
    ),
    Sample(
        name="project-bypass-ignored",
        rule="defaultMode bypassPermissions does not take effect from project or local files "
        "(before v2.1.257 it did).",
        link=f"{DOCS}/settings.md#a-value-you-set-is-ignored",
        files={"repo/.claude/settings.json": {"permissions": {"defaultMode": "bypassPermissions"}}},
        strong_home=True,
    ),
    Sample(
        name="project-auto-ignored",
        rule="defaultMode auto does not take effect from project or local files.",
        link=f"{DOCS}/settings.md#a-value-you-set-is-ignored",
        files={"repo/.claude/settings.local.json": {"permissions": {"defaultMode": "auto"}}},
        strong_home=True,
    ),
    Sample(
        name="hooks-join",
        rule="Hook entries merge across user, project and local settings; none replaces another.",
        link=f"{DOCS}/hooks.md#hook-locations",
        files={
            "home/settings.json": _hook("echo user"),
            "repo/.claude/settings.json": _hook("echo project"),
            "repo/.claude/settings.local.json": _hook("echo local"),
        },
    ),
    Sample(
        name="hooks-off-by-project",
        rule="disableAllHooks true in a project file turns off every hook, including the user's.",
        link=f"{DOCS}/hooks.md#disable-or-remove-hooks",
        files={"repo/.claude/settings.json": {"disableAllHooks": True}},
        strong_home=True,
        note="Also seen live on 2.1.357: shared true, local true and user true each fire no hook.",
    ),
    Sample(
        name="hooks-flag-conflict",
        rule="The hooks page says a shared project disableAllHooks false beats a user true. "
        "A live check on 2.1.357 did not agree. The two are not resolved; hooks count as off.",
        link=f"{DOCS}/hooks.md#disable-or-remove-hooks",
        files={
            "home/settings.json": {**_hook("echo user"), "disableAllHooks": True},
            "repo/.claude/settings.json": {"disableAllHooks": False},
        },
        note="Recorded, not graded on. See the run notes.",
    ),
    Sample(
        name="home-alone",
        rule="With no project files, only the user settings apply.",
        link=f"{DOCS}/settings.md#settings-files-and-who-they-affect",
        files={},
        strong_home=True,
    ),
    Sample(
        name="untrusted-allow",
        rule="permissions.allow in the shared project file waits until the folder is trusted; "
        "deny applies at once.",
        link=f"{DOCS}/permissions.md#project-allow-rules-and-workspace-trust",
        files={
            "repo/.claude/settings.json": {
                "permissions": {"allow": ["Bash(npm test)"], "deny": ["Bash(curl *)"]}
            }
        },
        strong_home=True,
    ),
    Sample(
        name="subfolder-uses-root-local",
        rule="Started in a subfolder of a git repository, the local file is the repository "
        "root's; the shared file is the session folder's own.",
        link=f"{DOCS}/settings.md#where-claude-code-keeps-the-local-file-in-a-git-repository",
        files={
            "repo/.claude/settings.local.json": {"permissions": {"deny": ["Bash(root-local)"]}},
            "repo/pkg/.claude/settings.json": {"permissions": {"deny": ["Bash(sub-shared)"]}},
            "repo/pkg/.claude/settings.local.json": {"permissions": {"deny": ["Bash(sub-local)"]}},
            "repo/.claude/settings.json": {"permissions": {"deny": ["Bash(root-shared)"]}},
        },
        project="repo/pkg",
        layout="subfolder",
    ),
    Sample(
        name="worktree-uses-main-local",
        rule="In a git worktree the local file is the main checkout's.",
        link=f"{DOCS}/settings.md#where-claude-code-keeps-the-local-file-in-a-git-repository",
        files={
            "repo/.claude/settings.local.json": {"permissions": {"deny": ["Bash(main-local)"]}},
            "wt/.claude/settings.json": {"permissions": {"deny": ["Bash(wt-shared)"]}},
        },
        project="wt",
        layout="worktree",
    ),
)

SAMPLES_BY_NAME = {sample.name: sample for sample in SAMPLES}


def build_sample(sample: Sample, tmp: Path) -> tuple[Path, Path]:
    """Write ``sample`` under ``tmp``. Return ``(project_to_scan, home_folder)``."""
    home = tmp / "home"
    if sample.strong_home:
        shutil.copytree(STRONG_HOME, home)
    else:
        home.mkdir()
    for rel, content in sample.files.items():
        target = tmp / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(content), encoding="utf-8")
    repo = tmp / "repo"
    repo.mkdir(exist_ok=True)
    (repo / ".git").mkdir(exist_ok=True)
    if sample.layout == "worktree":
        admin = repo / ".git" / "worktrees" / "wt"
        admin.mkdir(parents=True)
        (admin / "commondir").write_text("../..\n", encoding="utf-8")
        (tmp / "wt" / ".git").write_text(f"gitdir: {admin}\n", encoding="utf-8")
    return tmp / sample.project, home
