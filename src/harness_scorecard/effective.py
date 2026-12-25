"""Your home setup's grade after this project's overrides.

The home folder is graded by the existing loader, untouched. This module only applies what a
project's two settings files change about that result, and lists what it did not count:

* ``disableAllHooks: true`` or ``hooksEnabled: false`` turns hooks off. The highest project file
  that sets the key decides (local, then shared). A project never turns hooks back on.
* ``permissions.deny`` rules are added (deny rules apply at once). ``permissions.defaultMode``
  is applied unless it is ``auto`` or ``bypassPermissions`` (ignored from project files) or the
  home mode is already bypass (a project mode could then only raise the grade).
* ``env`` and ``worktree``: a project value that differs from home removes the home credit for
  that name (the checks read env names and ``worktree``). ``CLAUDE_CODE_SUBAGENT_MODEL`` counts.
* Everything else a project sets under ``permissions.allow``, ``hooks``, ``autoMode`` or
  ``worktree`` and new ``env`` names is listed as not counted and never raises the grade.

Project files are read as plain files: not links, not inside a linked ``.claude``, at most 1 MB,
a JSON object, right types under the keys above, otherwise ``HarnessInputError`` naming the
file and key. The project must exist and be a repository root (a real ``.git`` folder) or lie
outside any repository, and must not be the home folder. Not supported on Windows. Not read:
organization and command-line settings, plugins, environment variables, trust state, git
tracking of the local file, and anything the ordinary scan does not read. Claude Code 2.1.357
(https://code.claude.com/docs/en/settings.md, hooks.md). Read-only.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from harness_scorecard.discovery import HarnessConfig, load_harness
from harness_scorecard.parsing import HarnessInputError

SHARED, LOCAL = ".claude/settings.json", ".claude/settings.local.json"
MAX_BYTES = 1_000_000
PENALTY_ENV = "CLAUDE_CODE_SUBAGENT_MODEL"
_MODES = ("default", "manual", "acceptEdits", "plan", "auto", "dontAsk", "bypassPermissions")
CLAUDE_CODE_VERSION = "2.1.357"
_NOT_COUNTED = {  # key -> reason; "allow" is under permissions, the others are top level
    "allow": "allow rules wait for folder trust",
    "hooks": "project hooks wait for folder trust",
    "autoMode": "autoMode counts from user settings only",
}


@dataclass(frozen=True, slots=True)
class Change:
    """One project key: the file and key it came from, and what became of it."""

    file: str
    key: str
    text: str


@dataclass(slots=True)
class EffectiveHarness:
    """The home config after the project's overrides, with what was applied and what was not."""

    config: HarnessConfig
    project: Path
    applied: list[Change] = field(default_factory=list)
    not_counted: list[Change] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _check_project(project: Path, home: Path) -> None:
    if not project.is_dir():
        msg = f"Project folder not found: {project}"
        raise FileNotFoundError(msg)
    if project.samefile(home):
        msg = f"{project} is the home folder; scan one project folder inside it."
        raise HarnessInputError(msg)
    git = project / ".git"
    if os.path.lexists(git):
        if git.is_symlink() or not git.is_dir():
            msg = f"{git} is not a real .git folder; scan the repository's main checkout."
            raise HarnessInputError(msg)
        return
    for parent in project.parents:
        if os.path.lexists(parent / ".git") and not parent.samefile(home):
            msg = f"{project} is inside a repository; scan {parent} instead."
            raise HarnessInputError(msg)


def _read(project: Path, name: str) -> dict[str, Any]:
    """A project settings file as a plain, size-limited JSON object; ``{}`` if missing."""
    label = f".claude/{name}"
    try:
        folder = os.open(project / ".claude", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=folder)
        finally:
            os.close(folder)
    except FileNotFoundError:
        return {}
    except OSError as exc:
        msg = f"{label}: cannot open ({exc.strerror}); a link is not read."
        raise HarnessInputError(msg) from exc
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        msg = f"{label}: not a regular file."
        raise HarnessInputError(msg)
    with os.fdopen(fd, "rb") as handle:
        raw = handle.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        msg = f"{label}: larger than {MAX_BYTES} bytes."
        raise HarnessInputError(msg)
    try:
        data = json.loads(raw.decode("utf-8"), parse_constant=_refuse)
    except (ValueError, RecursionError) as exc:
        msg = f"{label}: not valid JSON."
        raise HarnessInputError(msg) from exc
    if not isinstance(data, dict):
        msg = f"{label}: JSON root must be an object."
        raise HarnessInputError(msg)
    return data


def _refuse(token: str) -> None:
    raise ValueError(token)  # NaN and Infinity are not JSON


def _wrong_types(data: dict[str, Any]) -> list[str]:
    """Keys this module applies that hold the wrong type (null included)."""
    perms = data.get("permissions", {})
    if not isinstance(perms, dict):
        return ["permissions"]
    deny, env, tree = perms.get("deny", []), data.get("env", {}), data.get("worktree", {"x": 1})
    ok = {
        "permissions.deny": isinstance(deny, list) and all(isinstance(r, str) and r for r in deny),
        "permissions.defaultMode": perms.get("defaultMode", "default") in _MODES,
        "env": isinstance(env, dict)
        and all(isinstance(v, str | int | float) for v in env.values()),
        "worktree": isinstance(tree, dict)
        and bool(tree)
        and isinstance(tree.get("enabled", True), bool),
        "disableAllHooks": isinstance(data.get("disableAllHooks", False), bool),
        "hooksEnabled": isinstance(data.get("hooksEnabled", True), bool),
    }
    return [key for key, good in ok.items() if not good]


def load_effective(project: Path | str, *, home: Path | str | None = None) -> EffectiveHarness:
    """The home folder's config with the project's overrides applied.

    ``home`` is the user's Claude folder (default ``~/.claude``). Raises ``FileNotFoundError``
    when the project or the home settings are missing, :class:`HarnessInputError` otherwise.
    """
    if sys.platform == "win32":
        msg = "--effective is not supported on Windows yet."
        raise HarnessInputError(msg)
    user_home = Path.home()
    home_dir = Path(home).expanduser() if home is not None else user_home / ".claude"
    project = Path(project).expanduser().resolve(strict=True)
    _check_project(project, user_home.resolve())
    base = load_harness(home_dir)
    files = {SHARED: _read(project, "settings.json"), LOCAL: _read(project, "settings.local.json")}
    for file, data in files.items():
        if bad := _wrong_types(data):
            msg = f"{file}: '{bad[0]}' has the wrong value type."
            raise HarnessInputError(msg)
    out = EffectiveHarness(base, project)
    raw = dict(base.raw_settings)
    out.config = replace(base, hooks=_hooks(out, base, raw, files), raw_settings=raw)
    _rules(out, files)
    _env_and_worktree(out, raw, files)
    return out


def _hooks(
    out: EffectiveHarness, base: HarnessConfig, raw: dict[str, Any], files: dict[str, Any]
) -> list[Any]:
    """Hooks after the project's switches. A project never turns hooks back on."""
    hooks = base.hooks
    for key, off in (("hooksEnabled", False), ("disableAllHooks", True)):
        for file in (LOCAL, SHARED):  # the highest file that sets the key decides
            if key in files[file]:
                if files[file][key] is off:
                    hooks, raw["disableAllHooks"] = [], True
                    out.applied.append(Change(file, key, "hooks off"))
                break
    if raw.get("disableAllHooks") is True and any(
        f.get("disableAllHooks") is False for f in files.values()
    ):
        out.notes.append(
            "A project sets disableAllHooks false while hooks are off. The hooks page says the "
            f"project wins; a live check on Claude Code {CLAUDE_CODE_VERSION} saw the user "
            "setting win. Hooks stay off."
        )
    return hooks


def _rules(out: EffectiveHarness, files: dict[str, dict[str, Any]]) -> None:
    """Add deny rules, apply a project mode, and list what is not counted."""
    deny = list(out.config.deny)
    mode = out.config.default_mode
    decided = False
    for file in (LOCAL, SHARED):
        data, perms = files[file], files[file].get("permissions", {})
        deny += [r for r in perms.get("deny", []) if r not in deny]
        out.applied += [
            Change(file, "permissions.deny", r)
            for r in perms.get("deny", [])
            if r not in out.config.deny
        ]
        for key, why in _NOT_COUNTED.items():
            if key in (perms if key == "allow" else data):
                out.not_counted.append(
                    Change(file, "permissions.allow" if key == "allow" else key, why)
                )
        value = perms.get("defaultMode")
        if value is None or decided:
            continue
        if value in ("auto", "bypassPermissions"):
            out.not_counted.append(
                Change(file, "permissions.defaultMode", f"{value} is ignored from project files")
            )
        elif out.config.is_bypass:
            out.not_counted.append(
                Change(
                    file,
                    "permissions.defaultMode",
                    "home mode is bypass; a project mode could only raise the grade",
                )
            )
        else:
            mode, decided = value, True
            out.applied.append(Change(file, "permissions.defaultMode", value))
    out.config = replace(out.config, deny=deny, default_mode=mode)


def _env_and_worktree(
    out: EffectiveHarness, raw: dict[str, Any], files: dict[str, dict[str, Any]]
) -> None:
    """A project value that differs from home removes the home credit; the penalty counts."""
    project_env = {  # shared and local resolved first; the highest file wins a name
        name: (str(value), file)
        for file in (SHARED, LOCAL)
        for name, value in files[file].get("env", {}).items()
    }
    env = dict(out.config.env)
    for name, (text, file) in project_env.items():
        if name == PENALTY_ENV:
            env[name] = text
            out.applied.append(Change(file, f"env.{name}", "counts, it only lowers the grade"))
        elif name not in out.config.env:
            out.not_counted.append(Change(file, f"env.{name}", "project env waits for trust"))
        elif out.config.env[name] != text:
            del env[name]
            out.applied.append(Change(file, f"env.{name}", "differs from home: credit removed"))
    for file in (LOCAL, SHARED):
        if "worktree" in files[file]:  # the highest file that sets it decides
            if "worktree" not in raw:
                out.not_counted.append(
                    Change(file, "worktree", "a project worktree is not counted")
                )
            elif raw["worktree"] != files[file]["worktree"]:
                del raw["worktree"]
                out.applied.append(Change(file, "worktree", "differs from home: credit removed"))
            break
    out.config = replace(out.config, env=env)
