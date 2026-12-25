"""Your home setup's grade after this project's overrides.

The home folder is graded by the existing loader from its ``settings.json`` alone: Claude Code
reads the ``settings.local.json`` next to it only in sessions started in the home folder itself,
so that file is not read here, and a note says so when it exists. This module then applies what a
project's two settings files change about that result, and lists what it did not count:

* ``disableAllHooks: true`` turns hooks off (the highest project file that sets the key
  decides). A project never turns hooks back on.
* ``permissions.deny`` rules are added. ``permissions.defaultMode`` is applied unless it is
  ``auto`` or ``bypassPermissions`` (ignored from project files) or home is already bypass.
* ``env``, ``worktree`` and the two skill-catalog keys: a project value that differs from home
  removes the home credit (the checks read env names and these keys). The variable
  ``CLAUDE_CODE_SUBAGENT_MODEL`` always counts.
* A project value for ``permissions.allow``, ``hooks``, ``autoMode``, or for an ``env`` name or
  key that home does not set, is listed as not counted. A project never raises the grade
  except by adding deny rules.

Project files must be plain files (not links, at most 1 MB, a JSON object; a deny rule is at most
1000 characters with at most 16 ``[``) or ``HarnessInputError`` names the file and key. The same
error is raised when the home file or a project file holds a wrong type under a key listed in
``_wrong_types``: Claude Code can skip a whole settings file over one value its schema rejects.
Only those keys are checked, not the full schema. The project must exist, be a
repository root (a real ``.git`` folder) or lie outside any repository (one rooted at the home
folder does not count), and not be the home folder. Not supported on Windows. Not read:
organization and command-line settings, plugins, environment variables, trust state, and
whatever the ordinary scan does not read; its known limits apply here. Claude Code 2.1.357,
https://code.claude.com/docs/en/settings.md. Read-only.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

from harness_scorecard.discovery import HarnessConfig, load_harness, starts_at_source
from harness_scorecard.parsing import HarnessInputError, refuse_constant

if TYPE_CHECKING:
    from collections.abc import Collection

SHARED, LOCAL = ".claude/settings.json", ".claude/settings.local.json"
MAX_BYTES = 1_000_000
MAX_RULE, MAX_BRACKETS = 1000, 16
PENALTY_ENV = "CLAUDE_CODE_SUBAGENT_MODEL"
_MODES = ("default", "manual", "acceptEdits", "plan", "auto", "dontAsk", "bypassPermissions")
CLAUDE_CODE_VERSION = "2.1.357"
_RAW_KEYS = ("worktree", "skillListingBudgetFraction", "maxSkillDescriptionChars")
_NOT_COUNTED = {
    "permissions.allow": "allow rules may wait for folder trust",
    "hooks": "project hooks may wait for folder trust",
    "autoMode": "autoMode counts from user settings only",
}
_HOME_LOCAL = (
    "The home folder's settings.local.json was not counted: Claude Code reads it only in "
    "sessions started in the home folder itself."
)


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
    home: HarnessConfig  # the home config alone, before the project's overrides
    applied: list[Change] = field(default_factory=list)
    not_counted: list[Change] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    removed: list[tuple[str, str]] = field(default_factory=list)  # ``without`` keys that were set


def _same(a: Path, b: Path) -> bool:
    try:
        return a.samefile(b)
    except OSError:
        return False


def _check_project(project: Path, home: Path, claude: Path) -> None:
    if not project.is_dir():
        msg = f"Project folder not found: {project}"
        raise FileNotFoundError(msg)
    if project.samefile(home):
        msg = f"{project} is the home folder; scan one project folder inside it."
        raise HarnessInputError(msg)
    folders = (claude, home / ".claude")  # the --home folder and the real one
    if any(_same(p, c) for p in (project, *project.parents) for c in folders) or any(
        _same(project / ".claude", c) for c in folders
    ):
        msg = f"{project} is, holds, or is inside a settings folder; scan a project."
        raise HarnessInputError(msg)
    if project.name == ".claude":
        msg = f"{project} is a .claude folder; scan the project that holds it."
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
        reason = exc.strerror or "error"
    else:
        reason = None
    if reason:
        msg = f"{label}: cannot open ({reason}); a link is not read."
        raise HarnessInputError(msg)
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
        data = json.loads(raw.decode("utf-8"), parse_constant=refuse_constant)
    except (ValueError, RecursionError):
        data = None  # raised below, outside this block, so the error carries none of the text
    if data is None:
        msg = f"{label}: not valid JSON, or nested too deeply."
        raise HarnessInputError(msg)
    if not isinstance(data, dict):
        msg = f"{label}: JSON root must be an object."
        raise HarnessInputError(msg)
    return data


def _rule_ok(rule: object) -> bool:
    """A deny rule is bounded: the ordinary matcher is quadratic in the number of ``[``."""
    return isinstance(rule, str) and 0 < len(rule) <= MAX_RULE and rule.count("[") <= MAX_BRACKETS


def _deny_limits(key: str, data: dict[str, Any]) -> str:
    """The sentence for a ``permissions.deny`` list of text that breaks a limit, else ``""``."""
    perms = data.get("permissions")
    deny = perms.get("deny", 0) if isinstance(perms, dict) else 0
    if (
        key == "permissions.deny"
        and isinstance(deny, list)
        and all(isinstance(r, str) for r in deny)
    ):
        return (
            f"has a rule that is empty, over {MAX_RULE} characters "
            f"or has more than {MAX_BRACKETS} '['"
        )
    return ""


def _name(name: str) -> str:
    """An env name as shown: escaped and shortened (it comes from a project file)."""
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in name)[:64]


def _whole_numbers(value: Any) -> Any:
    """``1.0`` becomes ``1``, so the two spellings of one number compare equal."""
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, dict):
        return {k: _whole_numbers(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_whole_numbers(v) for v in value]
    return value


def _json(value: object) -> str:
    """Compare as JSON text, so ``0`` is not ``False`` and ``1`` is not ``True``, but 1 is 1.0."""
    return json.dumps(_whole_numbers(value), sort_keys=True)


def _is_number(value: object, *, whole: bool = False) -> bool:
    """A JSON number (an integer when ``whole``); a boolean is not a number."""
    return isinstance(value, int if whole else int | float) and not isinstance(value, bool)


def _texts(value: object) -> bool:
    """A list that holds only text."""
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def _group_ok(group: object) -> bool:
    if not isinstance(group, dict) or not isinstance(group.get("matcher", ""), str):
        return False
    hooks = group.get("hooks")
    return isinstance(hooks, list) and all(
        isinstance(h, dict) and isinstance(h.get("command", ""), str) for h in hooks
    )


def _hooks_ok(hooks: object) -> bool:
    """``{event: [{"matcher": text, "hooks": [{"command": text}]}]}``, as far as it is read."""
    return isinstance(hooks, dict) and all(
        isinstance(groups, list) and all(_group_ok(g) for g in groups) for groups in hooks.values()
    )


def _wrong_types(data: dict[str, Any], *, home: bool = False) -> list[str]:
    """Known keys that hold the wrong type (null included).

    The limits on deny rules are for project files only.
    """
    perms = data.get("permissions", {})
    if not isinstance(perms, dict):
        return ["permissions"]
    deny, env, tree = perms.get("deny", []), data.get("env", {}), data.get("worktree", {})
    auto = data.get("autoMode", {})
    ok = {
        "permissions.deny": _texts(deny) and (home or all(_rule_ok(r) for r in deny)),
        "permissions.allow": _texts(perms.get("allow", [])),
        "permissions.defaultMode": perms.get("defaultMode", "default") in _MODES,
        "hooks": _hooks_ok(data.get("hooks", {})),
        "autoMode": isinstance(auto, dict) and _texts(auto.get("hard_deny", [])),
        "model": isinstance(data.get("model", ""), str),
        "env": isinstance(env, dict)
        and all(isinstance(v, str | int | float) for v in env.values()),
        "worktree": isinstance(tree, dict) and isinstance(tree.get("enabled", True), bool),
        "skillListingBudgetFraction": _is_number(data.get("skillListingBudgetFraction", 0.5)),
        "maxSkillDescriptionChars": _is_number(data.get("maxSkillDescriptionChars", 1), whole=True),
        "disableAllHooks": isinstance(data.get("disableAllHooks", False), bool),
    }
    return [key for key, good in ok.items() if not good]


def _without(data: dict[str, Any], key: str) -> dict[str, Any]:
    """``data`` minus one applied key; ``data`` itself when the key is not there.

    A harmless ``disableAllHooks: false`` is left in place.
    """
    head, _, tail = key.partition(".")
    section = data.get(head)
    if head in ("env", "permissions") and tail:
        if not isinstance(section, dict):
            return data
        kept = {k: v for k, v in section.items() if (_name(k) if head == "env" else k) != tail}
        return data if len(kept) == len(section) else {**data, head: kept}
    if key == "disableAllHooks" and section is not True:
        return data
    return {k: v for k, v in data.items() if k != key}


def load_effective(
    project: Path | str,
    *,
    home: Path | str | None = None,
    without: Collection[tuple[str, str]] = (),
) -> EffectiveHarness:
    """The home folder's config with the project's overrides applied.

    ``home`` is the user's Claude folder (default ``~/.claude``). ``without`` leaves out project
    keys, ``(file, key)`` as in ``applied``, for what-if grading. Raises ``FileNotFoundError``
    when the project or the home settings are missing, :class:`HarnessInputError` otherwise
    (any other failure to read the folders or files is turned into one).
    """
    try:
        return _load(project, home, without)
    except (FileNotFoundError, HarnessInputError):
        raise
    except (OSError, RecursionError, RuntimeError, ValueError) as exc:
        failure = type(exc).__name__  # the text of the error may hold file content: not kept
    msg = f"Cannot read the settings ({failure})."
    raise HarnessInputError(msg)


def _load_home(home_dir: Path) -> tuple[HarnessConfig, bool]:
    """The home config from ``settings.json`` alone, and whether a local file lies next to it."""
    try:
        has_local = os.path.lexists(home_dir / "settings.local.json")
        if has_local and not (home_dir / "settings.json").exists():
            msg = f"No settings.json found at {home_dir}. {_HOME_LOCAL}"
            raise FileNotFoundError(msg)
        base = load_harness(home_dir, with_local=False)
    except HarnessInputError:
        problem = "unreadable or not valid JSON"
    except RecursionError:
        problem = "nested too deeply"
    else:
        problem = ""
    if problem:
        msg = f"{home_dir}: a settings file is {problem}."
        raise HarnessInputError(msg)
    if bad := _wrong_types(base.raw_settings, home=True):
        msg = f"{home_dir / 'settings.json'}: '{bad[0]}' has the wrong value type."
        raise HarnessInputError(msg)
    return base, has_local


def _load(
    project: Path | str, home: Path | str | None, without: Collection[tuple[str, str]]
) -> EffectiveHarness:
    if sys.platform == "win32":
        msg = "--effective is not supported on Windows yet."
        raise HarnessInputError(msg)
    user_home = Path.home()
    home_dir = (Path(home) if home is not None else user_home / ".claude").expanduser()
    project = Path(project).expanduser().resolve(strict=True)
    _check_project(project, user_home.resolve(), home_dir)
    base, has_local = _load_home(home_dir)
    files = {SHARED: _read(project, "settings.json"), LOCAL: _read(project, "settings.local.json")}
    for file, data in files.items():
        if bad := _wrong_types(data):
            msg = f"{file}: '{bad[0]}' {_deny_limits(bad[0], data) or 'has the wrong value type'}."
            raise HarnessInputError(msg)
    out = EffectiveHarness(base, project, base)
    if has_local:
        out.notes.append(_HOME_LOCAL)
    for file, key in without:
        left = _without(files[file], key)
        if left != files[file]:
            out.removed.append((file, key))
        files[file] = left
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
    key = "disableAllHooks"
    project = [(f, files[f][key]) for f in (LOCAL, SHARED) if key in files[f]]
    file, value = project[0] if project else ("", None)  # the highest file that sets it decides
    if value is True:
        hooks, raw[key] = [], True
        out.applied.append(Change(file, key, "hooks off"))
    if base.raw_settings.get(key) is True and value is False:
        out.notes.append(
            "A project sets disableAllHooks false while home turns hooks off. The hooks page "
            f"says the project wins; a live check on Claude Code {CLAUDE_CODE_VERSION} saw the "
            "user setting win. Hooks stay off."
        )
    return hooks


def _rules(out: EffectiveHarness, files: dict[str, dict[str, Any]]) -> None:
    """Add deny rules, apply a project mode, and list what is not counted."""
    cfg = out.config
    deny, mode, decided = list(cfg.deny), cfg.default_mode, False
    known = {r for r in deny if not starts_at_source(r)}  # /path means another folder here
    from_project: list[str] = []
    for file in (LOCAL, SHARED):  # highest first
        data = files[file]
        perms = data.get("permissions", {})
        added = [r for r in dict.fromkeys(perms.get("deny", [])) if r not in known]
        known.update(added)
        deny += added
        from_project += added
        if added:  # a count only: rule text may be private and never goes into the report
            noun = "rule" if len(added) == 1 else "rules"
            out.applied.append(Change(file, "permissions.deny", f"{len(added)} deny {noun} added"))
        present = {
            "permissions.allow": "allow" in perms,
            "hooks": "hooks" in data,
            "autoMode": "autoMode" in data,
        }
        out.not_counted += [Change(file, k, _NOT_COUNTED[k]) for k, here in present.items() if here]
        value = perms.get("defaultMode")
        key = "permissions.defaultMode"
        if value is None:
            continue
        if value in ("auto", "bypassPermissions"):  # listed even when a higher file decided
            out.not_counted.append(Change(file, key, f"{value} is ignored from project files"))
        elif decided:
            continue
        elif cfg.is_bypass:
            out.not_counted.append(
                Change(file, key, "home mode is bypass: a project mode could only raise the grade")
            )
        else:
            mode, decided = value, True
            out.applied.append(Change(file, key, value))
    out.config = replace(cfg, deny=deny, default_mode=mode, project_deny=from_project)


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
            out.applied.append(
                Change(file, f"env.{_name(name)}", "counts, it only lowers the grade")
            )
        elif name not in out.config.env:
            out.not_counted.append(
                Change(file, f"env.{_name(name)}", "project env may wait for folder trust")
            )
        elif out.config.env[name] != text:
            del env[name]
            out.applied.append(
                Change(file, f"env.{_name(name)}", "differs from home: home value not counted")
            )
    for key in _RAW_KEYS:
        for file in (LOCAL, SHARED):
            if key in files[file]:  # the highest file that sets it decides
                if key not in raw:
                    out.not_counted.append(Change(file, key, "a project value is not counted"))
                elif _json(raw[key]) != _json(files[file][key]):
                    del raw[key]
                    out.applied.append(
                        Change(file, key, "differs from home: home value not counted")
                    )
                break
    out.config = replace(out.config, env=env)
