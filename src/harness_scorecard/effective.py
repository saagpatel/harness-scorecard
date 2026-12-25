"""Combine home, shared project and project local settings the way Claude Code does.

Reads three files: user ``<home>/settings.json`` (may be a link), shared
``<project>/.claude/settings.json`` and local ``<project>/.claude/settings.local.json``. The
project is a repository root (a real ``.git`` folder) or a folder outside any repository. It
refuses (``HarnessInputError``, exit 2 in the CLI) what it cannot read as one clear setup: a
subfolder of a repository, a linked worktree or other ``.git`` entry, the home folder, a project
file that is, or sits in, a link, two sources that are one file, a file over 1 MB or not a plain
file, invalid JSON, and a wrong type (null included) under a key the checks read. Keys the
checks do not read are not looked at, so a bad value there, which makes Claude Code skip the
whole file, goes unnoticed.

Credit goes only to what a ``claude -p`` session in the folder surely runs or applies. The
``permissions.allow``, command hooks (no ``if``, no ``args``) and ``env`` of both project files
wait for folder trust (the local file may be tracked in git, which is not checked): they are
listed in ``only_if_trusted`` and earn nothing. A project ``env`` value that differs from the
user's removes the user's credit for that name. What weakens counts at once:
``disableAllHooks`` or ``hooksEnabled: false``, and ``CLAUDE_CODE_SUBAGENT_MODEL`` from any file.
Deny rules apply at once. User hooks count, although an interactive session also holds them
back until the trust dialog is accepted; otherwise a home folder alone could earn no hook credit.

Combining (Claude Code 2.1.357, https://code.claude.com/docs/en/ settings.md and hooks.md):
lists join and keep every source; ``env`` is resolved as described above; any other key is won whole by the
highest of local, shared, user; project ``auto`` and ``bypassPermissions`` are ignored;
``autoMode`` is user-only. ``disableAllHooks``: local decides when it sets it; otherwise
``true`` in shared or user turns hooks off (a live check saw a user ``true`` beat a shared
``false``, which the hooks page denies). ``hooksEnabled`` is not documented; the highest file
that sets it decides, as in the existing loader. Read-only.
"""

from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from harness_scorecard.discovery import (
    HARNESS_TYPE_CLAUDE_CODE,
    HarnessConfig,
    _inventory_dir,
    _inventory_subdirs,
)
from harness_scorecard.parsing import HarnessInputError, flatten_hooks

if TYPE_CHECKING:
    from collections.abc import Callable, Collection

CLAUDE_CODE_VERSION = "2.1.357"
USER, SHARED, LOCAL = "user", "shared", "local"
MAX_BYTES = 1_000_000
Key = tuple[str, ...]
MODE, ALLOW, ENV, HOOKS, SWITCH = (
    ("permissions", "defaultMode"),
    ("permissions", "allow"),
    ("env",),
    ("hooks",),
    ("disableAllHooks",),
)
_MODES = ("default", "manual", "acceptEdits", "plan", "auto", "dontAsk", "bypassPermissions")
PENALTY_ENV = "CLAUDE_CODE_SUBAGENT_MODEL"  # the one env variable that only costs grade
OFF = ("hooksEnabled",)  # not in the docs; the existing loader honors false as "hooks off"


def _strs(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) and v.strip() for v in value)


def _env(value: object) -> bool:
    """Scalar values only, as the existing loader (it turns each into text)."""
    return isinstance(value, dict) and all(isinstance(v, str | int | float) for v in value.values())


def _group_ok(group: object) -> bool:
    if not isinstance(group, dict):
        return False
    handlers = group.get("hooks", [])
    return (
        isinstance(group.get("matcher", ""), str)
        and isinstance(handlers, list)
        and all(isinstance(h, dict) and _handler_ok(h) for h in handlers)
    )


def _handler_ok(handler: Any) -> bool:
    flags = (handler.get(k, False) for k in ("async", "asyncRewake"))
    return isinstance(handler.get("command", ""), str) and all(isinstance(f, bool) for f in flags)


def _hooks(value: object) -> bool:
    """``{event: [group]}``: groups are objects, ``matcher`` text, ``hooks`` a list of objects."""
    if not isinstance(value, dict):
        return False
    return all(isinstance(v, list) and all(_group_ok(g) for g in v) for v in value.values())


def _worktree(value: object) -> bool:
    """Claude Code rejects the whole file for ``worktree: true``; an object is required."""
    return isinstance(value, dict) and bool(value) and isinstance(value.get("enabled", True), bool)


def _positive(value: object, kinds: tuple[type, ...]) -> bool:
    return isinstance(value, kinds) and not isinstance(value, bool) and value > 0  # ty: ignore[unsupported-operator]


# Every key the checks read: shape, how files combine ("join", "top" = highest file wins whole,
# "switch"), and which sources may set it.
_ALL = (USER, SHARED, LOCAL)
_TABLE: dict[Key, tuple[Callable[[Any], bool], str, tuple[str, ...]]] = {
    ("permissions", "deny"): (_strs, "join", _ALL),
    ALLOW: (_strs, "join", _ALL),
    MODE: (lambda v: v in _MODES, "top", _ALL),
    ("autoMode", "hard_deny"): (_strs, "join", (USER,)),
    ENV: (_env, "top", _ALL),
    HOOKS: (_hooks, "join", _ALL),
    ("worktree",): (_worktree, "top", _ALL),
    ("skillListingBudgetFraction",): (lambda v: _positive(v, (int, float)) and v <= 1, "top", _ALL),
    ("maxSkillDescriptionChars",): (lambda v: _positive(v, (int,)), "top", _ALL),
    SWITCH: (lambda v: isinstance(v, bool), "switch", _ALL),
    OFF: (lambda v: isinstance(v, bool), "switch", _ALL),
}


@dataclass(frozen=True, slots=True)
class Origin:
    """A source (user, shared or local) and the table key a value came from."""

    source: str
    key: Key


@dataclass(slots=True)
class EffectiveHarness:
    """The combined config, plus where every part of it came from."""

    project: Path
    files: dict[str, str]  # source -> file name as shown (only sources that exist)
    set_keys: dict[str, list[Key]]  # source -> table keys that file sets
    config: HarnessConfig = field(init=False)
    rule_origins: dict[tuple[str, str], list[Origin]] = field(default_factory=dict)
    mode_origin: Origin | None = None
    hook_origins: list[list[Origin]] = field(default_factory=list)  # parallel to config.hooks
    hooks_off: Origin | None = None
    ignored: list[tuple[Origin, str]] = field(default_factory=list)
    only_if_trusted: list[tuple[Origin, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _same(a: Path, b: Path) -> bool:
    try:
        return a.samefile(b)
    except OSError:
        return False


def _check_project(project: Path, home_dir: Path) -> None:
    """Refuse every folder that is not a repository root or a folder outside any repository."""
    if not project.is_dir():
        msg = f"Project folder not found: {project}"
        raise FileNotFoundError(msg)
    if _same(project, home_dir):
        msg = f"{project} is the home folder; scan one project folder inside it."
        raise HarnessInputError(msg)
    marker = project / ".git"
    if os.path.lexists(marker):  # only a real folder is a repository root
        if marker.is_symlink() or not marker.is_dir():
            kind = "a linked worktree" if marker.is_file() else "not a plain folder"
            msg = f"{marker} is {kind}; scan the repository's main checkout (a real .git folder)."
            raise HarnessInputError(msg)
        return
    for parent in project.parents:
        if os.path.lexists(parent / ".git") and not _same(parent, home_dir):  # not a home repo
            msg = f"{project} is inside a repository; scan {parent} instead."
            raise HarnessInputError(msg)


def _refuse(token: str) -> None:
    raise ValueError(token)  # NaN and Infinity are not JSON


def _open(path: Path, *, project: bool) -> int | None:
    """Open a settings file; ``None`` if missing. A project file must not be, or sit in, a link."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)  # a FIFO must not block the open
    try:
        if not project:
            return os.open(path, flags)
        if hasattr(os, "O_NOFOLLOW") and os.open in os.supports_dir_fd:
            folder = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                return os.open(path.name, flags | os.O_NOFOLLOW, dir_fd=folder)
            finally:
                os.close(folder)
        # No O_NOFOLLOW or dir_fd (Windows): lstat is the best check there, and is not race-free.
        if path.parent.is_symlink() or path.is_symlink():
            raise OSError(0, "a link")
        return os.open(path, flags)
    except FileNotFoundError:
        return None


def _read(
    path: Path, label: str, *, project: bool
) -> tuple[dict[str, Any], tuple[int, int]] | None:
    """Read one settings file as a plain, size-limited file; ``None`` if missing."""
    try:
        fd = _open(path, project=project)
    except (OSError, ValueError) as exc:
        msg = f"{label}: cannot open ({getattr(exc, 'strerror', None) or exc}); a link is not read."
        raise HarnessInputError(msg) from exc
    if fd is None:
        return None
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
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
    return data, (info.st_dev, info.st_ino)


def _get(data: dict[str, Any], key: Key) -> tuple[bool, Any]:
    inner: Any = data
    for part in key:
        if not isinstance(inner, dict) or part not in inner:
            return False, None
        inner = inner[part]
    return True, inner


def _validate(label: str, data: dict[str, Any]) -> None:
    """Stop on a wrong type (null included) under any key the checks read, or its parent."""
    for key, (valid, _, _) in _TABLE.items():
        parent = data.get(key[0])
        if len(key) > 1 and key[0] in data and not isinstance(parent, dict):
            msg = f"{label}: '{key[0]}' must be an object, not {type(parent).__name__}."
            raise HarnessInputError(msg)
        present, value = _get(data, key)
        if present and not valid(value):
            msg = f"{label}: '{'.'.join(key)}' has the wrong value type ({type(value).__name__})."
            raise HarnessInputError(msg)


def _full_handlers(section: dict[str, Any]) -> list[tuple[str, str, str, bool]]:
    """Command handlers a session runs: (event, matcher, command, async).

    Counted: ``type`` command (Claude Code ignores an entry without it), a non-empty command,
    no ``if``, no ``args``.
    """
    return [
        (
            event,
            group.get("matcher", ""),
            h["command"],
            bool(h.get("async") or h.get("asyncRewake")),
        )
        for event, groups in section.items()
        for group in groups
        for h in group.get("hooks", [])
        if str(h.get("command", "")).strip()
        and h.get("type") == "command"
        and not {"if", "args"} & h.keys()
    ]


def _without(data: dict[str, Any], key: Key) -> dict[str, Any]:
    if len(key) == 1:
        return {k: v for k, v in data.items() if k != key[0]}
    return {**data, key[0]: {k: v for k, v in data[key[0]].items() if k != key[1]}}


def load_effective(
    project: Path | str,
    *,
    home: Path | str | None = None,
    drop: Collection[tuple[str, Key | None]] = (),
) -> EffectiveHarness:
    """Load the settings a session started in ``project`` would combine.

    ``home`` is the user's Claude folder (default ``~/.claude``). ``drop`` removes one whole
    source ``(source, None)`` or one table key ``(source, key)`` for what-if grading.

    Raises ``FileNotFoundError`` when none of the three files exists (what ``drop`` removes still
    counts as existing), and :class:`HarnessInputError` (a ``ValueError``) for every refusal.
    """
    try:
        project = Path(project).expanduser().resolve()
        user_dir = Path(home).expanduser() if home is not None else Path.home() / ".claude"
        _check_project(project, Path.home().resolve())
    except (OSError, ValueError, RuntimeError) as exc:
        if isinstance(exc, FileNotFoundError | HarnessInputError):
            raise
        msg = f"Cannot resolve the folders: {exc}"
        raise HarnessInputError(msg) from exc
    user_label = "~/.claude/settings.json" if home is None else "<home>/settings.json"
    paths = {
        USER: (user_dir / "settings.json", user_label),
        SHARED: (project / ".claude" / "settings.json", ".claude/settings.json"),
        LOCAL: (project / ".claude" / "settings.local.json", ".claude/settings.local.json"),
    }
    loaded: dict[str, dict[str, Any]] = {}
    identities: dict[tuple[int, int], str] = {}
    for source, (path, label) in paths.items():
        found = _read(path, label, project=source != USER)
        if found is None:
            continue
        data, identity = found
        if identity in identities:
            msg = f"{label} and {paths[identities[identity]][1]} are the same file."
            raise HarnessInputError(msg)
        identities[identity] = source
        _validate(label, data)
        loaded[source] = data
    if not loaded:
        msg = f"No Claude Code settings files found for {project} or {user_dir}"
        raise FileNotFoundError(msg)
    kept = {s: d for s, d in loaded.items() if (s, None) not in drop}
    for source, key in drop:
        if key is not None and source in kept and _get(kept[source], key)[0]:
            kept[source] = _without(kept[source], key)
    keys = {s: [key for key in _TABLE if _get(d, key)[0]] for s, d in loaded.items()}
    harness = EffectiveHarness(project, {s: paths[s][1] for s in loaded}, keys)
    _combine(harness, kept, user_dir)
    return harness


def _wait(h: EffectiveHarness, origin: Origin, value: Any, project_env: dict[str, str]) -> None:
    """File a value that waits for trust: it earns nothing. Project env is kept as text."""
    if origin.key == HOOKS:
        waits = [f"{e} [{m or '*'}] {c}" for e, m, c, _ in _full_handlers(value)]
    else:
        waits = [n for n in value if n != PENALTY_ENV] if origin.key == ENV else value
    h.only_if_trusted.extend((origin, text) for text in waits)
    if origin.key == ENV:
        project_env.update({str(k): str(v) for k, v in value.items()})


def _ignored(source: str, key: Key, value: Any, scopes: tuple[str, ...]) -> str:
    if source not in scopes:
        return "read from user settings only"
    if key == MODE and source != USER and value in ("auto", "bypassPermissions"):
        return f"{value} does not take effect from project files"
    return ""


def _fold(h: EffectiveHarness, layers: dict[str, dict[str, Any]]) -> tuple[Any, ...]:
    """Fold the sources, lowest to highest: rules, hooks, top values, switches, env by source."""
    rules: dict[str, dict[str, list[Origin]]] = {"deny": {}, "allow": {}, "hard_deny": {}}
    hooks: dict[tuple[str, str, str, bool], list[Origin]] = {}
    top: dict[Key, tuple[Any, Origin]] = {}
    flags: dict[tuple[str, Key], tuple[bool, Origin]] = {}
    envs: dict[str, dict[str, str]] = {USER: {}, SHARED: {}}  # SHARED holds both project files
    for source in (USER, SHARED, LOCAL):
        for key, (_, how, scopes) in _TABLE.items():
            present, value = _get(layers.get(source, {}), key)
            origin = Origin(source, key)
            if not present:
                continue
            if why := _ignored(source, key, value, scopes):
                h.ignored.append((origin, why))
            elif key in (ALLOW, HOOKS, ENV) and source != USER:
                _wait(h, origin, value, envs[SHARED])
            elif key == ENV:
                envs[USER] = {str(k): str(v) for k, v in value.items()}
            elif how == "switch":
                flags[source, key] = (value, origin)
            elif how == "top":
                top[key] = (value, origin)
            else:
                adds = _full_handlers(value) if key == HOOKS else value
                for item in adds:
                    store: dict[Any, list[Origin]] = hooks if key == HOOKS else rules[key[-1]]
                    bucket = store.setdefault(item, [])
                    bucket += [] if origin in bucket else [origin]
    return rules, hooks, top, flags, envs


def _hooks_off(
    h: EffectiveHarness, flags: dict[tuple[str, Key], tuple[bool, Origin]]
) -> Origin | None:
    """Where hooks are switched off.

    ``hooksEnabled: false`` in the highest file that sets it turns them off. For
    ``disableAllHooks`` the local file decides when it sets the switch; otherwise a ``true`` in
    shared or user does.
    """
    switched = [(value, origin) for (_, key), (value, origin) in flags.items() if key == OFF]
    if switched and switched[-1][0] is False:  # the highest file that sets it decides
        return switched[-1][1]
    local = flags.get((LOCAL, SWITCH))
    if local is not None:
        return local[1] if local[0] else None
    on = [flag for s in (SHARED, USER) if (flag := flags.get((s, SWITCH))) and flag[0]]
    if on and any(not value for (_, key), (value, _) in flags.items() if key == SWITCH):
        h.notes.append(
            "disableAllHooks differs between user and shared settings. The hooks page says the "
            f"higher file wins; a live check on Claude Code {CLAUDE_CODE_VERSION} saw true win. "
            "Hooks are counted as off."
        )
    return on[0][1] if on else None


def _combine(h: EffectiveHarness, layers: dict[str, dict[str, Any]], user_dir: Path) -> None:
    """Settle ``h``. The typed config and ``raw_settings`` come from one result."""
    rules, hooks, top, flags, envs = _fold(h, layers)
    user_env, project_env = envs[USER], envs[SHARED]
    env = {k: v for k, v in user_env.items() if project_env.get(k, v) == v}
    if PENALTY_ENV in project_env:
        env[PENALTY_ENV] = project_env[PENALTY_ENV]
    off = _hooks_off(h, flags)
    perms: dict[str, Any] = {k: list(rules[k]) for k in ("deny", "allow")}
    raw: dict[str, Any] = {"permissions": perms}
    if MODE in top:
        perms["defaultMode"] = top[MODE][0]
    if rules["hard_deny"]:
        raw["autoMode"] = {"hard_deny": list(rules["hard_deny"])}
    raw.update({key[0]: value for key, (value, _) in top.items() if len(key) == 1})
    if env:
        raw["env"] = env
    if off is not None:
        raw["disableAllHooks"] = True  # also stands for hooksEnabled: false
    elif hooks:
        raw["hooks"] = {}
        for event, matcher, command, is_async in hooks:
            handler: dict[str, Any] = {"type": "command", "command": command}
            if is_async:
                handler["async"] = True
            raw["hooks"].setdefault(event, []).append({"matcher": matcher, "hooks": [handler]})
    h.config = HarnessConfig(
        root=user_dir,
        harness_type=HARNESS_TYPE_CLAUDE_CODE,
        default_mode=str(perms.get("defaultMode", "default")),
        deny=list(rules["deny"]),
        allow=list(rules["allow"]),
        env=dict(env),
        hard_deny=list(rules["hard_deny"]),
        hooks=flatten_hooks(raw.get("hooks")),
        rule_files=_inventory_dir(user_dir / "rules", ".md"),
        agent_files=_inventory_dir(user_dir / "agents", ".md"),
        skill_dirs=_inventory_subdirs(user_dir / "skills"),
        has_claude_md=(user_dir / "CLAUDE.md").is_file(),
        raw_settings=raw,
    )
    h.rule_origins = {(kind, rule): o for kind, group in rules.items() for rule, o in group.items()}
    h.mode_origin = top[MODE][1] if MODE in top else None
    h.hook_origins = [hooks[(x.event, x.matcher, x.command, x.async_hook)] for x in h.config.hooks]
    h.hooks_off = off
