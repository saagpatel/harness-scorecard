"""Combine home, shared project and project local settings the way Claude Code does.

Three files only: user ``<home>/settings.json``, shared ``<project>/.claude/settings.json`` and
local ``<project>/.claude/settings.local.json``, for a project that is a repository root or sits
outside any repository. Everything else is refused (exit 2) with file and key: a subfolder, a
linked worktree, the home folder, two sources that are one file, bad JSON, a wrong type (null
included) under a key the checks read, a file over 1 MB, a folder or FIFO in place of a file.

Rules, read 2026-12-24 against Claude Code 2.1.357, https://code.claude.com/docs/en/ settings.md:
precedence local, shared, user; lists join, any other key is won whole by the highest file;
``defaultMode`` auto and bypassPermissions do nothing from project files; shared allow rules and
``env`` wait for folder trust; ``autoMode`` is user-only. hooks.md: hooks join; ``disableAllHooks``
follows precedence, but a live check on 2.1.357 saw a user ``true`` beat a shared ``false``, so a
``true`` in shared or user turns hooks off unless local sets the switch. Read-only.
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
OFF = ("hooksEnabled",)  # not in the docs; the existing loader honors false as "hooks off"


def _strs(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) and v.strip() for v in value)


def _hard_deny(value: object) -> bool:
    return isinstance(value, str) or _strs(value)  # a multiline string is a supported form


def _env(value: object) -> bool:
    """Scalar values only, as the existing loader (it turns each into text)."""
    scalar = (str, int, float, bool)
    return isinstance(value, dict) and all(isinstance(v, scalar) for v in value.values())


def _group_ok(group: object) -> bool:
    if not isinstance(group, dict):
        return False
    handlers = group.get("hooks", [])
    return (
        isinstance(group.get("matcher", ""), str)
        and isinstance(handlers, list)
        and all(isinstance(h, dict) and isinstance(h.get("command", ""), str) for h in handlers)
    )


def _hooks(value: object) -> bool:
    """``{event: [group]}``: groups are objects, ``matcher`` text, ``hooks`` a list of objects."""
    if not isinstance(value, dict):
        return False
    return all(isinstance(v, list) and all(_group_ok(g) for g in v) for v in value.values())


def _worktree(value: object) -> bool:
    if isinstance(value, dict):
        return bool(value) and isinstance(value.get("enabled", True), bool)
    return isinstance(value, bool)


def _positive(value: object, kinds: tuple[type, ...]) -> bool:
    return isinstance(value, kinds) and not isinstance(value, bool) and value > 0  # ty: ignore[unsupported-operator]


# Every key the checks read: shape, how files combine ("join", "top" = highest file wins whole,
# "switch"), and which sources may set it.
_ALL = (USER, SHARED, LOCAL)
_TABLE: dict[Key, tuple[Callable[[Any], bool], str, tuple[str, ...]]] = {
    ("permissions", "deny"): (_strs, "join", _ALL),
    ALLOW: (_strs, "join", _ALL),
    MODE: (lambda v: v in _MODES, "top", _ALL),
    ("autoMode", "hard_deny"): (_hard_deny, "join", (USER,)),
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

    def label(self, origin: Origin) -> str:
        """``file key`` as shown to the user."""
        return f"{self.files[origin.source]} {'.'.join(origin.key)}"


def _check_project(project: Path, home_dir: Path) -> None:
    """Refuse every folder that is not a repository root or a folder outside any repository."""
    if not project.is_dir():
        msg = f"Project folder not found: {project}"
        raise FileNotFoundError(msg)
    marker = project / ".git"
    enclosing: Path | None = None
    for parent in () if marker.exists() else project.parents:
        if parent.samefile(home_dir):  # also on a case-insensitive disk
            break  # a repository rooted at the home folder does not count
        if (parent / ".git").exists():
            enclosing = parent
            break
    if project.samefile(home_dir):
        msg = f"{project} is the home folder; scan one project folder inside it."
    elif marker.is_file():
        msg = f"{project} is a linked worktree; scan the repository's main checkout."
    elif enclosing is not None:
        msg = f"{project} is inside a repository; scan {enclosing} instead."
    else:
        return
    raise HarnessInputError(msg)


def _refuse(token: str) -> None:
    raise ValueError(token)  # NaN and Infinity are not JSON


def _read(path: Path, label: str) -> tuple[dict[str, Any], tuple[int, int]] | None:
    """Read one settings file as a plain, size-limited, regular file; ``None`` if missing."""
    try:
        fd = os.open(
            path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
        )  # a FIFO must not block the open
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        msg = f"{label}: cannot open ({exc.strerror})."
        raise HarnessInputError(msg) from exc
    info = os.fstat(fd)
    regular = stat.S_ISREG(info.st_mode)
    raw = b""
    if regular:
        with os.fdopen(fd, "rb") as handle:
            raw = handle.read(MAX_BYTES + 1)
    else:
        os.close(fd)
    if not regular:
        msg = f"{label}: not a regular file."
    elif len(raw) > MAX_BYTES:
        msg = f"{label}: larger than {MAX_BYTES} bytes."
    else:
        try:
            data = json.loads(raw.decode("utf-8"), parse_constant=_refuse)
        except (ValueError, RecursionError) as exc:
            msg = f"{label}: not valid JSON."
            raise HarnessInputError(msg) from exc
        if isinstance(data, dict):
            return data, (info.st_dev, info.st_ino)
        msg = f"{label}: JSON root must be an object."
    raise HarnessInputError(msg)


def _get(data: dict[str, Any], key: Key) -> tuple[bool, Any]:
    inner: Any = data
    for part in key:
        if not isinstance(inner, dict) or part not in inner:
            return False, None
        inner = inner[part]
    return True, inner


def _kind(value: object) -> str:
    return "null" if value is None else type(value).__name__


def _validate(label: str, data: dict[str, Any]) -> None:
    """Stop on a wrong type (null included) under any key the checks read, or its parent."""
    for key, (valid, _, _) in _TABLE.items():
        parent = data.get(key[0])
        if len(key) > 1 and key[0] in data and not isinstance(parent, dict):
            msg = f"{label}: '{key[0]}' must be an object, not {_kind(parent)}."
            raise HarnessInputError(msg)
        present, value = _get(data, key)
        if present and not valid(value):
            msg = f"{label}: '{'.'.join(key)}' has the wrong value type ({_kind(value)})."
            raise HarnessInputError(msg)


def _without(data: dict[str, Any], key: Key) -> dict[str, Any]:
    if len(key) == 1:
        return {k: v for k, v in data.items() if k != key[0]}
    return {**data, key[0]: {k: v for k, v in data[key[0]].items() if k != key[1]}}


def _lines(value: list[str] | str) -> list[str]:
    """A rule list; a multiline string (supported for ``hard_deny``) is one rule per line."""
    if isinstance(value, str):
        return [line.strip() for line in value.splitlines() if line.strip()]
    return value


def _full_handlers(section: dict[str, Any]) -> list[tuple[str, str, str, bool]]:
    """Command handlers a session runs: (event, matcher, command, async).

    Counted: ``type`` command (or absent) with a non-empty command, no ``if`` and no ``args``.
    """
    return [
        (event, group.get("matcher", ""), h["command"], h.get("async") is True)
        for event, groups in section.items()
        for group in groups
        for h in group.get("hooks", [])
        if str(h.get("command", "")).strip()
        and h.get("type", "command") == "command"
        and not {"if", "args"} & h.keys()
    ]


def load_effective(
    project: Path | str,
    *,
    home: Path | str | None = None,
    drop: Collection[tuple[str, Key | None]] = (),
) -> EffectiveHarness:
    """Load the settings a session started in ``project`` would combine.

    ``home`` is the user's Claude folder (default ``~/.claude``). ``drop`` removes one whole
    source ``(source, None)`` or one table key ``(source, key)`` for what-if grading.

    Raises ``FileNotFoundError`` when none of the three files exists, and
    :class:`HarnessInputError` (a ``ValueError``) for every refusal described above.
    """
    project = Path(project).expanduser().resolve()
    user_dir = Path(home).expanduser() if home is not None else Path.home() / ".claude"
    _check_project(project, Path.home().resolve())
    user_label = "~/.claude/settings.json" if home is None else "<home>/settings.json"
    paths = {
        USER: (user_dir / "settings.json", user_label),
        SHARED: (project / ".claude" / "settings.json", ".claude/settings.json"),
        LOCAL: (project / ".claude" / "settings.local.json", ".claude/settings.local.json"),
    }
    loaded: dict[str, dict[str, Any]] = {}
    identities: dict[tuple[int, int], str] = {}
    for source, (path, label) in paths.items():
        found = _read(path, label)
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
    harness = EffectiveHarness(
        project,
        {s: paths[s][1] for s in loaded},
        {s: [key for key in _TABLE if _get(d, key)[0]] for s, d in loaded.items()},
    )
    _combine(harness, kept, user_dir)
    return harness


def _fold(h: EffectiveHarness, layers: dict[str, dict[str, Any]]) -> tuple[Any, Any, Any, Any]:
    """Fold the kept sources, lowest to highest: (rules, hooks, top values, switches)."""
    rules: dict[str, dict[str, list[Origin]]] = {"deny": {}, "allow": {}, "hard_deny": {}}
    hooks: dict[tuple[str, str, str, bool], list[Origin]] = {}
    top: dict[Key, tuple[Any, Origin]] = {}
    flags: dict[tuple[str, Key], tuple[bool, Origin]] = {}
    for source in (USER, SHARED, LOCAL):
        for key, (_, how, scopes) in _TABLE.items():
            present, value = _get(layers.get(source, {}), key)
            origin = Origin(source, key)
            if not present:
                continue
            if source not in scopes:
                h.ignored.append((origin, "read from user settings only"))
            elif key == MODE and source != USER and value in ("auto", "bypassPermissions"):
                h.ignored.append((origin, f"{value} does not take effect from project files"))
            elif source == SHARED and key in (ALLOW, ENV):
                h.only_if_trusted.extend((origin, name) for name in value)
            elif how == "switch":
                flags[source, key] = (value, origin)
            elif how == "top":
                merged = {**top[key][0], **value} if key == ENV and key in top else value
                top[key] = (merged, origin)  # env is merged per variable (settings reference)
            else:
                adds = _full_handlers(value) if key == HOOKS else _lines(value)
                for item in adds:
                    store: dict[Any, list[Origin]] = hooks if key == HOOKS else rules[key[-1]]
                    bucket = store.setdefault(item, [])
                    bucket += [] if origin in bucket else [origin]
    return rules, hooks, top, flags


def _hooks_off(
    h: EffectiveHarness, flags: dict[tuple[str, Key], tuple[bool, Origin]]
) -> Origin | None:
    """Where hooks are switched off.

    ``hooksEnabled: false`` anywhere turns them off. For ``disableAllHooks`` the local file
    decides when it sets the switch; otherwise a ``true`` in shared or user does.
    """
    unset = (False, None)
    for (_, key), (value, origin) in flags.items():
        if key == OFF and value is False:
            return origin
    local = flags.get((LOCAL, SWITCH))
    if local is not None:
        return local[1] if local[0] else None
    on = [flag for s in (SHARED, USER) if (flag := flags.get((s, SWITCH), unset)) and flag[0]]
    if on and any(not value for (_, key), (value, _) in flags.items() if key == SWITCH):
        h.notes.append(
            "disableAllHooks differs between user and shared settings. The hooks page says the "
            f"higher file wins; a live check on Claude Code {CLAUDE_CODE_VERSION} saw true win. "
            "Hooks are counted as off."
        )
    return on[0][1] if on else None


def _combine(h: EffectiveHarness, layers: dict[str, dict[str, Any]], user_dir: Path) -> None:
    """Settle ``h``. The typed config and ``raw_settings`` come from one result."""
    rules, hooks, top, flags = _fold(h, layers)
    off = _hooks_off(h, flags)
    perms: dict[str, Any] = {k: list(rules[k]) for k in ("deny", "allow")}
    raw: dict[str, Any] = {"permissions": perms}
    if MODE in top:
        perms["defaultMode"] = top[MODE][0]
    if rules["hard_deny"]:
        raw["autoMode"] = {"hard_deny": list(rules["hard_deny"])}
    raw.update({key[0]: value for key, (value, _) in top.items() if len(key) == 1})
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
        env={str(k): str(v) for k, v in raw.get("env", {}).items()},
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
