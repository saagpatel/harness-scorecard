"""Combine home, shared project and project local settings the way Claude Code does.

``scan ~/.claude`` grades one folder. A real session also reads the project's shared
``.claude/settings.json`` and its local ``.claude/settings.local.json``. This module loads
those files into the same :class:`HarnessConfig` the checks already use, and keeps a map from
each rule, hook and mode back to the file and key it came from.

Only the settings the scorecard's checks read are admitted (``_TABLE``). Anything else, a value
of the wrong shape, or an explicit ``null`` is ignored for credit and listed in
:attr:`EffectiveHarness.ignored`. The raw settings and the typed config are both built from
one settled result, so they cannot disagree.

Rules, read 2026-12-24 against Claude Code 2.1.357, all under https://code.claude.com/docs/en/:
settings.md (precedence: managed, command line, local, shared, user; lists combine; auto and
bypassPermissions are ignored from project files; shared allow and env wait for trust;
autoMode is user-only; the local file is the repository root's, or the main checkout's in a
worktree, and stays in the session folder in the home folder or outside a repository; a
leftover local file in the session folder is still read, so it counts only where it weakens)
and hooks.md (``disableAllHooks``: the local file decides when it sets it; between shared and
user the page and a live check disagree, so a ``true`` in either counts as off, with a note).

Read-only. Organization settings, command-line settings, plugins and environment are not read;
they are named in :attr:`EffectiveHarness.not_read`.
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
from harness_scorecard.parsing import HarnessInputError, HookEntry
from harness_scorecard.parsing import as_dict as _as_dict
from harness_scorecard.parsing import flatten_hooks as _flatten_hooks

if TYPE_CHECKING:
    from collections.abc import Callable, Collection

CLAUDE_CODE_VERSION = "2.1.357"
USER, SHARED, LOCAL = "user", "shared", "local"
SCOPE_LABEL = {USER: "user settings", SHARED: "shared project settings", LOCAL: "project local"}
IGNORED_FROM_PROJECT = ("bypassPermissions", "auto")
# permission-modes.md; "manual" is an accepted alias for "default".
_MODES = frozenset({"default", "acceptEdits", "plan", "auto", "dontAsk", "bypassPermissions"})

NOT_READ = (
    "organization (managed) settings",
    "command-line --settings",
    "plugins and their hooks",
    "environment variables",
    "whether the project folder is trusted",
    "keys outside the table (they are listed as ignored; their schema is not checked, so a "
    "file Claude Code rejects for an unseen key still counts)",
    "a .git folder that is not a real repository (it is taken as the repository root)",
    "whether the local settings file is tracked by git (a tracked file's allow rules wait "
    "for trust; they are counted as active here)",
)


def _list(value: object) -> bool:
    return isinstance(value, list)


def _mode(value: object) -> bool:
    return isinstance(value, str) and value in (*_MODES, "manual")


def _worktree(value: object) -> bool:
    return isinstance(value, bool | dict)


def _chars(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _fraction(value: object) -> bool:
    numeric = isinstance(value, int | float) and not isinstance(value, bool)
    return numeric and 0 < value <= 1  # type: ignore[operator]  # NaN and infinity fail this


def _dict(value: object) -> bool:
    return isinstance(value, dict)


# Every key the checks read: where, what shape, how layers combine, which scopes may set it.
# ``rules`` lists union, ``env`` merges per name, the rest take the highest layer that sets it.
_ALL = (USER, SHARED, LOCAL)
_TABLE: dict[str, tuple[Callable[[object], bool], str, tuple[str, ...]]] = {
    "permissions.deny": (_list, "rules", _ALL),
    "permissions.allow": (_list, "rules", _ALL),  # shared allow waits for trust
    "permissions.defaultMode": (_mode, "mode", _ALL),
    "autoMode.hard_deny": (_list, "rules", (USER,)),
    "env": (_dict, "env", _ALL),  # shared env waits for trust
    "hooks": (_dict, "hooks", _ALL),
    "worktree": (_worktree, "worktree", _ALL),
    "skillListingBudgetFraction": (_fraction, "scalar", _ALL),
    "maxSkillDescriptionChars": (_chars, "scalar", _ALL),
}
# Claude Code rejects a whole file when one of these has the wrong type (or a parent object or
# a switch does). Such a file counts only where it weakens the setup. Any other key with the
# wrong type simply earns nothing.
_STRUCTURAL = frozenset(
    {"permissions.deny", "permissions.allow", "autoMode.hard_deny", "env", "hooks"}
)
_SWITCHES = ("disableAllHooks", "hooksEnabled")
# A shared env value is held back for trust, except one that can only cost the grade.
_PENALTY_ENV = frozenset({"CLAUDE_CODE_SUBAGENT_MODEL"})
# What a file that only counts where it weakens (leftover, or with a wrong-typed key) may set.
_WEAKENING = ("permissions.allow", "permissions.defaultMode", "env", "worktree")
_PARENTS = ("permissions", "autoMode")


@dataclass(frozen=True, slots=True)
class Origin:
    """Where a value came from: the scope, the file as shown to the user, and the key."""

    scope: str
    file: str
    key: str


@dataclass(frozen=True, slots=True)
class Ignored:
    """A value that earns no credit from this file, and why."""

    scope: str
    file: str
    key: str
    reason: str


@dataclass(frozen=True, slots=True)
class TrustedOnly:
    """A value from the shared project file. Claude Code uses it only after trust."""

    rule: str
    file: str
    key: str


@dataclass(slots=True)
class EffectiveHarness:
    """The combined config, plus where every part of it came from."""

    config: HarnessConfig
    project: Path
    home: Path
    origins: dict[tuple[str, str], list[Origin]] = field(default_factory=dict)
    # One list per hook in ``config.hooks``: every file that registers it (a handler named in
    # several files runs once, and stays active until the last of them is gone).
    hook_origins: list[list[Origin]] = field(default_factory=list)
    ignored: list[Ignored] = field(default_factory=list)
    only_if_trusted: list[TrustedOnly] = field(default_factory=list)
    sources_read: list[Origin] = field(default_factory=list)
    # Keys each source file sets, as ``a`` or ``permissions.a``, for one-key-at-a-time regrading.
    source_keys: dict[str, list[str]] = field(default_factory=dict)
    not_read: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def origin(self, kind: str, value: str = "") -> list[Origin]:
        """Origins of a rule (``deny``, ``allow``, ``hard_deny``) or of ``default_mode``."""
        return self.origins.get((kind, value), [])


@dataclass(slots=True)
class _Layer:
    scope: str
    file: str
    data: dict[str, Any]
    # A leftover local file in the session folder: read only where it weakens the setup.
    weaken_only: bool = False


def find_repo_root(start: Path) -> Path | None:
    """The git repository root for ``start``; for a worktree, the main checkout's root."""
    for folder in (start, *start.parents):
        marker = folder / ".git"
        if marker.is_dir():
            return folder
        if marker.is_file():
            return _main_checkout(marker) or folder
    return None


def _main_checkout(git_file: Path) -> Path | None:
    try:
        text = git_file.read_text(encoding="utf-8").strip()
        if not text.startswith("gitdir:"):
            return None
        admin = Path(text.removeprefix("gitdir:").strip())
        if not admin.is_absolute():
            admin = (git_file.parent / admin).resolve()
        common = admin / (admin / "commondir").read_text(encoding="utf-8").strip()
        common = common.resolve()
    except (OSError, ValueError):
        return None
    return common.parent if common.name == ".git" else None


def _display(path: Path, project: Path, home: Path, default_home: Path) -> str:
    if path.parent.resolve() == home:
        return f"~/.claude/{path.name}" if home == default_home else f"<home>/{path.name}"
    try:
        return path.relative_to(project).as_posix()
    except ValueError:
        return os.path.relpath(path, project).replace(os.sep, "/")


def _leaf_keys(data: dict[str, Any]) -> list[str]:
    keys: list[str] = []
    for key, value in data.items():
        if key in ("permissions", "autoMode") and isinstance(value, dict):
            keys.extend(f"{key}.{inner}" for inner in value)
        else:
            keys.append(key)
    return keys


def _drop(data: dict[str, Any], keys: Collection[str]) -> dict[str, Any]:
    pruned = dict(data)
    for dotted in keys:
        head, _, tail = dotted.partition(".")
        if not tail:
            pruned.pop(head, None)
        elif isinstance(pruned.get(head), dict):
            inner = dict(pruned[head])
            inner.pop(tail, None)
            pruned[head] = inner
    return pruned


def _read(path: Path) -> dict[str, Any]:
    """Read one settings file. Invalid JSON (NaN and Infinity included) is an input error."""

    def refuse(token: str) -> None:
        raise ValueError(token)

    try:
        value = json.loads(path.read_text(encoding="utf-8"), parse_constant=refuse)
    except (ValueError, OSError, RecursionError) as exc:
        message = f"Cannot read {path}: invalid or unreadable JSON."
        raise HarnessInputError(message) from exc
    if not isinstance(value, dict):
        message = f"Cannot read {path}: JSON root must be an object."
        raise HarnessInputError(message)
    return value


def _is_file(path: Path) -> bool:
    """True for a file. Missing is False; an unreadable folder on the way is an error."""
    try:
        return stat.S_ISREG(path.stat().st_mode)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError as exc:
        message = f"Cannot read {path}: {exc.strerror}."
        raise HarnessInputError(message) from exc


def _same_dir(a: Path, b: Path) -> bool:
    try:
        return a.samefile(b)
    except OSError:
        return False


def _candidates(project: Path, home: Path) -> list[tuple[str, Path, bool]]:
    """The sources a session started in ``project`` reads: (scope, path, weaken_only).

    Sources are logical: two roles that point at one file stay two sources. The one exception
    is a session in the home folder, where the user and shared roles are the same file.
    """
    root = find_repo_root(project)
    local_dir = project
    if root is not None and root != project and not _same_dir(root, Path.home()):
        local_dir = root  # the one local folder Claude Code uses
    user_file, shared_file = home / "settings.json", project / ".claude" / "settings.json"
    found = [(USER, user_file, False)]
    if not _same_dir(project / ".claude", home):  # a session in the home folder
        found.append((SHARED, shared_file, False))
    if local_dir != project:
        found.append((LOCAL, project / ".claude" / "settings.local.json", True))
    found.append((LOCAL, local_dir / ".claude" / "settings.local.json", False))
    return [(scope, path, weak) for scope, path, weak in found if _is_file(path)]


def _collect_layers(
    project: Path, home: Path, drop: Collection[tuple[str, str]]
) -> tuple[list[_Layer], list[Origin], list[str], bool]:
    """Return layers kept, sources read, extra not-read notes, and whether any file exists."""
    default_home = (Path.home() / ".claude").resolve()
    chosen = _candidates(project, home)
    layers: list[_Layer] = []
    read: list[Origin] = []
    for scope, path, weaken_only in chosen:
        shown = _display(path, project, home, default_home)
        whole = {key for file, key in drop if file == shown}
        if "" in whole:
            continue
        layers.append(_Layer(scope, shown, _drop(_read(path), whole), weaken_only))
        read.append(Origin(scope, shown, ""))
    extra: list[str] = []
    home_local = home / "settings.local.json"
    if _is_file(home_local) and home_local.resolve() not in {p.resolve() for _, p, _ in chosen}:
        extra.append("home settings.local.json (read only in sessions started in the home folder)")
    return layers, read, extra, bool(chosen)


def _dig(data: dict[str, Any], path: str) -> tuple[bool, object]:
    """``(present, value)`` for a dotted key. A null value is present."""
    head, _, tail = path.partition(".")
    if head not in data:
        return False, None
    if not tail:
        return True, data[head]
    inner = data[head]
    return (True, inner.get(tail)) if isinstance(inner, dict) and tail in inner else (False, None)


def _command_hooks(section: object) -> tuple[list[HookEntry], int]:
    """Hooks a session could run, and how many handlers were not counted.

    Only a full command handler counts: ``type: command``, a non-empty command string, no
    ``if`` condition, and boolean ``async`` / ``asyncRewake`` flags (either true is async).
    """
    clean: dict[str, Any] = {}
    dropped = 0
    for event, groups in _as_dict(section).items():
        kept = []
        for group in groups if isinstance(groups, list) else []:
            hooks = group.get("hooks") if isinstance(group, dict) else None
            if not isinstance(hooks, list) or not isinstance(group.get("matcher", ""), str):
                dropped += 1
                continue
            good = [_normalized(h) for h in hooks if _is_command_handler(h)]
            dropped += len(hooks) - len(good)
            kept.append({**group, "hooks": good})
        dropped += 0 if isinstance(groups, list) else 1
        clean[event] = kept
    return _flatten_hooks(clean), dropped


def _is_command_handler(h: object) -> bool:
    if not isinstance(h, dict):
        return False
    command = h.get("command")
    return (
        h.get("type") == "command"
        and isinstance(command, str)
        and bool(command.strip())
        and "if" not in h
        and all(isinstance(h.get(k, False), bool) for k in ("async", "asyncRewake"))
    )


def _normalized(h: dict[str, Any]) -> dict[str, Any]:
    return {**h, "async": h.get("async") is True or h.get("asyncRewake") is True}


class _Builder:
    """Accumulates the settled settings, one layer at a time from lowest to highest."""

    def __init__(self) -> None:
        self.origins: dict[tuple[str, str], list[Origin]] = {}
        self.ignored: list[Ignored] = []
        self.only_if_trusted: list[TrustedOnly] = []
        self.notes: list[str] = []
        self.lists: dict[str, list[str]] = {"deny": [], "allow": [], "hard_deny": []}
        self.env: dict[str, str] = {}
        self.scalars: dict[str, Any] = {}
        self.hooks: dict[tuple[str, str, str, bool], list[Origin]] = {}
        self.hook_flags: dict[str, tuple[bool, Origin]] = {}  # disableAllHooks, per scope
        self.forced_off: list[Origin] = []

    def _add(self, kind: str, value: str, origin: Origin) -> None:
        bucket = self.origins.setdefault((kind, value), [])
        if origin not in bucket:
            bucket.append(origin)

    def _skip(self, layer: _Layer, key: str, reason: str) -> None:
        self.ignored.append(Ignored(layer.scope, layer.file, key, reason))

    def add_layer(self, layer: _Layer) -> None:
        found = {path: _dig(layer.data, path) for path in _TABLE}
        broken = [p for p, (here, v) in found.items() if here and not _TABLE[p][0](v)]
        structural = (
            any(p in _STRUCTURAL for p in broken)
            or any(k in layer.data and not isinstance(layer.data[k], dict) for k in _PARENTS)
            or any(k in layer.data and not isinstance(layer.data[k], bool) for k in _SWITCHES)
        )
        weak = layer.weaken_only or structural
        self._switches(layer, weak=weak)
        self._unknown_keys(layer)
        for path in broken:
            self._skip(layer, path, "null or wrong type; earns nothing")
        if weak:
            why = "a key in it has the wrong type" if structural else "a leftover local file"
            self.notes.append(
                f"{layer.file} counts only where it weakens the setup (allow rules, env, "
                f"hooks off), never for credit: {why}"
            )
        for path, (_, kind, scopes) in _TABLE.items():
            present, value = found[path]
            if not present or path in broken:
                continue
            if weak and path not in _WEAKENING:
                self._skip(layer, path, "file counts only where it weakens the setup")
            elif layer.scope in scopes:
                self._apply(layer, path, kind, value, held=weak)
            else:
                self._skip(layer, path, f"read only from {', '.join(scopes)} settings")

    def _unknown_keys(self, layer: _Layer) -> None:
        top = {k for k in _TABLE if "." not in k} | set(_SWITCHES)
        for key, value in layer.data.items():
            if key in ("permissions", "autoMode") and isinstance(value, dict):
                inner = (f"{key}.{name}" for name in value)
                for path in (p for p in inner if p not in _TABLE):
                    self._skip(layer, path, "not read by any scorecard check")
            elif key not in top:
                self._skip(layer, key, "null, wrong type, or not read by any scorecard check")

    def _apply(self, layer: _Layer, path: str, kind: str, value: Any, *, held: bool) -> None:
        origin = Origin(layer.scope, layer.file, path)
        if kind == "rules":
            self._rules(layer, path, value, held=held)
        elif kind == "mode":
            mode = "default" if value == "manual" else value
            if held and mode != "bypassPermissions":
                return  # a held file may only make the mode looser
            if layer.scope != USER and mode in IGNORED_FROM_PROJECT:
                self._skip(layer, path, f"{mode} does not take effect from project files")
            else:
                self.scalars["defaultMode"] = mode
                self.origins[("default_mode", "")] = [origin]
        elif kind == "worktree":
            enabled = value.get("enabled") if isinstance(value, dict) else value
            if not isinstance(enabled, bool):
                self._skip(layer, path, "no explicit true or false; earns nothing")
            elif not enabled or not held:
                self.scalars[path] = enabled  # a held file may only switch it off
        elif kind == "env":
            self._env(layer, value, held=held)
        elif kind == "hooks":
            self._hooks(layer, value)
        else:
            self.scalars[path] = value

    def _env(self, layer: _Layer, value: dict[str, Any], *, held: bool) -> None:
        """Env waits for trust in the shared file. Held values never add credit: a held name
        also set lower down is removed (it may have been weakened), a penalty name is kept."""
        for name, text in value.items():
            if name in _PENALTY_ENV:
                self.env[name] = text if isinstance(text, str) else ""
            elif not isinstance(text, str):
                self.env.pop(name, None)  # unclear what Claude Code would use: no credit
                self._skip(layer, f"env.{name}", "null or wrong type; earns nothing")
            elif held or layer.scope == SHARED:
                if layer.scope == SHARED and not held:
                    self.only_if_trusted.append(TrustedOnly(name, layer.file, "env"))
                if self.env.get(name, text) != text:
                    del self.env[name]  # a different untrusted value may have weakened it
            else:
                self.env[name] = text

    def _hooks(self, layer: _Layer, value: object) -> None:
        entries, dropped = _command_hooks(value)
        if dropped:
            self._skip(
                layer,
                "hooks",
                f"{dropped} handler(s) not counted: need type command, a command string, "
                "no if, and boolean async flags",
            )
        for hook in entries:
            known = self.hooks.setdefault(
                (hook.event, hook.matcher, hook.command, hook.async_hook), []
            )
            origin = Origin(layer.scope, layer.file, f"hooks.{hook.event}")
            if origin not in known:
                known.append(origin)

    def _rules(self, layer: _Layer, path: str, value: list[Any], *, held: bool) -> None:
        name = path.rpartition(".")[2]
        for rule in value:
            if not isinstance(rule, str) or not rule.strip():
                self._skip(layer, path, "an entry that is not a non-empty string earns nothing")
                continue
            if name == "allow" and layer.scope == SHARED and not held:
                self.only_if_trusted.append(TrustedOnly(rule, layer.file, path))
                continue
            if rule not in self.lists[name]:
                self.lists[name].append(rule)
            self._add(name, rule, Origin(layer.scope, layer.file, path))

    def _switches(self, layer: _Layer, *, weak: bool) -> None:
        """A switch that is present and not a valid "on" turns hooks off, null included."""
        for key in _SWITCHES:
            if key not in layer.data:
                continue
            value, origin = layer.data[key], Origin(layer.scope, layer.file, key)
            valid_on = value is (key == "hooksEnabled")
            if key == "disableAllHooks" and isinstance(value, bool) and not weak:
                self.hook_flags[layer.scope] = (value, origin)
            elif not valid_on:
                if not isinstance(value, bool):
                    self.notes.append(f"{key} in {layer.file} is not true or false; counted as off")
                self.forced_off.append(origin)

    def settle_hooks(self) -> Origin | None:
        """Where hooks are switched off, or ``None`` when they are on.

        The local file decides when it sets ``disableAllHooks`` (docs and live check agree).
        Between shared and user the hooks page says shared wins, but a live check saw a user
        ``true`` beat a shared ``false``; there a ``true`` in either counts as off, with a note.
        """
        off: Origin | None = None
        local = self.hook_flags.get(LOCAL)
        if local is not None:
            off = local[1] if local[0] else None
        else:
            shared, user = self.hook_flags.get(SHARED), self.hook_flags.get(USER)
            decided = shared or user
            if decided is not None and decided[0]:
                off = decided[1]
            elif user is not None and user[0]:
                off = user[1]
                self.notes.append(
                    "hooks are switched off in user settings and on in the shared project file. "
                    "The hooks page says the higher level wins, but a live check on Claude Code "
                    f"{CLAUDE_CODE_VERSION} disagreed, so hooks are counted as off"
                )
        off = off or (self.forced_off[-1] if self.forced_off else None)
        if off is not None:
            flags_on = [o for t, o in self.hook_flags.values() if t]
            self.origins[("hooks_disabled", "")] = [
                off,
                *(o for o in dict.fromkeys([*flags_on, *self.forced_off]) if o != off),
            ]
            self.hooks = {}
        return off

    def settled(self, *, hooks_off: bool) -> dict[str, Any]:
        """The one settled result. Both ``raw_settings`` and the typed config come from it."""
        raw: dict[str, Any] = {
            "permissions": {"deny": list(self.lists["deny"]), "allow": list(self.lists["allow"])}
        }
        if "defaultMode" in self.scalars:
            raw["permissions"]["defaultMode"] = self.scalars["defaultMode"]
        if self.lists["hard_deny"]:
            raw["autoMode"] = {"hard_deny": list(self.lists["hard_deny"])}
        if self.env:
            raw["env"] = dict(self.env)
        raw.update({k: v for k, v in self.scalars.items() if k != "defaultMode"})
        if hooks_off:
            raw["disableAllHooks"] = True
        elif self.hooks:
            sections: dict[str, list[Any]] = {}
            for event, matcher, command, is_async in self.hooks:
                hook: dict[str, Any] = {"type": "command", "command": command}
                if is_async:
                    hook["async"] = True
                sections.setdefault(event, []).append({"matcher": matcher, "hooks": [hook]})
            raw["hooks"] = sections
        return raw


def _typed(raw: dict[str, Any], home: Path) -> HarnessConfig:
    perms = _as_dict(raw.get("permissions"))
    return HarnessConfig(
        root=home,
        harness_type=HARNESS_TYPE_CLAUDE_CODE,
        default_mode=str(perms.get("defaultMode", "default")),
        deny=list(perms.get("deny", [])),
        allow=list(perms.get("allow", [])),
        env=dict(raw.get("env", {})),
        hard_deny=list(_as_dict(raw.get("autoMode")).get("hard_deny", [])),
        hooks=[] if raw.get("disableAllHooks") is True else _flatten_hooks(raw.get("hooks", {})),
        rule_files=_inventory_dir(home / "rules", ".md"),
        agent_files=_inventory_dir(home / "agents", ".md"),
        skill_dirs=_inventory_subdirs(home / "skills"),
        has_claude_md=(home / "CLAUDE.md").is_file(),
        raw_settings=raw,
    )


def load_effective(
    project: Path | str,
    *,
    home: Path | str | None = None,
    drop: Collection[tuple[str, str]] = (),
) -> EffectiveHarness:
    """Load the settings a session started in ``project`` would combine.

    ``home`` is the user's Claude folder (default ``~/.claude``). ``drop`` removes one source
    for what-if grading: ``(file, key)`` pairs as shown in the report, ``key`` empty for the
    whole file, or ``"permissions.defaultMode"`` style for one key.

    Raises ``FileNotFoundError`` when none of the settings files exists. When files exist but
    ``drop`` removes every one of them, the result is the default configuration.
    """
    project = Path(project).expanduser().resolve()
    home = (Path(home).expanduser() if home is not None else Path.home() / ".claude").resolve()
    if not project.is_dir():
        msg = f"Project folder not found: {project}"
        raise FileNotFoundError(msg)
    layers, read, extra_not_read, any_file = _collect_layers(project, home, drop)
    if not any_file:
        msg = f"No Claude Code settings files found for {project} or {home}"
        raise FileNotFoundError(msg)

    built = _Builder()
    for layer in layers:
        built.add_layer(layer)
    hooks_off = built.settle_hooks() is not None
    config = _typed(built.settled(hooks_off=hooks_off), home)
    return EffectiveHarness(
        config=config,
        project=project,
        home=home,
        origins=built.origins,
        hook_origins=[
            built.hooks[(h.event, h.matcher, h.command, h.async_hook)] for h in config.hooks
        ],
        ignored=built.ignored,
        only_if_trusted=built.only_if_trusted,
        sources_read=read,
        source_keys={layer.file: _leaf_keys(layer.data) for layer in layers},
        not_read=[*NOT_READ, *extra_not_read],
        notes=list(dict.fromkeys(built.notes)),
    )
