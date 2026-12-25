"""Combine home, shared project and project local settings the way Claude Code does.

``scan ~/.claude`` grades one folder. A real session also reads the project's shared
``.claude/settings.json`` and its local ``.claude/settings.local.json``. This module loads
those files into the same :class:`HarnessConfig` the checks already use, and keeps a map from
each rule, hook and mode back to the file and key it came from.

Rules, read 2026-12-24 against Claude Code 2.1.357 (link and paraphrase, not a copy):

* Order, highest first: managed, command line, project local, shared project, user.
  https://code.claude.com/docs/en/settings.md#settings-precedence
* List keys (``permissions.deny``, ``permissions.allow``, hooks) combine across files.
  https://code.claude.com/docs/en/settings.md#lists-merge-instead-of-overriding
* ``defaultMode`` ``auto`` and ``bypassPermissions`` do not take effect from project files.
  https://code.claude.com/docs/en/settings.md#a-value-you-set-is-ignored
* ``allow`` rules in the shared project file wait until the folder is trusted.
  https://code.claude.com/docs/en/permissions.md#project-allow-rules-and-workspace-trust
* The local file lives at the git repository root, or the main checkout's root in a worktree. In
  the home folder or outside a repository it stays in the session folder. A leftover local file
  in the session folder is still read by Claude Code, so it is counted here only where it
  weakens the setup (allow rules, hooks off) and never earns credit.
  https://code.claude.com/docs/en/settings.md#where-claude-code-keeps-the-local-file-in-a-git-repository
* Shared ``allow`` rules, ``additionalDirectories`` and ``env`` wait for trust; ``autoMode`` is read
  only from user (or managed) settings.
  https://code.claude.com/docs/en/settings.md#a-committed-key-doesnt-reach-teammates
* ``disableAllHooks``: the local file decides when it sets it. Between shared and user the hooks
  page and a live check disagree, so a ``true`` in either counts as off, with a note.
  https://code.claude.com/docs/en/hooks.md#disable-or-remove-hooks

Read-only. Organization settings, command-line settings, plugins and environment are not read;
they are named in :attr:`EffectiveHarness.not_read`.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from harness_scorecard.discovery import (
    HARNESS_TYPE_CLAUDE_CODE,
    HarnessConfig,
    _inventory_dir,
    _inventory_subdirs,
    _normalize_hard_deny,
)
from harness_scorecard.parsing import HookEntry, read_json
from harness_scorecard.parsing import as_dict as _as_dict
from harness_scorecard.parsing import flatten_hooks as _flatten_hooks

if TYPE_CHECKING:
    from collections.abc import Collection

CLAUDE_CODE_VERSION = "2.1.357"
USER, SHARED, LOCAL = "user", "shared", "local"
SCOPE_LABEL = {USER: "user settings", SHARED: "shared project settings", LOCAL: "project local"}
IGNORED_FROM_PROJECT = ("bypassPermissions", "auto")

# Security keys where a restrictive value wins from any file (settings.md, "Exceptions").
_TRUE_WINS_TOP = frozenset(
    {"disableClaudeAiConnectors", "disableRemoteControl", "isolatePeerMachines"}
)
_TRUE_WINS_PERMISSIONS = frozenset(
    {"blockReadsOutsideWorkingDirectories", "blockWritesOutsideWorkingDirectories"}
)
# Keys this module combines itself. Any other key that two files set differently follows the
# normal order and gets a note.
_HANDLED = frozenset({"permissions", "hooks", "env", "autoMode", "disableAllHooks", "hooksEnabled"})
# Values Claude Code accepts for permissions.defaultMode (permission-modes.md). "manual" is an
# accepted alias for "default".
_MODES = frozenset({"default", "acceptEdits", "plan", "auto", "dontAsk", "bypassPermissions"})
# List-valued permission keys with a known name; any other list under permissions merges the same.
_LIST_KEYS = ("deny", "allow", "ask", "additionalDirectories")

NOT_READ = (
    "organization (managed) settings",
    "command-line --settings",
    "plugins and their hooks",
    "environment variables",
    "whether the project folder is trusted",
)


@dataclass(frozen=True, slots=True)
class Origin:
    """Where a value came from: the scope, the file as shown to the user, and the key."""

    scope: str
    file: str
    key: str


@dataclass(frozen=True, slots=True)
class Ignored:
    """A value Claude Code does not apply from this file, and why."""

    scope: str
    file: str
    key: str
    reason: str


@dataclass(frozen=True, slots=True)
class TrustedOnly:
    """An allow rule from the shared project file. Claude Code uses it only after trust."""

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
    except OSError:
        return None
    return common.parent if common.name == ".git" else None


def _display(path: Path, project: Path, home: Path, default_home: Path) -> str:
    if path.parent == home:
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


def _selected_candidates(project: Path, home: Path) -> list[tuple[str, Path, bool]]:
    """The settings files a session started in ``project`` reads: (scope, path, weaken_only)."""
    root = find_repo_root(project)
    local_dir = project
    if root is not None and root != project and root != Path.home().resolve():
        local_dir = root  # the one local folder Claude Code uses
    wanted: list[tuple[str, Path, bool]] = [
        (USER, home / "settings.json", False),
        (SHARED, project / ".claude" / "settings.json", False),
    ]
    if local_dir != project:
        wanted.append((LOCAL, project / ".claude" / "settings.local.json", True))
    wanted.append((LOCAL, local_dir / ".claude" / "settings.local.json", False))
    chosen: list[tuple[str, Path, bool]] = []
    seen: set[Path] = set()
    for scope, path, weaken_only in wanted:
        if path.is_file() and path.resolve() not in seen:  # one file is one source
            seen.add(path.resolve())
            chosen.append((scope, path, weaken_only))
    return chosen


def _collect_layers(
    project: Path, home: Path, drop: Collection[tuple[str, str]]
) -> tuple[list[_Layer], list[Origin], list[str], bool]:
    """Return layers kept, sources read, extra not-read notes, and whether any file exists."""
    default_home = Path.home() / ".claude"
    chosen = _selected_candidates(project, home)
    layers: list[_Layer] = []
    read: list[Origin] = []
    for scope, path, weaken_only in chosen:
        shown = _display(path, project, home, default_home)
        whole = {key for file, key in drop if file == shown}
        if "" in whole:
            continue
        data = _drop(read_json(path), whole)
        layers.append(_Layer(scope, shown, data, weaken_only))
        read.append(Origin(scope, shown, ""))
    extra: list[str] = []
    home_local = home / "settings.local.json"
    if home_local.is_file() and home_local.resolve() not in {p.resolve() for _, p, _ in chosen}:
        extra.append("home settings.local.json (read only in sessions started in the home folder)")
    return layers, read, extra, bool(chosen)


def _strings(value: object) -> list[str]:
    """Non-empty string items of a list. Anything else is malformed and earns nothing."""
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str) and item.strip()]


def _clean_hooks(section: object) -> dict[str, Any]:
    """Keep only hook entries a session could run: a command that is a non-empty string."""
    cleaned: dict[str, Any] = {}
    for event, groups in _as_dict(section).items():
        if not isinstance(groups, list):
            continue
        kept = []
        for group in groups:
            if not isinstance(group, dict) or not isinstance(group.get("matcher", ""), str):
                continue
            hooks = group.get("hooks")
            if not isinstance(hooks, list):
                continue
            good = [
                h
                for h in hooks
                if isinstance(h, dict)
                and isinstance(h.get("command"), str)
                and h["command"].strip()
            ]
            if good:
                kept.append({**group, "hooks": good})
        if kept:
            cleaned[event] = kept
    return cleaned


class _Builder:
    """Accumulates the combined settings, one layer at a time from lowest to highest."""

    def __init__(self) -> None:
        self.origins: dict[tuple[str, str], list[Origin]] = {}
        self.ignored: list[Ignored] = []
        self.only_if_trusted: list[TrustedOnly] = []
        self.notes: list[str] = []
        self.deny: list[str] = []
        self.allow: list[str] = []
        self.hard_deny: list[str] = []
        self.hooks: list[HookEntry] = []
        self.hook_origins: list[list[Origin]] = []
        self.hook_sections: dict[str, list[Any]] = {}
        self.env: dict[str, str] = {}
        self.default_mode = "default"
        self.perm_scalars: dict[str, Any] = {}
        self.perm_lists: dict[str, list[str]] = {}
        self.auto_mode: dict[str, Any] = {}
        self.raw: dict[str, Any] = {}
        # disableAllHooks, last value per scope; and anything that can only turn hooks off.
        self.hook_flags: dict[str, tuple[bool, Origin]] = {}
        self.forced_off: list[Origin] = []

    def _add(self, kind: str, value: str, origin: Origin) -> None:
        bucket = self.origins.setdefault((kind, value), [])
        if origin not in bucket:
            bucket.append(origin)

    def add_layer(self, layer: _Layer) -> None:
        if layer.weaken_only:
            self._weaken_only(layer)
            return
        self._permissions(layer)
        self._auto_mode(layer)
        self._env(layer)
        self._hooks(layer)
        self._other(layer)

    def _weaken_only(self, layer: _Layer) -> None:
        perms = _as_dict(layer.data.get("permissions"))
        for rule in _strings(perms.get("allow")):
            if rule not in self.allow:
                self.allow.append(rule)
            self._add("allow", rule, Origin(layer.scope, layer.file, "permissions.allow"))
        self._hook_switches(layer, allow_enable=False)
        self.notes.append(
            f"{layer.file} is a leftover local file in the session folder. Claude Code still "
            "reads it, but only its allow rules and hooks-off keys are counted here, "
            "never anything that would raise the grade"
        )

    def _permissions(self, layer: _Layer) -> None:
        raw_perms = layer.data.get("permissions")
        if raw_perms is not None and not isinstance(raw_perms, dict):
            self.notes.append(f"permissions in {layer.file} is not an object and was ignored")
        perms = _as_dict(raw_perms)
        self._other_permissions(layer, perms)
        for rule in _strings(perms.get("deny")):
            if rule not in self.deny:
                self.deny.append(rule)
            self._add("deny", rule, Origin(layer.scope, layer.file, "permissions.deny"))
        for rule in _strings(perms.get("allow")):
            if layer.scope == SHARED:
                self.only_if_trusted.append(TrustedOnly(rule, layer.file, "permissions.allow"))
                continue
            if rule not in self.allow:
                self.allow.append(rule)
            self._add("allow", rule, Origin(layer.scope, layer.file, "permissions.allow"))
        self._default_mode(layer, perms.get("defaultMode"))

    def _other_permissions(self, layer: _Layer, perms: dict[str, Any]) -> None:
        """Every permissions key but deny, allow and defaultMode: lists merge, scalars override."""
        for key, value in perms.items():
            if key == "defaultMode" or value is None:
                continue
            if key in _LIST_KEYS and not isinstance(value, list):
                self.notes.append(
                    f"permissions.{key} in {layer.file} is not a list and was ignored"
                )
            elif key in ("deny", "allow"):
                continue
            elif isinstance(value, list):
                self._list_key(layer, key, value)
            elif not (key in _TRUE_WINS_PERMISSIONS and self.perm_scalars.get(key) is True):
                self.perm_scalars[key] = value

    def _list_key(self, layer: _Layer, key: str, value: list[Any]) -> None:
        """List keys combine across files (settings.md). Shared directories wait for trust."""
        items = _strings(value)
        if key == "additionalDirectories" and layer.scope == SHARED:
            self.only_if_trusted.extend(
                TrustedOnly(item, layer.file, "permissions.additionalDirectories") for item in items
            )
            return
        bucket = self.perm_lists.setdefault(key, [])
        bucket.extend(item for item in items if item not in bucket)

    def _default_mode(self, layer: _Layer, mode: object) -> None:
        if mode is None:
            return
        key = "permissions.defaultMode"
        if (
            not isinstance(mode, str)
            or (mode := "default" if mode == "manual" else mode) not in _MODES
        ):
            self.notes.append(f"{key} in {layer.file} is not a mode Claude Code accepts; ignored")
            return
        if layer.scope != USER and mode in IGNORED_FROM_PROJECT:
            reason = f"{mode} does not take effect from project files"
            self.ignored.append(Ignored(layer.scope, layer.file, key, reason))
            return
        self.default_mode = mode
        self.origins[("default_mode", "")] = [Origin(layer.scope, layer.file, key)]

    def _auto_mode(self, layer: _Layer) -> None:
        block = _as_dict(layer.data.get("autoMode"))
        if not block:
            return
        if layer.scope != USER:
            reason = "autoMode is read only from user or managed settings"
            self.ignored.append(Ignored(layer.scope, layer.file, "autoMode", reason))
            return
        self.auto_mode.update({k: v for k, v in block.items() if k != "hard_deny"})
        hard = block.get("hard_deny")
        for rule in _strings(hard) if isinstance(hard, list) else _normalize_hard_deny(hard):
            if rule not in self.hard_deny:
                self.hard_deny.append(rule)
            self._add("hard_deny", rule, Origin(layer.scope, layer.file, "autoMode.hard_deny"))

    def _env(self, layer: _Layer) -> None:
        for name, value in _as_dict(layer.data.get("env")).items():
            if not isinstance(value, str):
                self.notes.append(f"env.{name} in {layer.file} is not a string and was ignored")
            elif layer.scope == SHARED:
                self.only_if_trusted.append(TrustedOnly(name, layer.file, "env"))
            else:
                self.env[name] = value

    def _hooks(self, layer: _Layer) -> None:
        cleaned = _clean_hooks(layer.data.get("hooks"))
        for event, groups in cleaned.items():
            self.hook_sections[event] = [*self.hook_sections.get(event, []), *groups]
        for entry in _flatten_hooks(cleaned):
            origin = Origin(layer.scope, layer.file, f"hooks.{entry.event}")
            if entry in self.hooks:
                known = self.hook_origins[self.hooks.index(entry)]
                if origin not in known:
                    known.append(origin)
            else:
                self.hooks.append(entry)
                self.hook_origins.append([origin])
        self._hook_switches(layer, allow_enable=True)

    def _hook_switches(self, layer: _Layer, *, allow_enable: bool) -> None:
        origin = Origin(layer.scope, layer.file, "disableAllHooks")
        flag = layer.data.get("disableAllHooks")
        if isinstance(flag, bool):
            if allow_enable:
                self.hook_flags[layer.scope] = (flag, origin)
            elif flag:
                self.forced_off.append(origin)
        elif flag is not None:
            self.notes.append(
                f"disableAllHooks in {layer.file} is not true or false; counted as off"
            )
            self.forced_off.append(origin)
        enabled = layer.data.get("hooksEnabled")
        if enabled is False:
            self.forced_off.append(Origin(layer.scope, layer.file, "hooksEnabled"))
        elif enabled is not None and not isinstance(enabled, bool):
            self.notes.append(f"hooksEnabled in {layer.file} is not true or false; counted as off")
            self.forced_off.append(Origin(layer.scope, layer.file, "hooksEnabled"))

    def _other(self, layer: _Layer) -> None:
        for key, value in layer.data.items():
            if key in _HANDLED or value is None:
                continue
            previous = self.raw.get(key)
            if key in _TRUE_WINS_TOP and previous is True:
                continue
            if key in self.raw and previous != value:
                self.notes.append(
                    f"{key} is set in more than one file with different values; "
                    f"the higher level ({SCOPE_LABEL[layer.scope]}) wins by the normal order"
                )
            self.raw[key] = value

    def settle_hooks(self) -> None:
        """Apply ``disableAllHooks``.

        The local file decides when it sets the key (docs and live check agree). Between shared
        and user the hooks page says shared wins, but a live check saw a user ``true`` beat a
        shared ``false``; there a ``true`` in either counts as off, with a note.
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
        if off is None and self.forced_off:
            off = self.forced_off[-1]
        if off is None:
            return
        self.origins[("hooks_disabled", "")] = [off]
        self.hooks, self.hook_origins = [], []

    def raw_settings(self) -> dict[str, Any]:
        raw = dict(self.raw)
        perms = {**self.perm_scalars, **self.perm_lists}
        perms["deny"], perms["allow"] = list(self.deny), list(self.allow)
        if ("default_mode", "") in self.origins:
            perms["defaultMode"] = self.default_mode
        raw["permissions"] = perms
        if self.hard_deny or self.auto_mode:
            hard = {"hard_deny": list(self.hard_deny)} if self.hard_deny else {}
            raw["autoMode"] = {**self.auto_mode, **hard}
        if self.env:
            raw["env"] = dict(self.env)
        if self.hook_sections:
            raw["hooks"] = self.hook_sections
        return raw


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
    built.settle_hooks()

    config = HarnessConfig(
        root=home,
        harness_type=HARNESS_TYPE_CLAUDE_CODE,
        default_mode=built.default_mode,
        deny=built.deny,
        allow=built.allow,
        env=built.env,
        hard_deny=built.hard_deny,
        hooks=built.hooks,
        rule_files=_inventory_dir(home / "rules", ".md"),
        agent_files=_inventory_dir(home / "agents", ".md"),
        skill_dirs=_inventory_subdirs(home / "skills"),
        has_claude_md=(home / "CLAUDE.md").is_file(),
        raw_settings=built.raw_settings(),
    )
    return EffectiveHarness(
        config=config,
        project=project,
        home=home,
        origins=built.origins,
        hook_origins=built.hook_origins,
        ignored=built.ignored,
        only_if_trusted=built.only_if_trusted,
        sources_read=read,
        source_keys={layer.file: _leaf_keys(layer.data) for layer in layers},
        not_read=[*NOT_READ, *extra_not_read],
        notes=list(dict.fromkeys(built.notes)),
    )
