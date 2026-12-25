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
* The local file lives at the git repository root, or the main checkout's root in a worktree.
  https://code.claude.com/docs/en/settings.md#where-claude-code-keeps-the-local-file-in-a-git-repository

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
from harness_scorecard.parsing import as_str_list as _as_str_list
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
    hook_origins: list[Origin] = field(default_factory=list)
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


def _collect_layers(
    project: Path, home: Path, drop: Collection[tuple[str, str]]
) -> tuple[list[_Layer], list[Origin], list[str]]:
    default_home = Path.home() / ".claude"
    root = find_repo_root(project)
    local_dirs = [project]
    if root is not None and root != project and root != Path.home():
        local_dirs = [project, root]  # the root file is applied last, so its values win
    candidates: list[tuple[str, Path]] = [
        (USER, home / "settings.json"),
        (SHARED, project / ".claude" / "settings.json"),
        *((LOCAL, folder / ".claude" / "settings.local.json") for folder in local_dirs),
    ]
    layers: list[_Layer] = []
    read: list[Origin] = []
    extra: list[str] = []
    for scope, path in candidates:
        if not path.is_file():
            continue
        shown = _display(path, project, home, default_home)
        whole = {key for file, key in drop if file == shown}
        if "" in whole:
            continue
        data = _drop(read_json(path), whole)
        layers.append(_Layer(scope, shown, data))
        read.append(Origin(scope, shown, ""))
    if (home / "settings.local.json").is_file():
        extra.append("home settings.local.json (read only in sessions started in the home folder)")
    return layers, read, extra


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
        self.hook_origins: list[Origin] = []
        self.hook_sections: dict[str, list[Any]] = {}
        self.env: dict[str, str] = {}
        self.default_mode = "default"
        self.permissions: dict[str, Any] = {}
        self.auto_mode: dict[str, Any] = {}
        self.raw: dict[str, Any] = {}
        self.hook_flags: list[tuple[bool, Origin]] = []  # (turns hooks off?, where)

    def _add(self, kind: str, value: str, origin: Origin) -> None:
        bucket = self.origins.setdefault((kind, value), [])
        if origin not in bucket:
            bucket.append(origin)

    def add_layer(self, layer: _Layer) -> None:
        self._permissions(layer)
        self._auto_mode(layer)
        self.env.update({str(k): str(v) for k, v in _as_dict(layer.data.get("env")).items()})
        self._hooks(layer)
        self._other(layer)

    def _permissions(self, layer: _Layer) -> None:
        perms = _as_dict(layer.data.get("permissions"))
        for key, value in perms.items():
            if key in ("deny", "allow", "defaultMode"):
                continue
            if key in _TRUE_WINS_PERMISSIONS and self.permissions.get(key) is True:
                continue
            self.permissions[key] = value
        for rule in _as_str_list(perms.get("deny")):
            if rule not in self.deny:
                self.deny.append(rule)
            self._add("deny", rule, Origin(layer.scope, layer.file, "permissions.deny"))
        for rule in _as_str_list(perms.get("allow")):
            if layer.scope == SHARED:
                self.only_if_trusted.append(TrustedOnly(rule, layer.file, "permissions.allow"))
                continue
            if rule not in self.allow:
                self.allow.append(rule)
            self._add("allow", rule, Origin(layer.scope, layer.file, "permissions.allow"))
        self._default_mode(layer, perms.get("defaultMode"))

    def _default_mode(self, layer: _Layer, mode: object) -> None:
        if not isinstance(mode, str):
            return
        if layer.scope != USER and mode in IGNORED_FROM_PROJECT:
            reason = f"{mode} does not take effect from project files"
            self.ignored.append(Ignored(layer.scope, layer.file, "permissions.defaultMode", reason))
            return
        self.default_mode = mode
        self.origins[("default_mode", "")] = [
            Origin(layer.scope, layer.file, "permissions.defaultMode")
        ]

    def _auto_mode(self, layer: _Layer) -> None:
        block = _as_dict(layer.data.get("autoMode"))
        self.auto_mode.update({k: v for k, v in block.items() if k != "hard_deny"})
        for rule in _normalize_hard_deny(block.get("hard_deny")):
            if rule not in self.hard_deny:
                self.hard_deny.append(rule)
            self._add("hard_deny", rule, Origin(layer.scope, layer.file, "autoMode.hard_deny"))

    def _hooks(self, layer: _Layer) -> None:
        for event, groups in _as_dict(layer.data.get("hooks")).items():
            if isinstance(groups, list):
                self.hook_sections[event] = [*self.hook_sections.get(event, []), *groups]
        for entry in _flatten_hooks(layer.data.get("hooks", {})):
            if entry not in self.hooks:
                self.hooks.append(entry)
                self.hook_origins.append(Origin(layer.scope, layer.file, f"hooks.{entry.event}"))
        flag = layer.data.get("disableAllHooks")
        if isinstance(flag, bool):
            self.hook_flags.append((flag, Origin(layer.scope, layer.file, "disableAllHooks")))
        enabled = layer.data.get("hooksEnabled")
        if isinstance(enabled, bool):
            self.hook_flags.append((not enabled, Origin(layer.scope, layer.file, "hooksEnabled")))

    def _other(self, layer: _Layer) -> None:
        for key, value in layer.data.items():
            if key in _HANDLED:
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
        """Apply ``disableAllHooks``. A mix of on and off is not resolved: hooks count as off."""
        off = [origin for turns_off, origin in self.hook_flags if turns_off]
        if not off:
            return
        self.origins[("hooks_disabled", "")] = [off[-1]]
        self.hooks, self.hook_origins = [], []
        if any(not turns_off for turns_off, _ in self.hook_flags):
            self.notes.append(
                "hooks are switched off in one file and on in another. The hooks page says the "
                f"higher level wins, but a live check on Claude Code {CLAUDE_CODE_VERSION} "
                "disagreed, so hooks are counted as off"
            )

    def raw_settings(self) -> dict[str, Any]:
        raw = dict(self.raw)
        perms = {**self.permissions, "deny": list(self.deny), "allow": list(self.allow)}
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

    Raises ``FileNotFoundError`` when none of the settings files exists.
    """
    project = Path(project).expanduser().resolve()
    home = (Path(home).expanduser() if home is not None else Path.home() / ".claude").resolve()
    if not project.is_dir():
        msg = f"Project folder not found: {project}"
        raise FileNotFoundError(msg)
    layers, read, extra_not_read = _collect_layers(project, home, drop)
    if not layers:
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
