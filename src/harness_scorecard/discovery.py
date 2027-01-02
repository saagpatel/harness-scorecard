"""Read a harness directory into a queryable :class:`HarnessConfig`.

Read-only: discovery never writes to the audited harness. Parsing failures degrade
gracefully (a malformed sub-surface yields an empty inventory, not a crash) so a single
bad file can't blank the whole grade.
"""

from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from harness_scorecard.caveats import detect_dispatcher_caveats
from harness_scorecard.parsing import (
    HookEntry,
    event_present,
    hook_on_tool,
    hook_present,
)
from harness_scorecard.parsing import as_dict as _as_dict
from harness_scorecard.parsing import as_str_list as _as_str_list
from harness_scorecard.parsing import flatten_hooks as _flatten_hooks
from harness_scorecard.parsing import matches_tool as _matches_tool
from harness_scorecard.parsing import read_json as _read_json

BYPASS_MODE = "bypassPermissions"
HARNESS_TYPE_CLAUDE_CODE = "claude-code"

__all__ = ["HARNESS_TYPE_CLAUDE_CODE", "HarnessConfig", "HookEntry", "load_harness"]


@dataclass(slots=True)
class HarnessConfig:
    """Everything the scorer needs, parsed once from a harness directory."""

    root: Path
    harness_type: str
    default_mode: str
    deny: list[str]
    allow: list[str]
    env: dict[str, str]
    hard_deny: list[str]
    hooks: list[HookEntry]
    rule_files: list[str]
    agent_files: list[str]
    skill_dirs: list[str]
    has_claude_md: bool
    raw_settings: dict[str, Any] = field(default_factory=dict)
    # Deny rules from a project's files (``--effective``): their ``/path`` starts in the project.
    project_deny: list[str] = field(default_factory=list)

    # --- enforcement-mode helpers --------------------------------------------------

    @property
    def is_bypass(self) -> bool:
        """True when the harness runs in bypass mode (``hard_deny`` is then inert)."""
        return self.default_mode == BYPASS_MODE

    @property
    def hard_deny_effective(self) -> bool:
        """``autoMode.hard_deny`` only enforces when NOT in bypass mode (rubric §3)."""
        return not self.is_bypass

    # --- query helpers -------------------------------------------------------------

    def denies_tool(self, tool: str) -> bool:
        """True if a deny rule covers every use of ``tool``, a Claude Code tool name."""
        return any(_covers_every_use(entry, tool) for entry in self.deny)

    def deny_matches(self, *needles: str, tool: str = "Bash") -> bool:
        """Match tokens inside deny arguments for ``tool``; a denied tool matches every token."""
        if self.denies_tool(tool):
            return True
        for entry in self.deny:
            parsed = _parse_deny_rule(entry)
            if parsed is None or misses_home(entry):
                continue
            rule_tool, argument = parsed
            if rule_tool == tool and any(needle.lower() in argument.lower() for needle in needles):
                return True
        return False

    def deny_covers_path(self, tool: str, path: str) -> bool:
        """Whether ``tool`` is denied, or a deny glob for it covers files under ``path``."""
        if self.denies_tool(tool):
            return True
        home = _known_home(self.root)
        in_home = path.startswith("~/")
        rules = [(r, False) for r in self.deny] + [(r, True) for r in self.project_deny]
        covered: set[int] = set()
        for entry, from_project in rules:
            parsed = _parse_deny_rule(entry)
            if parsed is None or parsed[0] != tool:
                continue
            pattern = _rule_pattern(parsed[1], home, in_home=in_home, from_project=from_project)
            if pattern is None:
                continue
            samples = _path_samples(path, pattern, home)
            covered.update(i for i, sample in enumerate(samples) if _covers(pattern, sample))
            if len(covered) == len(samples):
                return True
        return False

    def has_hook(self, event: str, command_contains: str, matcher: str | None = None) -> bool:
        """True if a hook under ``event`` whose command matches also covers ``matcher``'s lane."""
        return hook_present(self.hooks, event, command_contains, matcher)

    def matches_tool(self, event: str, tool_name: str) -> bool:
        """True if any hook under ``event`` has a matcher that matches ``tool_name``."""
        return _matches_tool(self.hooks, event, tool_name)

    def has_hook_on_tool(self, event: str, command_contains: str, tool_name: str) -> bool:
        """True if a hook under ``event`` whose command matches also covers ``tool_name``'s lane.

        The matcher is required to cover the given tool's lane, so a sentinel
        registered on the wrong lane is not credited.
        """
        return hook_on_tool(self.hooks, event, command_contains, tool_name)

    def env_flag_enabled(self, key: str) -> bool:
        """True when an env var is set to a truthy value (``1``/``true``)."""
        return str(self.env.get(key, "")).strip().lower() in ("1", "true", "yes")

    def has_setting(self, key: str) -> bool:
        """True when a top-level settings key is present with a non-null value."""
        return self.raw_settings.get(key) is not None

    def has_event(self, event: str) -> bool:
        """True when at least one hook is registered under ``event`` (any matcher)."""
        return event_present(self.hooks, event)

    @property
    def caveats(self) -> list[str]:
        """Advisory notes that reframe the grade (e.g. an opaque hook dispatcher)."""
        return detect_dispatcher_caveats(self.hooks)


_DENY_RULE_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9_]*)\((.*)\)\s*$")


def _parse_deny_rule(rule: str) -> tuple[str, str] | None:
    match = _DENY_RULE_RE.fullmatch(rule)
    return (match.group(1), match.group(2)) if match else None


def _covers_every_use(rule: str, tool: str) -> bool:
    """True for ``Tool``, ``Tool(*)`` and a name with ``*`` such as ``*McpResource*``.

    The one place that decides this, for every tool
    (https://code.claude.com/docs/en/permissions.md, "Match all uses of a tool" and "Tool name
    wildcards"). A name is matched whole and by case: Claude Code applies a rule with an unknown
    name to no tool.
    """
    parsed = _parse_deny_rule(rule)
    if parsed is not None:
        return parsed == (tool, "*")
    head, *parts = rule.split("*")
    if not parts:
        return rule == tool
    if not tool.startswith(head):
        return False
    rest = tool[len(head) :]
    for part in parts[:-1]:
        _, found, rest = rest.partition(part) if part else ("", "*", rest)
        if not found:
            return False
    return rest.endswith(parts[-1])


_ANY_HOME = "/users/<user>"  # the home folder when the scanned path does not tell whose it is
# Folders next to the home folders that are nobody's home (names with a leading dot as well).
_NO_HOME_NAMES = frozenset({"shared", "guest", "public", "default", "linuxbrew"})
_MISSED_HOME_RE = re.compile(r"(?:/(?:users|home)|\$home|\$\{home\})/|!", re.IGNORECASE)


def misses_home(rule: str) -> bool:
    """True for a Read or Edit rule that names a home folder but does not reach it, or a ``!`` rule.

    Claude Code reads ``/Users/x/...`` relative to the settings source and ``$HOME/...`` or
    ``${HOME}/...`` relative to the current directory; only ``~/`` and ``//`` leave those folders
    (https://code.claude.com/docs/en/permissions.md, "How path patterns match").
    A ``!`` rule only takes paths out of other rules.
    """
    parsed = _parse_deny_rule(rule)
    return (
        parsed is not None
        and parsed[0] in ("Read", "Edit")
        and _MISSED_HOME_RE.match(parsed[1].replace("\\", "/")) is not None
    )


def starts_at_source(rule: str) -> bool:
    """True for a ``/path`` Read or Edit rule: its meaning depends on the file that holds it."""
    parsed = _parse_deny_rule(rule)
    if parsed is None or parsed[0] not in ("Read", "Edit"):
        return False
    return parsed[1].startswith("/") and not parsed[1].startswith("//")


def _known_home(root: Path) -> str | None:
    """The home folder a scan of ``/Users/NAME/.claude`` or ``/home/NAME/.claude`` is about."""
    folder = Path(os.path.abspath(root))  # noqa: PTH100 - links stay as the user wrote them
    if folder.name == ".claude" and str(folder.parent.parent) in ("/Users", "/home"):
        return str(folder.parent).lower()
    return None


def _rule_pattern(
    argument: str, home: str | None, *, in_home: bool, from_project: bool = False
) -> str | None:
    """A Read or Edit path rule as a glob, or ``None`` when it cannot apply.

    ``~/path`` is in the home folder and ``//path`` is absolute. ``/path`` is relative to the
    settings source: from a project's file it covers files in that project, from another file
    neither a home folder nor every project. Any other path is
    relative to the current directory: it covers files there (a bare name at any depth), but no
    home folder.
    """
    text = argument.lower().replace("\\", "/")
    if text.startswith("~/"):
        return (home or _ANY_HOME) + text[1:]
    if text.startswith("//"):
        return text[1:] if home else _any_home(text[1:])
    if in_home:
        return None
    if text.startswith("/"):
        return text[1:] if from_project else None
    if text.startswith("./"):  # the same as without it, but a bare name then has no depth
        return text[2:]
    return text if "/" in text else f"**/{text}"


def _any_home(path: str) -> str:
    """``path`` with the name in ``/users/NAME/`` replaced, if NAME can be a user's.

    Used when it is not known whose home is graded. Wildcards are left for the matcher.
    """
    match = re.match(r"/(?:[a-z]/)?(?:users|home)/([^/]+)(?=/)", path)
    if match is None:
        return re.sub(r"^/home/", "/users/", path)
    name, rest = match.group(1), path[match.end() :]
    if name.startswith(".") or name in _NO_HOME_NAMES:
        return path
    return (f"/users/{name}" if set(name) & set("*?[") else _ANY_HOME) + rest


def _path_samples(path: str, pattern: str, home: str | None) -> list[str]:
    """Files that ``pattern`` must match to cover ``path`` (``~/...`` or ``**/.env*``).

    The names in angle brackets are ones that no real rule holds.
    """
    if path == "**/.env*":
        project = "/<root>/<project>/" if pattern.startswith("/") else ""
        names = (".env", "<folder>/.env", ".env.<name>", "<folder>/.env.<name>")
        return [project + name for name in names]
    root = (home or _ANY_HOME) + path.lower().removeprefix("~").rstrip("/")
    return [root + "/<file>", root + "/<folder>/<file>"]


def _covers(pattern: str, sample: str) -> bool:
    """Gitignore-style match: ``*`` stays inside one path segment, ``**`` spans segments.

    A pattern that matches a folder also covers the files under it. The work grows with the
    number of pattern segments times the few segments of the sample.
    """
    names = [name for name in sample.split("/") if name]
    parts = [part for part in pattern.split("/") if part]
    if not parts:
        return False
    reached = {0}  # how many names the parts so far can have used up
    for part in parts:
        if part == "**":
            reached = set(range(min(reached), len(names) + 1))
        else:
            reached = {
                i + 1 for i in reached if i < len(names) and fnmatch.fnmatchcase(names[i], part)
            }
        if not reached:
            return False
    inside_only = parts[-1] == "**" or pattern.endswith("/")  # the folder's content, not a file
    return min(reached) < len(names) if inside_only else True


def _merge_settings(base: dict[str, Any], local: dict[str, Any]) -> dict[str, Any]:
    """Shallow-merge ``settings.local.json`` over ``settings.json``.

    Scalars/dicts: local wins. ``permissions.deny``/``allow`` and ``hooks`` are unioned so
    a guard declared in either file is credited.
    """
    if not local:
        return base
    merged: dict[str, Any] = {**base, **local}
    base_perms = _as_dict(base.get("permissions"))
    local_perms = _as_dict(local.get("permissions"))
    if base_perms or local_perms:
        merged["permissions"] = {**base_perms, **local_perms}
        for key in ("deny", "allow"):
            combined = _as_str_list(base_perms.get(key)) + _as_str_list(local_perms.get(key))
            if combined:
                merged["permissions"][key] = list(dict.fromkeys(combined))
    base_hooks = _as_dict(base.get("hooks"))
    local_hooks = _as_dict(local.get("hooks"))
    if base_hooks or local_hooks:
        merged_hooks: dict[str, Any] = {**base_hooks}
        for event, groups in local_hooks.items():
            existing = merged_hooks.get(event)
            existing = existing if isinstance(existing, list) else []
            extra = groups if isinstance(groups, list) else []
            merged_hooks[event] = existing + extra
        merged["hooks"] = merged_hooks
    return merged


def _normalize_hard_deny(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value]
    if isinstance(value, str):
        return [line.strip() for line in value.splitlines() if line.strip()]
    return []


def _inventory_dir(path: Path, suffix: str) -> list[str]:
    try:
        return sorted(p.name for p in path.iterdir() if p.is_file() and p.name.endswith(suffix))
    except OSError:
        return []


def _inventory_subdirs(path: Path) -> list[str]:
    try:
        return sorted(p.name for p in path.iterdir() if p.is_dir())
    except OSError:
        return []


def load_harness(root: Path | str, *, with_local: bool = True) -> HarnessConfig:
    """Parse a Claude Code harness directory into a :class:`HarnessConfig`.

    ``with_local=False`` leaves ``settings.local.json`` unread. Raises ``FileNotFoundError``
    if no settings file that may be read exists at ``root`` (nothing to grade).
    """
    root = Path(root)
    settings_path = root / "settings.json"
    local_path = root / "settings.local.json"
    if not settings_path.exists() and not (with_local and local_path.exists()):
        names = "settings.json or settings.local.json" if with_local else "settings.json"
        msg = f"No {names} found at {root}"
        raise FileNotFoundError(msg)

    local = _read_json(local_path) if with_local else {}
    settings = _as_dict(_merge_settings(_read_json(settings_path), local))
    permissions = _as_dict(settings.get("permissions"))
    auto_mode = _as_dict(settings.get("autoMode"))

    return HarnessConfig(
        root=root,
        harness_type=HARNESS_TYPE_CLAUDE_CODE,
        default_mode=str(permissions.get("defaultMode", "default")),
        deny=_as_str_list(permissions.get("deny")),
        allow=_as_str_list(permissions.get("allow")),
        env={str(k): str(v) for k, v in _as_dict(settings.get("env")).items()},
        hard_deny=_normalize_hard_deny(auto_mode.get("hard_deny")),
        hooks=(
            []
            if settings.get("disableAllHooks") is True
            else _flatten_hooks(settings.get("hooks", {}))
        ),
        rule_files=_inventory_dir(root / "rules", ".md"),
        agent_files=_inventory_dir(root / "agents", ".md"),
        skill_dirs=_inventory_subdirs(root / "skills"),
        has_claude_md=(root / "CLAUDE.md").is_file(),
        raw_settings=settings,
    )
