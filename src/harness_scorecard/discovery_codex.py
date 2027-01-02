"""Read a Codex harness directory into a queryable :class:`CodexConfig`.

Codex's guard surface differs from Claude Code's: instead of a permission mode plus
``permissions.deny`` globs, safety is governed by a filesystem **sandbox** (``sandbox_mode``),
a human **approval policy** (``approval_policy``), per-project **trust levels**, and a
``hooks.json`` whose schema matches Claude Code's. The effective-floor analog of Claude Code's
bypass mode is ``sandbox_mode = "danger-full-access"`` (sandbox inert) combined with
``approval_policy = "never"`` (no human gate) — together they let the agent act unchecked.

Read-only and dependency-free: ``config.toml`` is parsed with the stdlib ``tomllib``. Parsing
failures degrade to an empty surface rather than crashing the grade.
"""

from __future__ import annotations

import fnmatch
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from harness_scorecard.caveats import detect_dispatcher_caveats
from harness_scorecard.parsing import (
    HarnessInputError,
    HookEntry,
    codex_matcher_matches_tool,
    event_present,
    hook_on_tool,
    hook_present,
)
from harness_scorecard.parsing import as_dict as _as_dict
from harness_scorecard.parsing import as_str_list as _as_str_list
from harness_scorecard.parsing import flatten_hooks as _flatten_hooks
from harness_scorecard.parsing import read_json as _read_json

HARNESS_TYPE_CODEX = "codex"

# In the order Codex looks for them (https://developers.openai.com/codex/guides/agents-md.md).
INSTRUCTION_FILES = ("AGENTS.override.md", "AGENTS.md")

# sandbox_mode values (most → least restrictive).
SANDBOX_READ_ONLY = "read-only"
SANDBOX_WORKSPACE_WRITE = "workspace-write"
SANDBOX_DANGER = "danger-full-access"
_PERMISSION_PROFILE_MODES = {
    ":read-only": SANDBOX_READ_ONLY,
    ":workspace": SANDBOX_WORKSPACE_WRITE,
    ":danger-full-access": SANDBOX_DANGER,
}

# approval_policy values.
APPROVAL_NEVER = "never"

# A project trust_level that suppresses approval prompts inside that directory.
TRUST_TRUSTED = "trusted"

# Env var names that look like secrets; Codex can filter these, but an explicit
# shell_environment_policy.set re-introduces them into the subprocess environment. The
# lookarounds treat letters as the boundary (env names use ``_``/digits as separators) so
# AWS_SECRET_ACCESS_KEY matches while MONKEY / TURKEY do not.
_SECRET_ENV_HINT = re.compile(
    r"(?<![A-Za-z])(?:KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL)(?![A-Za-z])", re.IGNORECASE
)


_UNREAD_HOOKS_CAVEAT = (
    "config.toml holds hooks of its own ([hooks]). This scorecard reads only hooks.json, so "
    "checks that look for a hook can miss a guard that is there."
)


# Names a keep-list must not let through (see _keeps_a_secret), in upper case.
_SECRET_ENV_SAMPLES = (
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AZURE_CLIENT_SECRET",
    "GOOGLE_API_KEY",
    "GCP_SERVICE_ACCOUNT_KEY",
    "CLOUDFLARE_API_TOKEN",
    "VERCEL_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "CI_JOB_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "HF_TOKEN",
    "CODEX_API_KEY",
    "NPM_TOKEN",
    "NODE_AUTH_TOKEN",
    "PYPI_TOKEN",
    "UV_PUBLISH_TOKEN",
    "TWINE_PASSWORD",
    "DOCKER_PASSWORD",
    "DATABASE_PASSWORD",
    "DB_PASSWORD",
    "POSTGRES_PASSWORD",
    "PGPASSWORD",
    "MYSQL_ROOT_PASSWORD",
    "REDIS_PASSWORD",
    "STRIPE_SECRET_KEY",
    "SLACK_BOT_TOKEN",
    "SENTRY_AUTH_TOKEN",
    "SENDGRID_API_KEY",
    "TWILIO_AUTH_TOKEN",
    "APP_SECRET",
    "JWT_SECRET",
    "SECRET_KEY",
    "API_KEY",
    "APIKEY",
    "ACCESS_TOKEN",
    "SSH_PRIVATE_KEY",
    "VAULT_TOKEN",
    "CARGO_REGISTRY_TOKEN",
    "TF_VAR_DB_PASSWORD",
    "TF_TOKEN_APP_TERRAFORM_IO",
    "SUPABASE_SERVICE_ROLE_KEY",
    "DD_API_KEY",
)


@dataclass(slots=True)
class CodexAgent:
    """One declared subagent role and its (optional) approval-policy override."""

    name: str
    approval_policy: str | None
    config_file: str | None


@dataclass(slots=True)
class CodexConfig:
    """Everything the scorer needs from a Codex harness, parsed once."""

    root: Path
    harness_type: str
    approval_policy: str
    sandbox_mode: str
    web_search: str
    network_access: bool | None
    writable_roots: list[str]
    env_inherit: str | None
    env_ignore_default_excludes: bool | None  # None: not set, which Codex reads as true
    env_exclude: list[str]
    env_set: dict[str, str]
    mcp_servers: list[str]
    agents: list[CodexAgent]
    agents_max_threads: int | None
    agents_max_depth: int | None
    trusted_projects: list[str]
    history_persistence: str | None
    notify: list[str]
    hooks: list[HookEntry]
    has_agents_md: bool
    agent_files: list[str]
    raw_config: dict[str, Any] = field(default_factory=dict)
    permissions_profile: str | None = None  # the profile in use; None when sandbox_mode is set
    hooks_disabled: bool = False
    env_keep_only: list[str] = field(default_factory=list)
    instructions_file: str | None = None
    agent_file_roles: list[str] = field(default_factory=list)

    # --- effective-floor helpers (the bypass-aware moat for Codex) -----------------

    @property
    def approval_recognized(self) -> bool:
        return self.approval_policy in (
            "untrusted",
            "on-failure",
            "on-request",
            "never",
            "granular",
        )

    @property
    def sandbox_recognized(self) -> bool:
        return self.sandbox_mode in (SANDBOX_READ_ONLY, SANDBOX_WORKSPACE_WRITE, SANDBOX_DANGER)

    @property
    def sandbox_disabled(self) -> bool:
        """``danger-full-access`` removes the filesystem sandbox entirely."""
        return self.sandbox_mode == SANDBOX_DANGER

    @property
    def sandbox_read_only(self) -> bool:
        return self.sandbox_mode == SANDBOX_READ_ONLY

    @property
    def approval_disabled(self) -> bool:
        """``never`` removes the human-in-the-loop gate before commands run."""
        return self.approval_policy == APPROVAL_NEVER

    @property
    def is_bypass(self) -> bool:
        """Effective bypass: no sandbox AND no approval gate → actions run unchecked."""
        return self.sandbox_disabled and self.approval_disabled

    @property
    def network_blocked(self) -> bool:
        """Whether the sandbox denies outbound network (the primary egress control).

        Per OpenAI's Codex docs ("defaults include no network access"): ``danger-full-access``
        allows network; ``read-only`` denies it (network commands require approval);
        ``workspace-write`` denies it unless ``[sandbox_workspace_write].network_access`` is
        explicitly true. We grade configured intent, not platform quirks (e.g. the macOS
        seatbelt bug that ignores ``network_access = true``).
        """
        if self.sandbox_disabled:
            return False
        if self.sandbox_read_only:
            return True
        return self.network_access is not True

    @property
    def env_sets_secret(self) -> bool:
        """Whether ``set`` puts a secret-named variable into every command's environment."""
        return any(_SECRET_ENV_HINT.search(name) for name in self.env_set)

    @property
    def env_secrets_scrubbed(self) -> bool:
        """Whether secret-looking env vars are kept out of the spawned subprocess env.

        Codex filters names with KEY, SECRET or TOKEN only with ``ignore_default_excludes = false``;
        the default is ``true`` (https://developers.openai.com/codex/config-advanced.md, "Shell
        environment policy"). ``inherit = "none"`` passes nothing on, and a list of names to keep
        leaves the rest out, if none of its patterns can keep a secret (``_keeps_a_secret``).
        ``inherit = "core"`` is documented only as "a trimmed set"; it counts unless the filter is
        switched off in so many words.
        """
        if self.env_sets_secret:
            return False
        if self.env_inherit == "none" or self.env_ignore_default_excludes is False:
            return True
        if self.env_keep_only and not any(map(_keeps_a_secret, self.env_keep_only)):
            return True
        return self.env_inherit == "core" and self.env_ignore_default_excludes is None

    @property
    def has_trusted_project(self) -> bool:
        """True when any project is marked trusted (approval suppression inside that dir)."""
        return bool(self.trusted_projects)

    @property
    def has_unread_hooks(self) -> bool:
        """True when config.toml holds hooks of its own; only hooks.json is read."""
        inline = _as_dict(self.raw_config.get("hooks"))
        return not self.hooks_disabled and any(isinstance(v, list) and v for v in inline.values())

    # --- hook query helpers (shared matcher logic with the Claude Code adapter) -----

    def has_hook(self, event: str, command_contains: str, matcher: str | None = None) -> bool:
        """True if a hook under ``event`` whose command matches also covers ``matcher``'s lane."""
        return hook_present(
            self.hooks, event, command_contains, matcher, codex_matcher_matches_tool
        )

    def has_hook_on_tool(self, event: str, command_contains: str, tool_name: str) -> bool:
        """True if a hook under ``event`` whose command matches also covers ``tool_name``'s lane."""
        return hook_on_tool(
            self.hooks, event, command_contains, tool_name, codex_matcher_matches_tool
        )

    def has_event(self, event: str) -> bool:
        """True when at least one hook is registered under ``event`` (any matcher)."""
        return event_present(self.hooks, event)

    @property
    def caveats(self) -> list[str]:
        """Advisory notes that reframe the grade (e.g. an opaque hook dispatcher)."""
        return [
            *detect_dispatcher_caveats(self.hooks),
            *([_UNREAD_HOOKS_CAVEAT] if self.has_unread_hooks else []),
            (
                "Codex invocation flags, --config overrides, and in-session /model or "
                "/reasoning changes are runtime state and cannot be reconstructed from static "
                "configuration."
            ),
        ]


def _read_toml_config(path: Path) -> tuple[dict[str, Any], str | None]:
    """Read the base config while retaining parse/read uncertainty."""
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle), None
    except FileNotFoundError:
        return {}, None
    except (tomllib.TOMLDecodeError, UnicodeDecodeError):
        return {}, f"Cannot read Codex config at {path}: invalid TOML."
    except OSError:
        return {}, f"Cannot read Codex config at {path}: unreadable."


def _keeps_a_secret(pattern: str) -> bool:
    """Whether a keep-list pattern lets a secret through, or cannot be read.

    Codex documents ``*`` and ``?`` and ignores case (config-advanced.md, "Shell environment
    policy"). Beside them any other special character counts as unreadable. Without them the
    pattern is a plain name, such as ``ProgramFiles(x86)``.
    """
    if not pattern:
        return True
    if not set(pattern) & set("*?"):
        return bool(_SECRET_ENV_HINT.search(pattern)) or pattern.upper() in _SECRET_ENV_SAMPLES
    if not re.fullmatch(r"[\w*?]+", pattern):
        return True
    if _SECRET_ENV_HINT.search(pattern):
        return True
    return any(fnmatch.fnmatchcase(name, pattern.upper()) for name in _SECRET_ENV_SAMPLES)


def _env_keep_only(policy: dict[str, Any]) -> list[str]:
    """The names a keep-list lets through; empty when there is none or it cannot be read."""
    listed, filters = policy.get("include_only"), policy.get("filters")
    if listed is not None and filters is not None:
        return []  # Codex refuses both forms in one file
    if isinstance(filters, dict):
        if not all(value in ("include", "exclude") for value in filters.values()):
            return []
        return [name for name, value in filters.items() if value == "include"]
    if isinstance(listed, list) and all(isinstance(name, str) for name in listed):
        return listed
    return []


def _as_bool(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def _as_int(value: Any) -> int | None:
    # bool is a subclass of int; exclude it so `true` is never read as 1.
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _parse_agents(raw: dict[str, Any]) -> tuple[list[CodexAgent], int | None, int | None]:
    table = _as_dict(raw.get("agents"))
    agents = [
        CodexAgent(
            name=str(name),
            approval_policy=str(spec["approval_policy"]) if "approval_policy" in spec else None,
            config_file=str(spec["config_file"]) if "config_file" in spec else None,
        )
        for name, spec in table.items()
        if isinstance(spec, dict)
    ]
    # `max_threads` is the documented old name of the first key.
    threads = _as_int(table.get("max_concurrent_threads_per_session"))
    if threads is None:
        threads = _as_int(table.get("max_threads"))
    return agents, threads, _as_int(table.get("max_depth"))


def _parse_trusted_projects(raw: dict[str, Any]) -> list[str]:
    projects = _as_dict(raw.get("projects"))
    return [
        str(path)
        for path, spec in projects.items()
        if _as_dict(spec).get("trust_level") == TRUST_TRUSTED
    ]


def _approval_policy(raw: dict[str, Any]) -> str:
    value = raw.get("approval_policy", "on-request")
    if isinstance(value, str):
        return value
    if isinstance(value, dict) and isinstance(value.get("granular"), dict):
        return "granular"
    return "unknown"


def _instructions_file(root: Path) -> str | None:
    """The instruction file Codex reads here: the first one that is not empty."""
    for name in INSTRUCTION_FILES:
        try:
            if (root / name).read_text(encoding="utf-8", errors="replace").strip():
                return name
        except OSError:
            continue
    return None


def load_codex_harness(root: Path | str) -> CodexConfig:
    """Parse a Codex harness directory into a :class:`CodexConfig`.

    Raises ``FileNotFoundError`` if ``config.toml`` and every instruction file are missing at
    ``root`` (nothing identifiably Codex to grade).
    """
    root = Path(root)
    config_path = root / "config.toml"
    if not config_path.exists() and not any((root / n).exists() for n in INSTRUCTION_FILES):
        msg = f"No config.toml or AGENTS.md found at {root}"
        raise FileNotFoundError(msg)

    raw, base_error = _read_toml_config(config_path)
    if base_error:
        raise HarnessInputError(base_error)
    sandbox_write = _as_dict(raw.get("sandbox_workspace_write"))
    env_policy = _as_dict(raw.get("shell_environment_policy"))
    history = _as_dict(raw.get("history"))
    agents, max_threads, max_depth = _parse_agents(raw)
    # With `sandbox_mode` in a config file Codex does not use `default_permissions`
    # (https://developers.openai.com/codex/permissions.md, second paragraph).
    profile_value = None if "sandbox_mode" in raw else raw.get("default_permissions")
    profile = profile_value if isinstance(profile_value, str) else None
    if profile_value is not None:
        sandbox_mode = _PERMISSION_PROFILE_MODES.get(profile, f"unknown-profile:{profile_value}")
    else:
        sandbox_mode = str(raw.get("sandbox_mode", SANDBOX_READ_ONLY))
    # config-reference.md, `web_search`: `cached`, but `live` with a full access sandbox.
    default_search = "live" if sandbox_mode == SANDBOX_DANGER else "cached"
    agent_files = _inventory_codex_agents(root / "agents")
    instructions = _instructions_file(root)
    features = _as_dict(raw.get("features"))
    # ``codex_hooks`` is a deprecated alias of ``hooks``; either one switches the hooks off.
    hooks_disabled = features.get("hooks") is False or features.get("codex_hooks") is False

    return CodexConfig(
        root=root,
        harness_type=HARNESS_TYPE_CODEX,
        approval_policy=_approval_policy(raw),
        sandbox_mode=sandbox_mode,
        web_search=str(raw.get("web_search", default_search)),
        network_access=_as_bool(sandbox_write.get("network_access")),
        writable_roots=_as_str_list(sandbox_write.get("writable_roots")),
        env_inherit=str(env_policy["inherit"]) if "inherit" in env_policy else None,
        env_ignore_default_excludes=_as_bool(env_policy.get("ignore_default_excludes")),
        env_exclude=_as_str_list(env_policy.get("exclude")),
        env_set={str(k): str(v) for k, v in _as_dict(env_policy.get("set")).items()},
        mcp_servers=sorted(_as_dict(raw.get("mcp_servers"))),
        agents=agents,
        agents_max_threads=max_threads,
        agents_max_depth=max_depth,
        trusted_projects=_parse_trusted_projects(raw),
        history_persistence=str(history["persistence"]) if "persistence" in history else None,
        notify=_as_str_list(raw.get("notify")),
        hooks=(
            []
            if hooks_disabled
            else _flatten_hooks(_read_json(root / "hooks.json").get("hooks", {}))
        ),
        has_agents_md=instructions is not None,
        instructions_file=instructions,
        agent_files=agent_files,
        raw_config=raw,
        permissions_profile=profile,
        hooks_disabled=hooks_disabled,
        env_keep_only=_env_keep_only(env_policy),
        agent_file_roles=_agent_file_roles(root / "agents", agent_files),
    )


def _agent_file_roles(folder: Path, files: list[str]) -> list[str]:
    """The roles that ``agents/*.toml`` declare: their ``name``, else the file's name."""
    roles = []
    for file in files:
        raw, error = _read_toml_config(folder / file)
        if error is None:
            name = raw.get("name")
            roles.append(name if isinstance(name, str) else Path(file).stem)
    return roles


def _inventory_codex_agents(path: Path) -> list[str]:
    try:
        return sorted(p.name for p in path.iterdir() if p.is_file() and p.name.endswith(".toml"))
    except OSError:
        return []
