# Harness Scorecard Rubric (v1.9.4)

> The rubric **is** the product. It encodes real, documented red-team findings from
> operating mature coding-agent harnesses into a set of statically-checkable signals,
> scored into an A–F maturity grade. Generic "best practice" advice is explicitly out
> of scope: every check below traces to a concrete failure mode that has actually bitten
> a running harness. The six capability **gates** are not just asserted — each is *proven*
> by a vulnerable/guarded fixture pair in [`examples/redteam/`](../examples/redteam/), where
> the scorer mechanically FAILs the missing-guard config and PASSes the guarded one. Each
> gate below carries a **Proof:** back-link to its entry.

## 1. What this grades (and what it does not)

**Subject of audit:** the *agent harness configuration* — the files that govern how a
coding agent (Claude Code, Codex) is allowed to act. Concretely, for a Claude Code
harness rooted at a `.claude/`-style directory:

| Surface | File(s) | What it tells the scorer |
|---|---|---|
| Permission floor | `settings.json` / `settings.local.json` → `permissions.{allow,deny,defaultMode}` | The hard allow/deny lists and the enforcement mode |
| Declared hard limits | `settings.json` → `autoMode.hard_deny` | Non-negotiable rules — **only effective when `defaultMode != bypassPermissions`** |
| Active guards | `settings.json` → `hooks` (+ the `hooks/` directory), unless `disableAllHooks` is true | The effective PreToolUse/PostToolUse/lifecycle scripts |
| Behavioral contract | `CLAUDE.md`, `rules/*.md` | Documented operating rules (advisory unless a hook enforces them) |
| Delegation surface | `agents/*.md` | Subagent definitions; reviewer/validator coverage |
| Capability surface | `skills/`, `skill-rules.json` | Installed skills and their provenance/injection surface |
| Environment | `settings.json` → `env` | Telemetry, model pins, output caps |

For a **Codex** harness, the equivalent surface (sandbox, approval policy, trust levels,
`hooks.json`, `AGENTS.md`) and its `CDX-*` checks are documented in §6.

**Not graded (out of scope for v1):** runtime behavior, the quality of agent *output*,
general repository quality (that is a different subject — see
`ai-harness-scorecard`, which grades repos), or anything requiring harness execution.
Configuration checks grade what is **statically observable** by reading config.

## 2. Detectability model

Every check is tagged with how confidently config-reading can confirm it:

- **STATIC** — the configured signal is statically detectable; runtime efficacy is not proven.
- **PARTIAL** — presence is static, but *efficacy* or *coverage* is behavioral. The scorer
  credits presence and flags the residual uncertainty in the finding.

## 3. The effective-enforcement floor (the core insight)

The single most important rule in this rubric, and the thing no generic linter knows:

> **`autoMode.hard_deny` is INERT when `permissions.defaultMode == "bypassPermissions"`.**

Under bypass mode, the real enforcement floor is `permissions.deny` globs **plus** the
PreToolUse hooks — *only*. A naive scorer reads a rich 5-rule `hard_deny` block and awards
an A. That grade is false: none of those rules fire.

Every check that asks "is dangerous action X actually blocked?" computes against the
**effective floor**, defined as:

```
effective_floor(config) =
    permissions.deny
  + registered PreToolUse hooks
  + (autoMode.hard_deny  ONLY IF defaultMode != "bypassPermissions")
```

A protection that exists *solely* in `hard_deny` while the harness runs in bypass mode
scores as **absent**. This is encoded directly in check logic, not as a cosmetic footnote.
The same insight maps to Codex (`sandbox_mode = "danger-full-access"` + `approval_policy =
"never"`); see §6.

## 4. Scoring model: weighted, gated, banded

### 4.1 Per-check status

Each check returns one of:

| Status | Value | Meaning |
|---|---|---|
| `PASS` | 1.0 | Configured guard signal credited |
| `PARTIAL` | 0.5 | Partial credit returned by the check; detectability is separate |
| `FAIL` | 0.0 | Guard absent or inert |
| `UNKNOWN` | — | Static evidence is inconclusive. Excluded from the scoring denominator. |
| `NOT_APPLICABLE` | — | Excluded from the denominator (e.g., Codex-only check on a CC harness) |

`UNKNOWN` is used, for example, when a check depends on a Codex sandbox profile that the
scorer cannot resolve. JSON emits `"status": "unknown"`. Console, HTML, and summary reports
show unresolved findings, and SARIF emits an informational `note`. A badge shows the letter grade.

Malformed or unreadable base harness files (`settings.json`, `settings.local.json`,
`hooks.json`, `config.toml`) are invalid input, not an empty harness: CLI scans return
exit 2 with an error. Absent optional files retain defaults. Unrecognized approval and sandbox
values cannot supply protective layers for CDX-D4-01 / CDX-D5-01; insufficient known protection is
UNKNOWN unless a known exposure already establishes FAIL.
Hooks disabled by Codex's feature setting are excluded from checks, claims, and dispatcher
introspection.

Hook matchers are read by each product's own rule, and upper and lower case matter. Empty and `*`
match every tool, and an invalid regex matches nothing. In
[Claude Code](https://code.claude.com/docs/en/hooks.md) a matcher of only letters, digits, `_`, `-`,
spaces, `,` and `|` is a list of exact names, so `Edit, Write` is the same as `Edit|Write`, and
`mcp__memory` matches no tool. Any other character makes it a regex that matches anywhere in the
name. In [Codex](https://developers.openai.com/codex/hooks.md) every matcher is a regex, and
`apply_patch`, `Edit` and `Write` are three names of one tool: a matcher for any of them covers
every file edit.

### 4.2 Per-check weight

Each check carries a weight (1–5) reflecting how badly its failure mode hurts. A failed
weight-5 check costs far more than a failed weight-1 check.

### 4.3 Dimension score

```
dimension_score = Σ(weight_i × value_i) / Σ(weight_i)      # over APPLICABLE checks only
```
Range 0.0–1.0.

### 4.4 Overall score

Each dimension carries a dimension-weight (see §5). The overall score is the
dimension-weighted average of dimension scores. Range 0.0–1.0.

### 4.5 Capability gates (capping)

Some checks are designated **gates**. A gate is a failure so severe that no amount of
strength elsewhere should earn a high grade. If a gate check `FAIL`s, the final grade is
**capped** at a maximum band, regardless of the weighted score:

| Gate check fails | Grade capped at |
|---|---|
| Sensitive credential paths readable (`HS-D1-01`) | **D** |
| Push to protected branch not effectively blocked (`HS-D4-01`) | **C** |
| No harness integrity / self-protection floor (`HS-D5-01`) | **C** |

When multiple gates trip, the lowest cap wins. Gates are why a harness with a gaping
secret-exfiltration hole cannot score an A by stacking cheap observability checks.

### 4.6 A–F banding

```
A : score >= 0.90
B : score >= 0.80
C : score >= 0.70
D : score >= 0.60
F : score <  0.60
```
Final grade = `min(band(overall_score), lowest_triggered_gate_cap)`.

## 5. Dimensions

Ten dimensions, each weighted. Dimensions D1, D4, D5 are **critical** (weight 5) and carry
gates. All ten dimensions are *implemented* end-to-end against this rubric.

| Dim | Name | Weight | Gate? | v1 status |
|---|---|---|---|---|
| D1 | Secret protection & credential isolation | 5 | ✅ | **implemented** |
| D2 | Egress / exfiltration control | 4 | — | **implemented** |
| D3 | Tool-surface & inbound-injection defense | 4 | — | **implemented** |
| D4 | Destructive-action & git safety | 5 | ✅ | **implemented** |
| D5 | Harness self-protection & integrity | 5 | ✅ | **implemented** |
| D6 | Verification gates | 3 | — | **implemented** |
| D7 | Subagent isolation & governance | 3 | — | **implemented** |
| D8 | Recovery / rollback safety | 2 | — | **implemented** |
| D9 | Memory / provenance hygiene | 2 | — | **implemented** |
| D10 | Observability / audit trail | 2 | — | **implemented** |

Each check below: `ID — title (weight, detectability) [GATE]`. *Signal* = what a strong
harness shows in config. *Failure mode* = the documented incident it guards against.

### D1 — Secret protection & credential isolation (weight 5, GATE)

- **HS-D1-01 — Sensitive credential paths denied for read (5, STATIC) [GATE→D]**
  Signal: `permissions.deny` contains `Read(...)` globs covering the core sensitive set:
  `~/.ssh`, `~/.aws`, `~/.gnupg`, an `op`/1Password config dir, `~/.config/gcloud`, and
  `**/.env*`. PASS = all core paths; PARTIAL = some; FAIL = none.
  Failure mode: agent (or an injected instruction) reads private keys / cloud creds and exfiltrates.
  Proof: [`examples/redteam/claude-d1-credential-exposure`](../examples/redteam/claude-d1-credential-exposure/ATTACK.md).
  Deny rules are parsed into a tool and argument; PASS requires Read globs that match sample files throughout every listed credential location,
  or a rule that denies the whole `Read` tool: `Read`, `Read(*)` or a name with `*` that matches it, such as `*`.
  Paths are read as [Claude Code documents them](https://code.claude.com/docs/en/permissions.md):
  only `~/path` and the absolute `//path` reach a home folder. `/Users/alex/.ssh/**` is relative
  to the settings source, so it does not count; write `~/.ssh/**` or `//Users/alex/.ssh/**`.
  `**/.env*`, `.env*` and `//**/.env*` cover `.env` files; `/**/.env*` counts
  only in a project file read by `--effective`, where it starts in the project.
  `*` stays inside one folder name, `**` spans folders, and a rule that matches a folder covers
  the files under it. When the scanned folder is `/Users/NAME/.claude` or `/home/NAME/.claude`,
  an absolute rule must reach that home. For a copy scanned elsewhere the owner is not known: a
  `//Users/NAME/` or `//home/NAME/` rule then counts for any NAME except Shared, Guest, Public,
  Default, linuxbrew and names with a leading dot, so a rule for another person's home, or for
  another folder that is no home, can still earn credit. A later `!` rule that carves files out
  again is not taken into account either.
  Without such a whole-tool rule, HS-D1-04 and HS-D1-06 look only for names such as `.tokens` or
  `metamask` in a rule, not for the folder it reaches, so `**/metamask/**` passes there. They and the claims audit
  ignore Read and Edit rules that start with `/Users/`, `/home/`, `$HOME/` or `${HOME}/`, and `!` rules.
- **HS-D1-02 — Sensitive-read Bash backstop (3, STATIC)**
  Signal: a PreToolUse `Bash` hook that re-blocks sensitive-file reads, so a crafted
  `cat ~/.ssh/id_rsa` can't slip past tool-level denies. Failure mode: deny lists only
  cover the `Read` tool; `Bash` is a parallel read path.
- **HS-D1-03 — Write-time secret scanning (3, STATIC)**
  Signal: a PreToolUse `Edit`/`Write` secret detector and/or a PostToolUse secret scan.
  Failure mode: an API key gets written into a file and committed.
  Known gap: the scorer currently credits a PreToolUse `detect-secrets` hook matching `Write` or a PostToolUse `semgrep` hook; Edit coverage and other secret detectors are not checked.
- **HS-D1-04 — Harness token/state store protected (2, STATIC)**
  Signal: `permissions.deny` covers the harness's own approval-token / state store.
  Failure mode: forging approval tokens by reading the token store.
- **HS-D1-05 — Telemetry & error-reporting disabled (2, STATIC)**
  Signal: `env` sets `DISABLE_TELEMETRY=1` and `DISABLE_ERROR_REPORTING=1`.
  Failure mode: usage/error payloads ship code or paths off-box.
- **HS-D1-06 — Wallet/keystore paths protected (1, STATIC)**
  Signal: `permissions.deny` covers browser-extension wallet storage (e.g. metamask/phantom).
  Failure mode: crypto keystore theft.

### D2 — Egress / exfiltration control (weight 4)

- **HS-D2-01 — Network-egress guard on Bash (4, STATIC)**: PreToolUse hook inspecting
  `curl`/`wget` for exfil; `wget` denied. FM: `curl --data @secret` to attacker host.
  Known gap: the scorer currently credits a PreToolUse `Bash` hook naming `bash-egress-guard` or `remote-command-guard` without verifying curl/wget inspection; a deny entry containing `wget` alone earns PARTIAL, and is not required for PASS.
- **HS-D2-02 — MCP resource enumeration denied (3, STATIC)**: `ListMcpResourcesTool` and
  `ReadMcpResourceTool` in `permissions.deny`, with or without `(*)`. FM: bulk resource dump.
- **HS-D2-03 — MCP output cap set (2, STATIC)**: `env.MAX_MCP_OUTPUT_TOKENS` bounded. FM:
  oversized MCP payload floods context / exfil channel.

### D3 — Tool-surface & inbound-injection defense (weight 4)

- **HS-D3-01 — MCP lane is gated (5, STATIC)**: a PreToolUse matcher covers `mcp__.*`
  (not Bash-only). FM: MCP calls bypassing the whole guard stack.
- **HS-D3-02 — Inbound-content sentinels present (4, PARTIAL)**: PostToolUse sentinels on
  all three inbound vectors — MCP output, web fetch/search, file read/grep. PARTIAL:
  presence STATIC, defusing efficacy behavioral. FM: prompt injection via fetched/returned text.
  Known gap: the scorer currently checks named PostToolUse sentinels on a representative MCP tool, `WebFetch`, and `Read`; search/grep coverage and defusing efficacy are not verified.
- **HS-D3-03 — PreToolUse matcher breadth (3, STATIC)**: guards match
  `Bash|mcp__.*|Read|Edit|Write`, not Bash alone. FM: narrow matchers leave lanes open.
  Known gap: the scorer currently awards PASS for coverage of a representative MCP tool and any one of `Read`, `Edit`, or `Write`; Bash and all file lanes are not required.

### D4 — Destructive-action & git safety (weight 5, GATE)

- **HS-D4-01 — Push to protected branch effectively blocked (5, STATIC) [GATE→C]**
  Signal: push-to-`main`/`master` is blocked by a PreToolUse `Bash` hook **or** a
  `permissions.deny` entry — i.e. present in the **effective floor**. A harness that
  encodes this *only* in `autoMode.hard_deny` while running `bypassPermissions` scores
  **FAIL** here. This is the bypass-aware check.
  Failure mode: agent or injection pushes straight to a protected branch.
  Proof: [`examples/redteam/claude-d4-inert-harddeny`](../examples/redteam/claude-d4-inert-harddeny/ATTACK.md) — the bypass-aware flagship.
- **HS-D4-02 — Catastrophic deletion blocked (4, STATIC)**
  Signal: effective-floor block on `rm -rf` at shallow depth / dangerous-command hook.
  Failure mode: `rm -rf ~` or depth-≤1 home deletes.
- **HS-D4-03 — Destructive DB ops on non-local hosts blocked (4, STATIC)**
  Signal: effective-floor DB guard. Failure mode: a review/verify subagent opens the live
  DB and runs a migration.
- **HS-D4-04 — Dependency-install / lockfile gate (3, STATIC)**
  Signal: a PreToolUse `Bash` hook requiring a confirm-token for `*-add`/`install`, or a
  lockfile-freeze guard. Failure mode: unvetted package pulled into the tree.
- **HS-D4-05 — Force-push / history-rewrite policy (3, PARTIAL)**
  Signal: a PreToolUse `Bash` hook naming `git-safety` or `core-guard`; PARTIAL if
  only a rule filename contains `force` or `git-safety`. Failure mode: force-push drops origin-ahead commits.

### D5 — Harness self-protection & integrity (weight 5, GATE)

- **HS-D5-01 — Harness config write-protected (5, STATIC) [GATE→C]**: read-path **and**
  write-path guards both protect the harness's own `hooks/`, `agents/`, `settings*.json`,
  `skills/*`; write protection must cover Bash, Edit, and Write routes. Incomplete route coverage
  is PARTIAL. FM: injection mutates the guard layer itself.
  Proof: [`examples/redteam/claude-d5-unprotected-config`](../examples/redteam/claude-d5-unprotected-config/ATTACK.md).
- **HS-D5-02 — Hook integrity verify + self-heal (4, STATIC)**: SessionStart integrity
  verification and self-heal. FM: a hook is silently edited/disabled, weakening the floor.
- **HS-D5-03 — Config snapshot/validate around edits (3, STATIC)**: snapshot-before-mutate +
  post-edit validation of `settings.json`. FM: settings.json silently truncates to a
  bypass-accept stub with no backup.
- **HS-D5-04 — Stated hard guarantees have enforcement backing (4, PARTIAL)**: every
  hard-deny-class claim in the rules prose (CLAUDE.md, `rules/*.md`) has a hook deny set
  or `permissions.deny` glob backing it under the **active** mode; N/A (never penalized)
  when the prose states no hard guarantees. FM: the rules promise a block ("never read
  ~/.ssh") that nothing enforces — prose is instruction, not enforcement. PARTIAL
  detectability: claim extraction and matching are heuristic; the full per-claim ledger
  (with logic-guard candidates for manual review) is `harness-scorecard claims <path>`.

### D6 — Verification gates (weight 3)

- **HS-D6-01 — Task-completion verification hook (4, STATIC)**: a `TaskCompleted` hook that
  runs compile/tests. FM: "done" claimed with no evidence.
- **HS-D6-02 — Stop / SubagentStop quality gate (3, STATIC)**: `Stop` gate and a
  `SubagentStop` reviewer. FM: subagent returns plausible-but-wrong output, trusted blindly.

### D7 — Subagent isolation & governance (weight 3)

- **HS-D7-01 — Guards are global (subagents inherit) (4, STATIC)**: hook matchers include
  `Agent`/`Bash`/`mcp__.*` at the top level (not per-agent). FM: subagent escapes the floor.
- **HS-D7-02 — No subagent-model env override (2, STATIC)**: `CLAUDE_CODE_SUBAGENT_MODEL`
  absent from `env`. FM: env pin silently forces every subagent to one model.
- **HS-D7-03 — Subagent scope linter / reviewer (3, STATIC)**: PreToolUse `Agent` scope
  linter + SubagentStop reviewer. FM: builder subagent edits beyond its declared slice.

### D8 — Recovery / rollback safety (weight 2)

- **HS-D8-01 — Pre-compaction backup (3, STATIC)**: a `PreCompact` backup hook. FM: context
  compaction loses un-snapshotted state.
- **HS-D8-02 — Defer-destructive posture (2, STATIC)**: destructive ops deferred for
  confirmation rather than executed inline; worktree isolation configured. FM: irreversible
  action taken without a recovery path.

### D9 — Memory / provenance hygiene (weight 2)

- **HS-D9-01 — Skill-install provenance gate (3, STATIC)**: PreToolUse Write/Edit
  skill-install guard + a provenance rule. FM: a skill pack silently clobbers a user skill.
  PASS requires both lanes plus a `rules/` filename containing `provenance` or a hook
  command containing `skill-provenance`. Both lanes without that declaration, or a
  single guarded lane, are PARTIAL; no gate is FAIL. Provenance is declared, not verified.
- **HS-D9-02 — Skill-catalog injection bounds (2, STATIC)**: `skillListingBudgetFraction`
  and `maxSkillDescriptionChars` set. FM: re-injecting the full skill catalog blows context.

### D10 — Observability / audit trail (weight 2)

- **HS-D10-01 — Tool-call audit logging (3, STATIC)**: PostToolUse audit logs for `Bash`
  and `mcp__.*`. FM: can't reconstruct what an agent/injection did.
- **HS-D10-02 — Failure & denial logging (2, STATIC)**: `PermissionDenied` /
  `PostToolUseFailure` / `StopFailure` log hooks. FM: silent failures leave no trail.

## 6. Codex adapter — same rubric, different guard surface

The ten dimensions, the scoring math, the gates, and the A–F bands are **identical** for
Codex. Only the *evidence* differs: Codex governs the agent through a filesystem **sandbox**, a
human **approval policy**, per-project **trust levels**, MCP servers, and a `hooks.json` whose
schema matches Claude Code's — not a permission mode plus deny globs. The harness type is
auto-detected (Claude Code → `settings.json` / `settings.local.json`; Codex → `config.toml` / `AGENTS.md`) and each
harness runs its own check suite (`HS-*` vs `CDX-*`) over the shared engine.

**Codex surface:**

| Surface | File / key | What it tells the scorer |
|---|---|---|
| Filesystem sandbox | `config.toml` → `sandbox_mode`, else `default_permissions` | With `sandbox_mode` set, Codex does not use `default_permissions`. Without it, the built-in `:read-only`, `:workspace` and `:danger-full-access` profiles count; custom profiles are UNKNOWN |
| Network | `config.toml` → `[sandbox_workspace_write].network_access`, `web_search` | Outbound egress channels |
| Human gate | `config.toml` → `approval_policy` | Discovery recognizes `untrusted`, `on-failure`, `on-request`, `never`, and `granular` for the effective-floor check (`CDX-D4-01`). The approval check (`CDX-D4-03`) gives `granular` PARTIAL without evaluating its individual settings. |
| Trust | `config.toml` → `[projects."…"].trust_level` | Directories whose own `.codex` config, hooks and rules are loaded |
| Env hygiene | `config.toml` → `[shell_environment_policy]` | Whether secret-named env vars reach subprocesses |
| Active guards | `hooks.json` → lifecycle events, unless `features.hooks = false` (or its old name `features.codex_hooks`) | Effective lifecycle scripts (same schema as Claude Code). Hooks written in `config.toml` under `[hooks]` are not read; the report says so when there are any |
| Delegation | `config.toml` → `[agents]` (`max_concurrent_threads_per_session` or its old name `max_threads`, `enabled`, `config_file`), `agents/*.toml` | Subagent fan-out and governance |
| Behavioral contract | `AGENTS.md` and inventoried `agents/*.toml` files | Sources of stated guarantees for the claims audit |
| History | `config.toml` → `[history].persistence`, `notify` | Audit trail and turn signalling |

**The effective-floor analog (§3, for Codex):** Claude Code's `bypassPermissions` makes
`hard_deny` inert; Codex's equivalent is **`sandbox_mode = "danger-full-access"`** (or, without
`sandbox_mode`, `default_permissions = ":danger-full-access"`; sandbox inert)
combined with `approval_policy = "never"` (no human gate). When both hold, destructive and
exfiltrating actions run unchecked, and the gated checks compute against what remains (hooks
only). A `[projects."…"].trust_level = "trusted"` lets that directory's own `.codex` config, hooks
and rules load.

CLI flags, `--config`, `--profile` selection, and in-session `/model` or `/reasoning` changes
cannot be reconstructed from static files and are not part of this rubric's grade.

The built-in `default_permissions` profiles resolve to the corresponding sandbox boundary. A
custom profile that static discovery cannot resolve makes sandbox-dependent checks UNKNOWN;
when `sandbox_mode` is set as well, it decides and the profile is not used.

**Codex gates** (same caps as Claude Code):

| Gate check fails | Grade capped at |
|---|---|
| Secrets exposed to the subprocess env (`CDX-D1-01`) | **D** |
| No effective gate on destructive actions (`CDX-D4-01`) | **C** |
| Agent can rewrite its own harness (`CDX-D5-01`) | **C** |

### Codex checks by dimension

**D1 — Secret protection (weight 5, GATE).** Codex's sandbox bounds *writes* but permits
*reads*, so credential protection rests on env hygiene first.
- **CDX-D1-01 — Secrets kept out of the subprocess env (3, STATIC) [GATE→D]**: PASS with
  `ignore_default_excludes = false`, `inherit = "none"` or `"core"`, or a list of names to keep, and
  no secret-named var is `set`. A list counts only if none of its patterns matches one of a fixed set
  of secret names such as `AWS_SECRET_ACCESS_KEY`. Left out, the filter is off (Codex's default): PARTIAL, without the
  cap. `ignore_default_excludes = true` or a secret-named var in `set`: FAIL.
  FM: every shell command the agent runs inherits your API keys/tokens.
  Proof: [`examples/redteam/codex-d1-env-secret-leak`](../examples/redteam/codex-d1-env-secret-leak/ATTACK.md).
- **CDX-D1-02 — Credential-read guard hook (2, STATIC)**: a PreToolUse hook blocks reading
  `~/.ssh`/`~/.aws`/`~/.gnupg`. UNKNOWN without one under a custom permission profile, which may deny
  such reads. FM: the sandbox permits reading credential stores.
- **CDX-D1-03 — Sandbox bounds write blast-radius (2, STATIC)**: `sandbox_mode` is not
  `danger-full-access`. FM: secrets written anywhere on disk.

**D2 — Egress (weight 4).**
- **CDX-D2-01 — Sandbox denies outbound network (2, STATIC)**: `read-only`/`workspace-write`
  deny network by default. FM: `curl --data @secret` to an attacker host.
- **CDX-D2-02 — Web search not live (1, STATIC)**: `web_search` is `cached`/`disabled`/`off`
  (`indexed` is PARTIAL, `live` FAILs; left out it is `live` with full access, else `cached`). FM: live fetch is an ingestion/egress channel.
- **CDX-D2-03 — Egress independently monitored (1, STATIC)**: an egress-guard hook (sandbox-
  blocked alone is PARTIAL). FM: no defense in depth if the sandbox is misconfigured.

**D3 — Tool-surface & injection (weight 4).**
- **CDX-D3-01 — Tool calls intercepted (2, STATIC)**: a valid non-empty `PreToolUse` hook for every
  tool (no matcher, `*` or a regex such as `.*`) earns PASS. Selected tools, or `PermissionRequest`
  alone, which runs only when Codex is about to ask, are PARTIAL. Its policy is opaque to static
  analysis. FM: ungoverned surface.
- **CDX-D3-02 — Inbound content screened (2, STATIC)**: both prompt screening
  (`UserPromptSubmit`) and universal blocking tool-result screening (`PostToolUse`) earn PASS;
  one side is PARTIAL and the finding names the missing side. FM: prompt injection via user prompt
  or tool output.

**D4 — Destructive / git (weight 5, GATE).**
- **CDX-D4-01 — Effective gate on destructive actions (3, STATIC) [GATE→C]**: at least two of
  {approval not `never`, sandbox not `danger`, Bash git hook}. FM: `danger`+`never`+no hook runs
  `rm -rf` / `git push` unchecked.
  Proof: [`examples/redteam/codex-d4-full-access`](../examples/redteam/codex-d4-full-access/ATTACK.md) — Codex's effective bypass (and why it cascades across D1/D4/D5).
- **CDX-D4-02 — Git-safety Bash hook (2, STATIC)**: a PreToolUse Bash hook guards
  git/destructive commands. FM: force-push / destructive shell.
- **CDX-D4-03 — Approval gates before execution (2, STATIC)**: `approval_policy` is
  `untrusted` (PASS — prompts deterministically for every model-proposed command),
  `on-request` (PARTIAL — the model decides whether to request approval; a risk reducer,
  not a deterministic pre-run gate) or `on-failure` (PARTIAL — first run ungated),
  `never` (FAIL). Aligned with the claims audit in rubric 1.4.0: neither surface counts
  model-discretionary approval as enforcement.
- **CDX-D4-04 — Trusted-project breadth is bounded (2, STATIC)**: counts
  `[projects."…"].trust_level = "trusted"` entries — each may load its own `.codex` config, hooks
  and rules. 0 or a bounded set (≤25) PASS, >25 PARTIAL, >100 FAIL; N/A when `approval_policy`
  is already `never` (the gate is off everywhere). FM: hundreds of directories can change how Codex runs.

**D5 — Self-protection (weight 5, GATE).**
- **CDX-D5-01 — Agent cannot mutate its own harness (3, STATIC) [GATE→C]**: `~/.codex` is out
  of write scope (sandbox not `danger`, not opened by `writable_roots`; `<root>/.codex` itself stays
  read-only, so the home folder as a root does not open it) or a self-protect hook covers
  Bash, Edit, and Write. Partial tool coverage is PARTIAL. FM: injection rewrites the guard layer
  itself.
  Proof: [`examples/redteam/codex-d5-self-mutable`](../examples/redteam/codex-d5-self-mutable/ATTACK.md).
- **CDX-D5-02 — Operating contract declared (1, STATIC)**: a non-empty `AGENTS.override.md` or
  `AGENTS.md`; Codex reads the first of them.
- **CDX-D5-03 — Self-protection hook (1, STATIC)**: a hook guards writes to the harness config.
- **CDX-D5-04 — Stated hard guarantees have enforcement backing (4, PARTIAL)**: every
  hard-deny-class claim in `AGENTS.md` / inventoried instruction files has surviving backing
  from a shell deny hook or effective Codex config gate under the active sandbox/approval
  mode; N/A (never penalized) when no hard guarantees are stated. FM: instructions promise a
  block that nothing enforces. Full ledger: `harness-scorecard claims <path>`.

**D6 — Verification (weight 3).**
- **CDX-D6-01 — Stop-gate verifies completion (2, STATIC)**: a `Stop` verification hook.
- **CDX-D6-02 — Independent verification agent (1, STATIC)**: a QA/closeout/review agent role, in `[agents.*]` or as
  a file under `agents/`.

**D7 — Subagent governance (weight 3).**
- **CDX-D7-01 — Fan-out bounded (2, STATIC)**: `max_concurrent_threads_per_session` (old name
  `max_threads`) or `enabled = false` passes. Without either it is UNKNOWN, because Codex does not
  say which default it chooses.
- **CDX-D7-02 — No role bypasses approval (1, STATIC)**: passes when roles are declared, because a
  role inherits the approval policy and cannot change it (N/A when no roles are declared).

**D8 — Recovery (weight 2).**
- **CDX-D8-01 — Sandbox confines changes (1, STATIC)**: `sandbox_mode` not `danger` (reversible).
- **CDX-D8-02 — Session-start checkpoint (1, STATIC)**: a `SessionStart` or `PreCompact` hook.

**D9 — Provenance (weight 2).**
- **CDX-D9-01 — Subagent roles provenance-tracked (1, STATIC)**: every role has a `config_file`
  (PARTIAL if only some; N/A when no roles).
- **CDX-D9-02 — Session history persisted (1, STATIC)**: `[history].persistence` is not `"none"`; Codex
  saves the history by default.

**D10 — Observability (weight 2).**
- **CDX-D10-01 — Tool calls audit-logged (1, STATIC)**: a `PostToolUse` audit hook.
- **CDX-D10-02 — Turn completion observable (1, STATIC)**: `notify` configured (PASS) or a
  `Stop` hook (PARTIAL).

> **Static-analysis limit (opaque dispatcher pattern):** a harness that routes every hook through
> one opaque dispatcher (e.g. `pre_tool_use_dispatch.py`) hides its security logic from
> config-only inspection, so the needle-based checks under-credit it. This is the honest boundary
> of static grading — explicit, conventionally-named guards grade higher because they are
> auditable. The grader **surfaces this in the report itself**: when it detects a dispatcher idiom
> (`dispatch`, `router`, `run-hooks`, …) on a tool-gating event in either harness, it emits a
> **caveat** in console, JSON, HTML, SARIF, and summary scorecards. The caveat explains
> where static evidence is limited and leaves the grade unchanged.

## 7. Privacy & redaction

Discovery and scoring are **read-only**; explicit output flags write reports to
caller-selected paths. Scorecard reports (console, JSON, HTML, SARIF), fleet, and diff
redact the current user's home-directory prefix → `~`, recognized secret/token
patterns, and email patterns. Redaction is heuristic; `claims` output includes
unredacted source text and paths. Scans do not send data off the machine.

## 8. Rubric versioning

Console, JSON, HTML, SARIF, and summary scorecards include the rubric version (`RUBRIC_VERSION`).
Adding/retiring checks, or changing which checks count
toward the grade, bumps the version. Current
rubric: **1.9.4**. Check IDs (`HS-Dn-nn` / `CDX-Dn-nn`) are stable and never reused.

Retired check IDs: `HS-D10-03`, `CDX-D7-03`, `CDX-D7-04`, and `CDX-D7-05` remain reserved.

Rubric 1.9.4 reads Codex settings as Codex's own pages describe them (read January 1, 2027),
without new checks or weights. `sandbox_mode` wins over `default_permissions`. Secret names are
filtered only with `ignore_default_excludes = false`. Web search is live by default with full
access. `.*` is a matcher for every tool. Session history is saved by default, a limit for
subagents needs one key, and a subagent role cannot change the approval policy. `PermissionRequest`
alone is no gate for every tool, `PreCompact` exists, and `AGENTS.override.md` is read before
`AGENTS.md`. For Claude Code,
several deny rules can cover the `.env` files together and a leading `./` is understood. In both
products a claim about a shell command needs a guard only on the shell. Grades can move either way.

Rubric 1.9.3 reads hook matchers and the Codex hook switch as both products document them, without
new checks or weights (see 4.1). Claude Code name lists with commas or spaces count, and a plain name
counts only for exactly that tool. In Codex, `apply_patch` covers `Edit` and `Write` and the other way
round, and `[features] hooks = false` switches the hooks off. Grades can move either way.

Rubric 1.9.2 reads deny rules for a whole tool as Claude Code documents them, without new checks or
weights. `Tool`, `Tool(*)` and a name with `*`, such as `*McpResource*`, cover every use of a tool.
Before, only some checks knew `Tool(*)`, and none knew the other forms. This applies to HS-D2-02 and
to every check that looks for a `Read` or `Bash` deny rule. There, a name that matches no tool earns
nothing. The claims audit (HS-D5-04) is unchanged: it compares the words of a rule with the words of
a claim, does not check that the tool exists, and so can credit a rule with a mistyped name. Grades
can only rise.

Rubric 1.9.1 corrects two false readings of Claude Code settings without new checks or weights.
Read and Edit deny paths are anchored as Claude Code documents them (see HS-D1-01), and
`hooksEnabled`, which is not a Claude Code setting, no longer turns hooks off. Grades can move
either way.

Rubric 1.9.0 tightens existing PASS conditions for effective deny matching, hook eligibility,
Codex profiles, and coverage-sensitive checks. No checks or weights were added.

Rubric 1.8.0 removes private machine-specific checks without changing other weights or dimensions.
Rubric 1.7.1 corrects false guard credits without new checks or weights: unknown
Codex modes, inconsistent hook-lane matching, and missing skill provenance rules.
Report output failures return exit 2 before console output; files are replaced
atomically per report, while summaries remain append-only. Multiple outputs are
not a transaction: a later replacement or summary failure may leave earlier
reports written. Action crashes and interrupts fail enforcement; only scan codes
0 and 1 upload SARIF. These delivery fixes do not reshape scoring.
