# Changelog

All notable changes to Harness Scorecard are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.15.0] - 2027-01-01

This release follows 1.13.1. Version 1.14.0 was prepared on December 24, 2026 and never released
(see its entry below). Everything in it is part of 1.15.0.

### Your grade can change, in both directions

Nothing has to change on your side for that. The rubric moves from 1.4.0 (in 1.13.1) to
**1.9.4**: some settings earned credit that Claude Code or Codex does not act on, and some that do
protect you earned none. No check and no weight was added, and one check was removed.

- **If you install the package** and gate with `--min-grade`, scan with 1.15.0 before you move to it.
- **If you use the Action as `saagpatel/harness-scorecard@v1`**, you move on your own as soon as the
  `v1` tag moves. To try it first, pin `@v1.13.1` until you have scanned with 1.15.0.
- **If you compare with a saved baseline**, save it again with 1.15.0. Against a baseline from 1.13.1
  the job can fail although nothing got worse. `diff` warns when two reports used different rubrics.

**Secret folders (HS-D1-01): these rules count less now.** 1.13.1 accepted any deny rule that
contained the folder's name. 1.15.0 asks whether a `Read` rule covers the whole folder at its usual
place. Rules that do protect something can lose credit too, if they protect only a part:

| Rule in `permissions.deny` | What it does in Claude Code | 1.13.1 | 1.15.0 |
|---|---|---|---|
| `Read(~/.ssh/**)`, `Read(~/.ssh)` | protects the folder | counts | counts |
| `Read(//Users/alex/.ssh/**)` | protects the folder | counts | counts |
| `Read`, `Read(*)` | blocks all reading | does not count | counts |
| `Read(/Users/alex/.ssh/**)` | looks next to your settings, so protects nothing | counts | does not count |
| `Read($HOME/.ssh/**)`, `Read(**/.ssh/**)` | looks below the current folder, so misses your home folder | counts | does not count |
| `Read(~/.ssh/id_*)`, `Read(~/.aws/credentials)` | protects some files in the folder | counts | does not count |
| `Read(~/.op/**)`, `Read(~/.1password/**)` | protects another 1Password folder | counts | does not count |
| `Read(**/.env)` with `Read(**/.env.*)` | protects both kinds of file | counts | counts |
| `Read(~/**/.env*)` | protects `.env` files in your home folder only | counts | does not count |

The six places are `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/op`, `~/.config/gcloud` and `.env` files.
Write one rule for each whole folder, such as `Read(~/.config/op/**)`, and `Read(**/.env*)`. With some of the six covered the check is PARTIAL. With none it fails and **caps the
grade at D**, so a setup with six narrow rules can go from A to D.

The check still has limits. It can't tell whose home folder is meant when you scan a copy of a setup
outside that home, and it ignores `Read(!...)` rules that take a path out again. The
[rubric](https://github.com/saagpatel/harness-scorecard/blob/main/docs/rubric.md) lists them under HS-D1-01.

**Your grade can go down** because these no longer earn full credit.

In Claude Code:

- hooks while `disableAllHooks` is true;
- hooks before a tool call (`PreToolUse`, `PermissionRequest`) that are marked `async`. Other `async`
  hooks, such as `Stop`, still count, although they can't block either;
- a hook matcher that does not fire for the tool: the wrong case (`bash` for `Bash`), a longer name
  (`NotebookEdit` for `Edit`), or a plain `mcp__`, which is an exact name and matches no tool. Write
  `mcp__.*`. A broken regex such as `Bash[` counts nowhere, not even on events that ignore matchers;
- protection of the harness's own settings that leaves out Bash, Edit or Write (HS-D5-01);
- a skill-install gate without a declared provenance rule (HS-D9-01);
- a deny rule for the wrong tool: `Bash(cat ~/.ssh/**)`, `Edit(...)` or `Write(...)` where a `Read` rule
  is needed, `PowerShell(...)` or `WebFetch(...)` where a `Bash` rule is needed, or a mistyped name such
  as `Reed(...)`;
- a rule for the token store or a wallet (HS-D1-04, HS-D1-06) that starts with `/Users/`, `/home/` or
  `$HOME/`, or with `!`;
- a claim in your rule files (HS-D5-04) that only a deny rule with one leading slash backs, or a hook
  that does not run before the tool call, such as `Stop`, or not for the tools the claim is about.

In Codex:

- hooks that are switched off with `[features] hooks = false` or its old name `codex_hooks`;
- hooks before a tool call that are marked `async`;
- a tool hook that covers only some tools (CDX-D3-01). An empty or missing matcher, `*` and a
  regex such as `.*` count as "all tools". A `PermissionRequest` hook alone is PARTIAL too, because it
  runs only when Codex is about to ask;
- an empty `AGENTS.md` (CDX-D5-02), which Codex skips;
- injection screening on prompts only, now PARTIAL, or on `PreToolUse` only, now a fail, because tool
  results arrive later, at `PostToolUse` (CDX-D3-02);
- protection of the harness's own settings that leaves out Bash or file edits (CDX-D5-01, CDX-D5-03);
- a sandbox or approval value the scorecard does not know. It no longer counts as protection
  (CDX-D4-01, CDX-D5-01), and a check that rests on it can become UNKNOWN;
- `default_permissions` without `sandbox_mode`. 1.13.1 did not read it. A profile with full access fails
  the sandbox checks, and **any profile you defined yourself** makes them UNKNOWN, because the scorecard
  does not read what it allows. That can cost a grade. With `sandbox_mode` in the same file Codex does
  not use the profile, and neither does the scorecard;
- **no line `ignore_default_excludes = false`** (CDX-D1-01), now PARTIAL. Without it Codex passes variables
  such as `GITHUB_TOKEN` on to every command, and 1.13.1 said the opposite. `inherit = "none"` or `"core"`
  is enough too, and so is a list of names to keep if none of its patterns matches one of a fixed set of
  secret names. A list of `PATH` and `HOME` counts, one with `*_*` or `AWS_*` does not. The cap at D
  still needs `ignore_default_excludes = true` or a secret in `set`;
- full access without a `web_search` line (CDX-D2-02), because web search is live then.

**Your grade can go up** because these now earn credit or no longer cost any:

- a deny rule for the whole `Read` or `Bash` tool (`Read`, `Read(*)`, `Bash`, `Bash(*)`), and a name
  with `*` that matches the tool, such as `*McpResource*` in HS-D2-02;
- capital letters no longer matter inside a deny rule: `MetaMask` counts for HS-D1-06 and `~/.SSH` for
  HS-D1-01. This also holds for `Bash(GIT PUSH *)`, where Claude Code's documentation does not say
  whether it ignores case, so write commands the way they are typed;
- a hook matcher that fires for the tool without spelling it out, such as `.*` or `B.*`, and lists with
  spaces such as `Edit, Write` or `Edit | Write` in every check;
- a `core-guard` hook on Bash counts for destructive database commands and force pushes
  (HS-D4-03, HS-D4-05);
- in Codex: a list of names to keep that lets no secret name through, such as `PATH` and `HOME`, also with
  `ignore_default_excludes = true` (CDX-D1-01);
- in Codex: a limit for subagents (CDX-D7-01). `max_concurrent_threads_per_session`, its old name
  `max_threads` or `enabled = false` is enough; `max_depth` is no longer asked for. Without a limit the
  check is UNKNOWN instead of a fail, because Codex does not say which default it chooses;
- in Codex: saved session history without a `[history]` line (CDX-D9-02), because Codex saves it by
  default; a reviewer role in `agents/*.toml` (CDX-D6-02); a `PreCompact` hook (CDX-D8-02); a role with its own `approval_policy`
  (CDX-D7-02), which Codex ignores; and the home folder as a writable root (CDX-D5-01), because
  `~/.codex` stays read-only there;
- in Codex: injection screening on `PostToolUse` for all tools by a hook that is not `async`, a fail
  before, is PARTIAL on its own and a pass together with prompt screening (CDX-D3-02);
- HS-D10-03 is gone. It read a local activity database from the author's own setup. Without that
  database it never counted, so for almost everybody this changes nothing.

UNKNOWN results are shown and left out of the score.

### Scans that now stop instead of printing a grade

- A `settings.json`, `settings.local.json`, `hooks.json` or `config.toml` that can't be read or is
  broken, or a JSON one that is not an object, ends the scan with exit 2. 1.13.1 graded most such files
  as if they were empty. Wrong types under single keys are not refused, except for some keys with
  `--effective`.
- So does a settings file or `hooks.json` that contains `NaN` or `Infinity`. A Codex `hooks.json` is
  not read, and so not checked, while Codex hooks are switched off in `config.toml`.
- `fleet` exits 2 when one of the folders could not be graded. It still prints the others.
- A report that cannot be written ends with exit 2.
- The GitHub Action fails on every unexpected exit code. 1.13.1 reported that the minimum grade was
  met for any code other than 0, 1 and 2, an interrupted scan for example.

### Added

- `scan PROJECT --effective` (with `--home DIR`) grades your home setup after a project's
  overrides (hooks off, deny rules, a differing env, `worktree` or skill-catalog value) and names
  each applied change, the most weakening one, what was not counted and what was not read.
- `fleet --effective` grades several projects the same way, worst first, with the main weakening
  file and key for each. A folder the loader refuses is listed with its reason and is not graded.
- With `--effective`, only the home folder's `settings.json` counts. Its `settings.local.json` is
  read by Claude Code only in sessions started in the home folder, so it earns nothing and the
  report says so. A home folder that has only the local file is refused.
- `--effective` refuses a home or project settings file with a wrong value type under most keys it
  uses, but not all: a hook with `"async": "true"` as text is read as not `async`. It does not check
  Claude Code's full settings schema, and the report says that.
- `diff` warns when the two reports used different rubrics, in text and in JSON.

### Fixed

- **Read and Edit deny paths are anchored as Claude Code documents them.**
  `/Users/alex/.ssh/**` is relative to the settings source, not absolute, and no longer counts as
  protecting the home folder in HS-D1-01, HS-D1-04, HS-D1-06 and the claims audit (HS-D5-04). Nor
  do `$HOME/...` and `${HOME}/...`. In HS-D1-01 `**/.ssh/**` no longer counts for a home folder,
  nor `/**/.env*` in the scanned folder for `.env` files, and `*` stays within one folder name.
  `//**/.env*`, a bare `.env*` and a folder without a wildcard (`~/.ssh`) count. An absolute rule
  must reach the scanned home when that is known. Upper and lower case are treated alike, so on a
  case-sensitive disk a rule for a folder that differs only in case can still count. Codex grading
  is not affected by this item.
- A `Read(!...)` or `Edit(!...)` deny rule, which only takes paths out of other rules, no longer
  passes HS-D1-04 or HS-D1-06 or backs a claim.
- Reports shorten the home folder to `~` also when `HOME` is a symbolic link and the path is
  given or resolved under its real location, and when a full stop follows the path.
- **The PyPI upload right is separate from tests and builds.** Only the last job of the release
  workflow holds it, and it runs no code from this repository.
- **A deny rule for a whole tool counts in every form Claude Code documents:** `Read`, `Read(*)` and
  a name with `*` such as `R*`. This holds for `ListMcpResourcesTool` and `ReadMcpResourceTool`
  (HS-D2-02) and for every check that looks for a `Read` or `Bash` deny rule. A name with `*` counts
  only for the tools it matches, and a name that matches no tool, such as `Reed`, earns nothing
  there. The claims audit (HS-D5-04) still compares words only and does not check the tool's name, so
  it can credit a rule with a mistyped one. 1.13.1 does the same.
- **Hook matchers are read by each product's own documented rule.** In Claude Code a matcher of only
  letters, digits, `_`, `-`, spaces, `,` and `|` is a list of exact names, and any other character makes
  it a regex. In Codex every matcher is a regex, and `apply_patch`, `Edit` and `Write` are three names
  of one tool, so a matcher for any of them covers every file edit.
- **`[features] hooks = false` switches Codex hooks off** in every check.
- **`AGENTS.override.md` is read before `AGENTS.md`**, as Codex does. Its hard-deny claims are the ones
  that CDX-D5-04 checks.
- **Hooks written in Codex's `config.toml` are still not read, and the report now says so** instead of
  calling the tools ungoverned.
- The advice for Codex no longer names `approval_policy = "untrusted"`. Codex has retired that value, and
  it can keep Codex from starting. A file that still has it passes CDX-D4-03 as before.
- HS-D5-01 names exactly the guards that are missing.
- The GitHub Action's message for exit 2 names a broken config file and an unwritable report too.

The entry for 1.14.0 below holds the remaining fixes in detail.

### Known limits

- Codex with full access and `approval_policy = "never"` can still reach a B when enough hooks are
  there. 1.13.1 does the same.
- A granular approval policy with everything switched off still counts as a brake in CDX-D4-01,
  although it never asks anyone. 1.13.1 does the same.
- `[features] web_search_request`, Codex's old switch for live web search, is not read. 1.13.1 does
  not read it either.
- A list of names to keep is tried only against a fixed set of secret names and the words `KEY`, `SECRET`,
  `TOKEN`, `PASSWORD` and `CREDENTIAL` standing by themselves. What both miss counts as a filter, even with
  `ignore_default_excludes = true`: patterns with an unusual beginning or ending, such as `MYAPP_*` or
  `*_ID`, and unusual names written out, such as `OPENAI_APIKEY`. In these cases the grade can be better
  than it should be and better than in 1.13.1, which gave D.
- A rule in your files that names a command in code marks counts as a rule about the shell, and so does one
  with the word "git" in the text between two code marks. A guard on Bash alone then backs it, even if the
  rule also forbids editing a file. 1.13.1 does the same.
- A `PermissionRequest` hook can back a hard-deny claim (CDX-D5-04), although it never runs with
  `approval_policy = "never"`. 1.13.1 does the same.
- Codex `.rules` files, `[otel]` and hooks from plugins are not read. That can only lower a grade.

## [1.14.0] - never released

Prepared on December 24, 2026. There is no `v1.14.0` tag, no GitHub release and no package on PyPI.
A copy installed straight from `main` between December 24 and the release of 1.15.0 calls itself
1.14.0, with a rubric from 1.9.0 to 1.9.4. If `harness-scorecard --version` prints 1.14.0, replace
the copy with 1.15.0.

Copies with rubric 1.9.0 give wrong grades. Their secret-folder check read absolute paths the wrong
way round: it accepted `/Users/alex/.ssh/**`, which protects nothing, and refused
`//Users/alex/.ssh/**`, which does protect the folder, so someone with only correct `//` rules
dropped to D. They also took `hooksEnabled: false`, which is not a Claude Code setting, for
"hooks off". Copies with rubric 1.9.1 or newer, and 1.15.0, have both repairs. 1.13.1 accepts both
forms of the path, because it only looks for the folder's name, and ignores `hooksEnabled`.

The list below is kept as a record of the work. It compares development versions, not releases:
CDX-D7-03, CDX-D7-04, CDX-D7-05 and the routing monitor were added and removed again after 1.13.1, so
no released version had them and their removal moves no grade.

### Fixed

- **HS-D1-01 parses tool-scoped deny rules and verifies path coverage.** Credential paths only
  count when a `Read(...)` argument pattern covers the intended files; destructive-command deny
  rules are matched only within the corresponding tool arguments.
- **Disabled hooks no longer count as controls.** Claude Code `disableAllHooks` and Codex hook
  disable settings are applied before checks, claims auditing, and dispatcher introspection.
- **Async hooks no longer satisfy blocking checks.** Flattened hook entries retain execution
  metadata, and async PreToolUse/PermissionRequest hooks are excluded from blocking evidence.
- **CDX-D5-01 and HS-D5-01 require every config-write route.** Hook protection must cover Bash,
  Edit, and Write; incomplete coverage is PARTIAL.
- **Codex `default_permissions` profiles are resolved.** (This version let them win over
  `sandbox_mode`, which was wrong and is corrected above.) Built-in profiles
  use their documented boundaries, including `:danger-full-access`; unresolved profiles make
  sandbox-dependent checks UNKNOWN.
- **Claims require a blocking hook on the relevant tool lane.** Stop-only or other non-blocking
  hooks no longer appear as `enforced_hook` backing for hard-deny claims.
- **Unknown Codex sandbox values no longer imply protection.** Egress, secret-write, recovery,
  network, and claims results return UNKNOWN when their effective sandbox cannot be resolved.
- **CDX-D3-01 requires a valid universal guard for PASS.** A narrow tool matcher earns PARTIAL.
- **CDX-D3-02 checks prompts and tool results independently.** PASS requires both screening
  paths, and PARTIAL names the uncovered path.
- **`fleet` exits 2 when a requested target cannot be graded.** It still prints the graded
  targets and per-target errors in the partial report.
- **Saved report loading validates nested structure and numeric values.** Malformed reports now
  raise `ValueError` and the `diff` command exits 2.
- **README and rubric coverage statements match current discovery.** The deleted Codex
  routing-facts monitor is no longer linked, and Codex sandbox profile precedence is documented.

Rubric version: **1.9.0**. Existing PASS conditions materially tightened; no checks, weights,
or package version were added or changed.

### Added

- **`diff` warns when the rubric version differs.** Comparing reports graded against
  different rubrics (for example a 1.6.0 baseline and a 1.7.0 scan) now prints a warning,
  and JSON output carries `old_rubric_version`, `new_rubric_version` and `rubric_changed`.
  A grade move may come from the rubric rather than the harness. Exit codes are unchanged.


### Removed

- **HS-D10-03, CDX-D7-03, CDX-D7-04, and CDX-D7-05 are retired.** The package no longer
  reads the private `bridge-db` database, has a RUNTIME detectability class, or includes the
  `codex_routing_facts` monitor. Their JSON, SARIF, console, and HTML results are removed;
  Codex grades can rise or fall as the routing and prompt-cache checks leave scoring.
  Rubric version was 1.8.0 at this point.

### Fixed

- **Action crashes and interrupts fail enforcement.** Only scan exit 0 (and diff
  exit 0 when a baseline is set) succeeds; unexpected codes now emit an error
  instead of claiming the minimum grade was met. Existing 0/1/2 messages stay
  unchanged. SARIF upload is limited to scan codes 0 and 1.
- **Invalid harness files no longer grade as empty.** Unreadable, undecodable,
  malformed, or non-object JSON configuration and invalid base `config.toml`
  now report an input error (exit 2). Absent files retain defaults and optional
  Codex profile/project TOML layers retain uncertainty caveats. Non-list hook
  group fields are skipped without crashing.
- **Unknown Codex modes cannot supply protective layers** to CDX-D4-01 or
  CDX-D5-01. Insufficient known protection becomes UNKNOWN unless a known
  exposure already establishes FAIL; UNKNOWN is excluded from the denominator.
- **Hook lanes consistently use case-sensitive regex search.** Unrelated names
  such as `NotebookEdit`, lowercase tool names, and invalid regexes no longer
  receive substring credit. Empty and `*` matchers remain universal.
- **HS-D9-01 requires declared provenance for PASS.** A Write+Edit gate also
  needs a provenance rule filename or `skill-provenance` hook command. A gate
  without that declaration is PARTIAL; provenance is declared, not verified.
- **Report writes fail with exit 2 before stdout.** JSON, HTML, SARIF, badge,
  and claims JSON reports use same-directory temporary files and atomic
  replacement. Summary output stays append-only with the same error handling.
  Multiple output files are not a transaction; earlier replacements may remain
  if a later replacement or summary append fails.
- **Publishing credentials are isolated from checks and builds.** The `build`
  job runs `make check` and uploads distributions with `contents: read`; only
  the dependent `publish` job uses the `pypi` environment and `id-token: write`.
- **Rubric 1.7.1** records these correctness fixes in JSON, console, HTML, and
  SARIF. Package version and locked dependencies are unchanged.

- **RUNTIME checks are no longer graded.** The rubric (§2) says RUNTIME signals are surfaced
  as information and never folded into the grade, but `HS-D10-03` (peer-agent branch receipt
  discipline) was scored like any other check. RUNTIME checks are now excluded from dimension
  and overall scores and can never trip a gate cap. Console, HTML and GitHub-summary output
  tag them "RUNTIME, not graded", SARIF reports them as notes, and waivers or dispatcher
  credits aimed at them produce an "unnecessary" policy note instead of doing nothing.
  A dimension whose only applicable checks are RUNTIME drops out of the overall score, as an
  all-N/A dimension does. Rubric 1.7.0: grades can change for harnesses where `HS-D10-03`
  previously counted.

- **`CDX-D7-05` accepts official `prompt_cache_options.comparison_response_id`.** A
  string diagnostic baseline is documented on Responses `PromptCacheOptions` and does
  not change cache-write hygiene. A non-string value, or any other extra options
  field, remains UNKNOWN. This does not claim Codex serializes the field at runtime.
- **`CDX-D7-05` accepts official plain-string volatile suffixes.** A developer
  content-block list with `prompt_cache_breakpoint` followed by `{role: user, content:
  "<string>"}` (or tool/assistant) is PASS, not UNKNOWN. Only breakpoint-bearing
  malformed structures stay unresolved.
- **GPT-5.6 Codex routing discipline.** `CDX-D7-03` now resolves effective persistent routes
  across user config, separate profiles, and trusted-project overrides. `CDX-D7-04` requires
  Max/Ultra to use an explicit profile, with Ultra fan-out and execution gates. Verified Sol,
  Terra, Luna, GPT-5.5, and GPT-5.4 effort compatibility is distinguished from custom, stale,
  unsupported, and runtime-selected model state.
- **`UNKNOWN` check status.** Unverifiable routing, permission, invocation, or runtime state is
  visible in console, JSON, SARIF, HTML, summaries, and diffs but excluded from scoring. This is
  a rubric/schema change documented as rubric 1.5.0; badges and exit codes remain grade-based.
- **Routing red-team fixtures.** Positive, negative, ambiguous, precedence-conflict, prose-only,
  stale-model, unsupported-marker, trusted-project, and vulnerable/guarded grade-effect cases
  keep routing claims tied to executable tests.

## [1.13.1] - 2026-07-04

### Changed

- **GitHub Action runtime pins now target Node 24 based upstream actions.** The
  repo CI, PyPI publish workflow, and composite action metadata move from the
  deprecated Node 20 action majors to the current Node 24 majors while keeping
  SHA pinning.

## [1.13.0] - 2026-07-04

### Changed

- **CDX-D4-03 no longer gives `approval_policy = "on-request"` full gate credit** (rubric
  1.4.0). On-request approval is model-discretionary: the model decides whether to ask,
  so it is a risk reducer, not a deterministic pre-run gate. It now earns PARTIAL;
  `untrusted` (which prompts for every model-proposed command) keeps PASS. This aligns
  `scan` with the claims audit, which already declined to count discretionary approval
  as enforcement backing; the CDX-D4-01 effective-floor evidence now labels a
  discretionary approval layer as such.

## [1.12.0] - 2026-07-04

### Added

- **Claims audit: grade a harness against its own stated guarantees.** A new
  `harness-scorecard claims <path>` subcommand parses the rules prose (CLAUDE.md +
  `rules/*.md`, or AGENTS.md for Codex), extracts every enforcement claim, statically
  extracts hook-body deny sets, and reports per claim — under the **active** enforcement
  mode — whether it is actually enforced and by what (`enforced_hook` / `enforced_deny` /
  `enforced_both` / `candidate_logic` / `prose_only` / `style_rule`). `--json` emits the
  machine ledger; exit is non-zero when a hard-deny-class claim is prose-only, and
  `--strict` widens the gate to every enforcement claim. The engine is honest by
  construction: a guard whose deny decision depends on live state can never be credited
  as enforced (it caps at `candidate_logic`, structurally), matching never
  substring-matches bare words, and coverage/unread-script counters are always emitted —
  the audit can under-count, but it cannot claim a guarantee is enforced when it isn't.
- **HS-D5-04 / CDX-D5-04 — Stated hard guarantees have enforcement backing.** The graded
  counterpart of the ledger, in D5 for both adapters. N/A — never a penalty — when the
  harness states no hard guarantees; a harness only scores worse for documenting rules it
  doesn't enforce. Rubric bumped to 1.3.0 (1.2.0 Claude Code claims, 1.3.0 Codex adapter).
### Fixed

- **Codex config backing could over-credit claims (pre-release fix, never shipped).**
  The synthesized `approval_policy` / env-scrub backing strings enumerated 10+ lexicon
  verbs, so any hard-deny claim sharing three of them (e.g. "never drop, truncate, or
  delete production tables") was falsely reported `enforced_deny` — and CDX-D5-04
  falsely PASSed — under the *default* Codex config. Config backing now names only what
  the sandbox deterministically blocks (network egress; writes outside writable roots),
  synthesized backing strings never use the many-hits matching fallback, and
  `approval_policy` / env scrubbing surface as report notes instead of claim backing.

- **HS-D10-03 peer-agent branch receipt discipline.** The scorer now uses read-only git and
  bridge-db access to flag `codex/*` or `cc/*` branches that have commits ahead of `main` but no
  matching `activity_log.branch` receipt for the repo. The check is suggest-only, non-gating, and
  shared with the Codex adapter because it grades repo proof receipts rather than harness syntax.
  Rubric bumped to 1.1.0.

## [1.11.0] - 2026-06-28

### Added

- **Dispatcher introspection now covers every maskable check, across all dimensions.** Seeded
  `dispatcher_evidence` on the last seven checks whose guard can hide behind an opaque dispatcher:
  write-time secret scan (HS-D1-03), network-egress Bash guard (HS-D2-01), destructive-DB guard
  (HS-D4-03), dependency-install gate (HS-D4-04), subagent scope-linter (HS-D7-03),
  defer-destructive posture (HS-D8-02), and the skill-install provenance gate (HS-D9-01). With
  this, the only unseeded checks are the ones introspection *cannot* improve on — settings
  deny-rules, env vars, matcher-coverage checks, and hooks on events outside the scanned set
  (`SessionStart` / `PreCompact` / `SubagentStop` / failure events) are visible directly. HS-D7-03
  and HS-D8-02 are AND-checks with only one dispatcher-scannable half, so detection lifts them
  FAIL → PARTIAL, never to PASS.
- Each signature stays anchored to a code construct, and the per-pattern oracle test was extended
  to pin the new anti-false-credit boundaries — an auth `confirm_token`, a `pip install` subprocess
  exec, a `curl user@host` URL, and a `tool_name == "semgrep"` route all match nothing. Rubric
  unchanged at 1.0.0.

## [1.10.0] - 2026-06-28

### Added

- **Dispatcher introspection now covers the rest of the maskable Claude (HS-*) checks.** Seeded
  `dispatcher_evidence` on six more checks whose guard can hide behind an opaque dispatcher:
  inbound-injection sentinels (HS-D3-02), harness config write/read protection (HS-D5-01),
  hook-integrity verify/self-heal (HS-D5-02), config snapshot/validate (HS-D5-03), tool-call audit
  logging (HS-D10-01), and the sensitive-read Bash backstop (HS-D1-02). A Claude harness that routes
  these guards through one dispatcher now gets the same suggest-by-default / `--credit-detected`
  treatment the destructive-git checks already had. HS-D5-01 is a capability gate, so it is only
  ever *suggested*, never auto-credited. Rubric unchanged at 1.0.0.
- Every seeded signature is anchored to a code construct (a named regex/identifier, a call, a path
  literal, or a guard-name idiom) rather than prose, and a per-pattern test pins the
  anti-false-credit boundary — a generic verb (`sanitize_path`), a bare file extension
  (`training_data.jsonl`), or a config path shared with a different guard does not credit a check it
  doesn't implement.

## [1.9.0] - 2026-06-28

### Changed

- **Dispatcher-introspection evidence now lives on the checks.** The per-check guard signatures
  that `--credit-detected` matches moved out of a hardcoded table in `introspect.py` and onto each
  check as a `dispatcher_evidence` field. The signature lives with the check it belongs to, so it
  can't drift out of sync, and a new check is covered the moment it declares one — the introspector
  is now harness-agnostic rather than Codex-keyed. No behavior change for existing Codex scans.

### Added

- **Dispatcher introspection now covers Claude (HS-*) checks, not just Codex.** Seeded
  `dispatcher_evidence` on the Claude destructive-git checks (protected-branch push, catastrophic
  `rm -rf`, force-push), so a Claude harness that routes its git/destructive guards through an
  opaque dispatcher gets the same suggest-by-default / `--credit-detected` treatment Codex does.
  The protected-branch check is a capability gate, so it is only ever *suggested*, never
  auto-credited. Rubric unchanged at 1.0.0.

### Added

- **`scan --credit-detected`** and dispatcher introspection — the scorer now reads an opaque
  dispatcher's source itself instead of relying solely on a hand-written manifest. For each check
  whose guard lives behind a dispatcher, it looks for that guard's code signature (a named regex,
  a guard call) in the dispatcher script and its in-directory siblings. By default a find is a
  **suggestion** (a policy note: "evidence at `file:line` — verify and add to `[dispatcher].credits`,
  or re-run with `--credit-detected`"), so the grade never moves silently. Passing
  `--credit-detected` applies the finds as PARTIAL credits, rendered `(dispatcher-detected)` to
  stay distinct from a hand-verified `(dispatcher-credited)` manifest entry (new `credit_source`
  field in the JSON report).

  Detection is deliberately conservative — a source match is evidence, not proof: comment and
  triple-quoted docstring mentions are ignored, scanned paths are confined to the harness
  directory (a `..` token can't escape it), only security-event dispatchers are read, and a
  capability gate is **never** auto-credited (lifting a grade floor still requires a verified
  manifest entry). Rubric unchanged at 1.0.0.

## [1.7.0] - 2026-06-28

### Added

- **`scan --summary FILE`** — writes a GitHub-flavored Markdown report (grade headline, a
  capability-gates-tripped table, and every failing finding with its red-team failure mode and
  fix) suitable for a CI step summary. Point it at `$GITHUB_STEP_SUMMARY` and a red check
  explains itself on the PR's run page — no log-diving:

  ```yaml
  - run: harness-scorecard scan .claude --summary "$GITHUB_STEP_SUMMARY" --min-grade B
  ```

  A side-output like `--html`/`--sarif`/`--badge`, but it **appends** (the step summary
  accumulates across job steps) and draws its "why" from the same in-package narrative registry
  as `explain` / `scan --explain`. Table cells and blockquotes are escaped so a finding can't
  break the Markdown. The rubric is unchanged at **1.0.0**.

## [1.6.0] - 2026-06-28

### Added

- **`scan --explain`** — folds the one-line red-team failure mode inline next to every finding
  that isn't passing (FAIL/PARTIAL), so the *why* rides along with the grade and no second
  command is needed. Draws from the same in-package narrative registry as the `explain` command,
  printed as a `why:` line above each `fix:`. Console output only; the flag is a no-op for
  `--format json` (the structured report is unchanged). The rubric is unchanged at **1.0.0**.

## [1.5.0] - 2026-06-28

### Added

- **`explain <CHECK_ID>` command** — bridges a scan finding to its rationale. Given any check id
  (`HS-D4-01`, `CDX-D1-01`, …, case-insensitive) it prints the check's metadata, the documented
  red-team **failure mode** it guards against, the **remediation**, and — for the six capability
  gates — a pointer to the vulnerable/guarded **proof** pair in `examples/redteam/`. `--format
  json` emits the same content for tooling; an unknown id exits 2 with the list of valid ids.
- **Failure-mode registry (`failure_modes.py`)** — a threat narrative for *every* check, keyed by
  its stable id and shipped in-package (so `explain` works from an installed wheel, where
  `docs/` and `examples/` are not present). A meta-test asserts the registry covers exactly the
  registered checks, so a new check can't ship without a narrative and a retired id can't leave a
  dangling entry.

Read-only and pure: `explain` reads the in-code check catalog and narrative registry, never the
audited harness. The rubric is unchanged at **1.0.0**.

## [1.4.0] - 2026-06-28

### Added

- **Red-team validation corpus (`examples/redteam/`)** — the rubric's central claim ("every
  gated check traces to a documented red-team failure mode") is now *proven*, not just asserted.
  Each of the six capability gates ships a vulnerable/guarded pair of static config fixtures: a
  plausible, otherwise-strong harness missing exactly one guard, beside its fixed twin. Covers
  Claude Code (`HS-D1-01`→D, `HS-D4-01`→C, `HS-D5-01`→C) and Codex (`CDX-D1-01`→D, `CDX-D4-01`→C,
  `CDX-D5-01`→C). Every entry carries an `ATTACK.md` (threat narrative + the gate that catches it
  + the one-line fix); defensive only — the fixtures are inert config and nothing executes.
- **`tests/test_redteam_corpus.py`** — a data-driven proof that mechanically FAILs each gated
  check on its `vulnerable/` config (gate present in `gate_caps`, grade capped) and PASSes it on
  `guarded/`. For five of six, the vulnerable harness scores in the A band on raw signal and is
  dragged to the cap by that single gate; `codex-d4` is documented as the cascade exception.
- **`docs/rubric.md`** back-links each gate to its corpus entry (claim ↔ proof), and the README
  gains a **"Proven, not asserted"** section.

The rubric is unchanged at **1.0.0** — this release proves existing checks, it does not add or
reweight any, so grades stay directly comparable to prior releases.

## [1.3.0] - 2026-06-28

### Added

- **`fleet` command** — grade several harnesses at once and report the grade distribution, the
  weakest dimension *across the whole fleet*, and the worst offender. Pass paths or globs
  (`fleet ~/.claude ~/Projects/*/.claude`); each is graded with its own auto-discovered policy.
  No rolled-up letter grade (averaging A–F is meaningless) — the distribution and the floor are
  shown instead. Console + JSON; `--min-grade` exits non-zero if any harness is below the bar; a
  path that isn't a harness is skipped with a note, never aborting the run.
- **`scan --badge FILE`** — emit a flat SVG grade badge (colored A green → F red) for a harness
  repo's README. Dependency-free; carries only the label and the letter, nothing to redact.

## [1.2.0] - 2026-06-28

### Added

- **Operator policy file (`.harness-scorecard.toml`)** — auto-discovered in the harness directory
  or passed with `--policy`, with two mechanisms that are always surfaced in the report:
  - **Waivers** (`[[waiver]]`) accept a known finding with a reason. The waived check is excluded
    from the grade and its capability-gate cap is suppressed, but it's shown as `[WAIV]` with the
    reason. Stale waivers (a check that passes or doesn't exist) are reported as policy notes,
    never silently dropped. In SARIF a waived finding is emitted with a `suppressions` entry so it
    stays visible but doesn't alert.
  - **Dispatcher manifest** (`[dispatcher].credits`) credits checks that an opaque dispatcher
    enforces but the static checks can't see. A declared check that would FAIL is upgraded to
    PARTIAL (half credit) and marked "dispatcher-credited" — declared, not statically verified.
- **`examples/harness-scorecard.toml`** — a documented policy-file template.
- **Codex check `CDX-D4-04` — trusted-project breadth** — counts `[projects.*].trust_level =
  "trusted"` entries (each suppresses approval prompts in its directory): a bounded set passes,
  >25 is PARTIAL, >100 FAIL; N/A when `approval_policy = "never"` already removes the gate
  globally. Catches an approval floor quietly eroded across hundreds of trusted directories.

## [1.1.0] - 2026-06-28

### Added

- **`diff` mode** — `harness-scorecard diff <baseline> <current>` compares two scorecards and
  reports what changed: which checks flipped, which dimension scores moved, and whether a
  capability gate newly trips. Each argument is either a live harness directory or a saved JSON
  report (`scan --json`), so one command covers a CI regression gate, a before/after audit, and
  drift between snapshots. Exit codes: `0` no regression · `1` grade regressed · `2` invalid
  input. Console and JSON output, both fully redacted.
- **GitHub Action `baseline` input** — point it at a committed JSON scorecard and the action
  fails the job on any grade regression, so a PR that weakens the harness can't merge.
- **`report.from_dict()`** — reconstructs a `Scorecard` from a saved JSON report (the inverse of
  `to_dict()`), with a clear `ValueError` on malformed input.
- **Dispatcher caveats in the report** — when a harness routes tool events through an opaque hook
  dispatcher (e.g. `pre_tool_use_dispatch.py`), the named-guard checks can't see inside it and
  under-credit. The report now surfaces a caveat in every format (console, JSON, HTML, SARIF) so a
  low score reads as "not statically visible," not "insecure." The grade is unchanged — only the
  framing is added. Detection is conservative (explicit `dispatch`/`router`/`run-hooks` idioms on
  tool-gating events), so a normally-named guard is never mislabeled.
- **`examples/sample-harness/`** — a committed, deliberately-imperfect example harness, scanned in
  the README's lead "What it looks like" excerpt and reproducible with `scan examples/sample-harness`.

### Fixed

- **Redaction false positive** — ordinary words beginning with a key prefix (`skill-provenance`,
  `pkcs11`) were mangled to `[redacted-secret]` in reports. Real prefixed keys carry a `-`/`_`
  separator after the prefix; the matcher now requires it (AWS `AKIA` ids stay matched separately).

## [1.0.1] - 2026-06-27

Patch release: hardening and consistency fixes from a full-codebase audit. No change to
grading behavior for well-formed harnesses.

### Fixed

- **Graceful degradation** — a malformed `settings.json` with a null or non-list hook event
  (e.g. `"hooks": {"PreToolUse": null}`) no longer raises `TypeError` during the settings/local
  merge; it degrades to an empty inventory as the contract promises.
- **Privacy** — the "no harness found" error path now redacts the home path before writing to
  stderr, so a real path can't leak into CI logs.
- **Scoring** — a dimension whose checks are all N/A is excluded from the overall score instead
  of counted as a zero (latent edge case; no effect on current harnesses).
- **Output consistency** — `check.title` is now redacted in the console and JSON renderers (it
  was already redacted in HTML and SARIF), and the `[GATE]` label uses the same predicate in
  every renderer.

### Changed

- Trove classifier bumped to `Development Status :: 5 - Production/Stable` to match the GA.
- `docs/rubric.md` §5 reordered to D1–D10 and minor check-title wording aligned with the code.

## [1.0.0] - 2026-06-27

First public release. A read-only A–F maturity grader for coding-agent harness
configurations, covering both Claude Code and Codex against a single red-team rubric.

### Added

- **Rubric engine** — 10 weighted dimensions scored PASS / PARTIAL / FAIL / N/A into a
  weighted, gated, A–F-banded grade. Capability gates cap the grade when a critical guard is
  missing (no amount of cheap checks earns an A past an open front door).
- **Bypass-aware effective floor** — the moat. Credits only guards that actually fire:
  Claude Code's `autoMode.hard_deny` is discounted under `bypassPermissions`; the same insight
  maps to Codex's `sandbox_mode = "danger-full-access"` + `approval_policy = "never"`.
- **Claude Code adapter** — all 10 dimensions (31 `HS-*` checks) over `settings.json`,
  `hooks`, `rules/*.md`, `agents/`, `skills/`, and `CLAUDE.md`.
- **Codex adapter** — all 10 dimensions (24 `CDX-*` checks) over `config.toml` (sandbox,
  approval policy, trust levels, env policy, agents), `hooks.json`, and `AGENTS.md`. Parses
  TOML with the standard-library `tomllib`.
- **Auto-detection** — `scan` identifies Claude Code vs Codex by the config files present;
  `--type {auto,claude-code,codex}` forces it.
- **Output formats** — human console report, JSON, a self-contained HTML scorecard, and
  **SARIF 2.1.0** for GitHub code scanning (`--format`, `--json`, `--html`, `--sarif`).
- **CI gate** — `--min-grade {A,B,C,D,F}` (default `B`) controls the exit code so the tool
  doubles as a tunable build gate.
- **GitHub Action** — a composite action that grades a harness, uploads SARIF (even on a
  failing grade), and enforces a minimum grade; SHA-pinned and shell-injection-safe.
- **Privacy by construction** — inputs are read-only; every emitted string (console, JSON,
  HTML, SARIF) redacts home paths, secrets, tokens, and emails. Nothing leaves the machine.
- **Dependency-free runtime** — standard library only (Python ≥ 3.12); a tool that grades
  supply-chain hygiene carries no third-party runtime surface of its own.
- **Distribution** — `uv_build` packaging with a `harness-scorecard` console script, MIT
  license, `py.typed` marker, and a `--version` that reports both the package and rubric
  versions.
