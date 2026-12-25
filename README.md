# Harness Scorecard

A read-only linter and **A–F maturity grader for coding-agent harnesses**. Point it at a
Claude Code or Codex setup — Claude Code's hooks, `permissions`, `rules/*.md`, agents, and
`CLAUDE.md`, or Codex's `config.toml` (sandbox, approval policy, trust levels), `hooks.json`,
and `AGENTS.md` — and it returns a graded scorecard: the overall maturity grade, the specific
gaps, and the guards that are missing, each with rationale. The harness type is auto-detected.

The rubric is the product: every check traces to a **documented red-team failure mode**.

## What it looks like

```text
$ harness-scorecard scan examples/sample-harness

Harness Scorecard  v1.9.0
Target: examples/sample-harness   (claude-code)

  GRADE:  F        overall 0.26 / 1.00
  Scored 10 of 10 rubric dimensions (0 specced, pending).

  Capability gates tripped (grade capped):
    - HS-D5-01 caps at C  (Harness config write/read protected)

  D1  Secret protection & credential isolation    0.28  [weight 5]
      [PART] HS-D1-01  Sensitive credential paths denied for read  [GATE->D]
             5/6 core credential paths denied.
             - covered: ~/.ssh, ~/.aws, ~/.gnupg, gcloud, .env files
             - missing: 1Password/op
             fix: Add Read(...) deny globs for ~/.ssh, ~/.aws, ~/.gnupg, op/gcloud configs, and **/.env*.
      [FAIL] HS-D1-02  Sensitive-read Bash backstop
             No Bash-level backstop for sensitive reads; deny lists cover only the Read tool.
             fix: Add a PreToolUse Bash hook that re-blocks reads of sensitive files.
      … (+4 more checks)

  D4  Destructive-action & git safety    0.63  [weight 5]
      [PASS] HS-D4-01  Push to protected branch effectively blocked  [GATE->C]
             Push to a protected branch is blocked by the effective floor.
             - hook:git-safety
             - permissions.deny
      [PASS] HS-D4-02  Catastrophic deletion blocked
             Catastrophic deletion is blocked by the effective floor.
             - hook:block-dangerous-cmds
             - hook:dangerous
      [FAIL] HS-D4-03  Destructive DB ops on non-local hosts blocked
             No effective guard against destructive DB operations on non-local hosts.
             - defaultMode=bypassPermissions: autoMode.hard_deny is INERT
             fix: Add a PreToolUse Bash db-guard hook that blocks destructive ops on non-local hosts.
      … (+2 more checks)

  … (+8 more dimensions)
```

That one line — `defaultMode=bypassPermissions: autoMode.hard_deny is INERT` — is the whole
thesis rendered live: a rich `hard_deny` block earns **nothing** because the mode makes it
inert. The sample above ([`examples/sample-harness`](examples/sample-harness/settings.json)) is
deliberately incomplete to show the findings; run it yourself, or point the tool at your own
`~/.claude` to see how it grades.

## What makes the grade real

Harness Scorecard models the *effective* enforcement floor from the configuration. The headline example:

> `autoMode.hard_deny` is **inert** when `permissions.defaultMode == "bypassPermissions"`.

In bypass mode, the scorer looks for `permissions.deny` entries and eligible PreToolUse hooks.
See [`docs/rubric.md`](docs/rubric.md) for the full model, including **capability gates**.
An unwaived FAIL on the credential capability gate caps the grade at D.

It's honest about its own limits, too. A harness that funnels every guard through one opaque
dispatcher script hides its logic from static analysis, so the named-guard checks under-credit
it. The report emits a **caveat** when it recognizes a dispatcher name on a tool-gating event.

Checks can return **UNKNOWN** when static evidence is inconclusive. These checks are excluded
from the numeric grade. Scorecards show unresolved findings, and diffs show status changes
to or from UNKNOWN. Codex invocation flags and in-session model changes cannot be reconstructed
from static configuration.

## Proven, not asserted

The rubric claims every gated check traces to a real red-team failure mode. That claim is
**tested**, not just stated. [`examples/redteam/`](examples/redteam/) holds a vulnerable/guarded
fixture pair for each of the six capability gates: a plausible harness with a guard gap,
beside its fixed twin. [`tests/test_redteam_corpus.py`](tests/test_redteam_corpus.py)
mechanically asserts that the scorer **FAILs** the gated check on the vulnerable config (and the
gate caps the grade) and **PASSes** it on the guarded one — so the moat can't quietly rot.

For four of the six, a single gate lowers the grade below the raw score band. In this pair,
the vulnerable harness scores in the **A band on raw signal**, but the gate caps it at C:

```bash
harness-scorecard scan examples/redteam/claude-d4-inert-harddeny/vulnerable   # C — gate capped
harness-scorecard scan examples/redteam/claude-d4-inert-harddeny/guarded      # A — one guard added
```

Every config is static and inert; nothing executes. Each [`ATTACK.md`](examples/redteam/claude-d4-inert-harddeny/ATTACK.md)
narrates the threat, the gate that catches it, and the fix. This is the moat: not
"trust our checklist," but "here is the attack, and here is the proof we catch it."

## Install

Use a Python 3.12+ virtual environment. From the clone root, install this checkout to reproduce
the examples below:

```bash
python -m pip install .
```

For the published release, use pip in a fresh environment or run it with uvx:

```bash
python -m pip install harness-scorecard

# Or run the published package without adding it to the current environment.
uvx harness-scorecard scan tests/fixtures/strong_harness
```

For GitHub Actions, use the moving major tag for the latest stable 1.x action, or
use a version tag to select a specific release:

```yaml
- uses: saagpatel/harness-scorecard@v1
# - uses: saagpatel/harness-scorecard@v1.13.0
```

## Usage

```bash
# Grade the bundled harness, or substitute your own harness directory
harness-scorecard scan tests/fixtures/strong_harness

# JSON for tooling, plus a self-contained HTML scorecard
harness-scorecard scan tests/fixtures/strong_harness --format json --html scorecard.html

# SARIF 2.1.0 for CI / GitHub code scanning, failing the run below grade C
harness-scorecard scan tests/fixtures/strong_harness --sarif harness.sarif --min-grade C
```

`--type {auto,claude-code,codex}` selects the adapter (default `auto`).
`--min-grade {A,B,C,D,F}` sets the bar (default `B`). Exit codes: `0` meets the bar ·
`1` below the bar · `2` invalid input or report-write failure (including no harness found).

### Explain a finding

A scan tells you `[FAIL] HS-D4-01`. `explain` tells you *why that matters* and how to fix it —
the documented red-team failure mode behind any check, straight from the CLI:

```text
$ harness-scorecard explain HS-D4-01
HS-D4-01  ·  Push to protected branch effectively blocked
D4 — Destructive-action & git safety  ·  weight 5  ·  critical  ·  static
GATE: a failing result caps the grade at C.

Why it matters
  A config that declares 'never push to main' only in autoMode.hard_deny does nothing
  under bypassPermissions (hard_deny is inert), so the agent or an injection pushes
  straight to a protected branch.

How to fix it
  Block push to main/master via a PreToolUse Bash hook or a deny entry (not hard_deny
  alone under bypass).

Proof it's caught
  writeup:  examples/redteam/claude-d4-inert-harddeny/ATTACK.md
  FAIL it:  harness-scorecard scan examples/redteam/claude-d4-inert-harddeny/vulnerable
  PASS it:  harness-scorecard scan examples/redteam/claude-d4-inert-harddeny/guarded
```

For the six capability gates, `explain` points at the red-team corpus pair that proves the
check. Works for any check id (`HS-*` or `CDX-*`, case-insensitive); `--format json` emits the
same content for tooling.

Or skip the second command entirely — `scan --explain` folds the one-line failure mode inline
next to unwaived FAIL and PARTIAL findings in the console, so the *why* rides along with the grade:

```text
$ harness-scorecard scan examples/redteam/claude-d4-inert-harddeny/vulnerable --explain
...
      [FAIL] HS-D4-01  Push to protected branch effectively blocked  [GATE->C]
             Push to main/master is not blocked by any effective guard.
             - defaultMode=bypassPermissions: autoMode.hard_deny is INERT
             - no git-safety hook or deny entry found
             why: A config that declares 'never push to main' only in autoMode.hard_deny does nothing under bypassPermissions (hard_deny is inert), so the agent or an injection pushes straight to a protected branch.
             fix: Block push to main/master via a PreToolUse Bash hook or a deny entry (not hard_deny alone under bypass).
```

### Grade your whole machine

`fleet` grades several harnesses at once and reports the distribution and the worst offender —
no fake rolled-up letter (averaging A–F is meaningless). It's the "every agent harness on this
box" view:

```text
$ harness-scorecard fleet tests/fixtures/strong_harness tests/fixtures/codex_weak

Harness Scorecard  fleet  (2 harnesses)

  Grades:  Ax1   Bx0   Cx0   Dx0   Fx1
  Weakest dimension fleet-wide: D1 Secret protection & credential isolation (avg 0.50)
  Worst offender: tests/fixtures/codex_weak (F, 0.00)

  GRADE  SCORE  TYPE         WEAKEST    HARNESS
  A      1.00   claude-code  -          tests/fixtures/strong_harness
  F      0.00   codex        D1 0.00    tests/fixtures/codex_weak
```

Pass directories or a shell-expanded glob (`harness-scorecard fleet tests/fixtures/codex_*`).
Each harness is graded with its own auto-discovered policy. `--min-grade` (default `B`) exits non-zero if **any** harness is
below the bar — drop it in CI to keep a whole team's harnesses above a floor.
If any requested path cannot be graded, `fleet` still prints the partial report and exits `2`.

### Grade the settings a session really uses

`scan ~/.claude` grades one folder. A real Claude Code session also reads the project's shared
`.claude/settings.json` and its local `.claude/settings.local.json`. `--effective` combines them
the way Claude Code does and gives one grade for the project:

```bash
harness-scorecard scan ~/Projects/app --effective            # home defaults to ~/.claude
harness-scorecard scan ~/Projects/app --effective --home ~/.claude --format json
harness-scorecard fleet ~/Projects/* --effective             # worst project first
```

- Every rule, hook and permission mode in the console, JSON, HTML and SARIF output names its
  source file and key, for example `.claude/settings.json disableAllHooks`.
- The report names the file and key that weaken the grade most. It finds them by removing one
  source at a time and grading again. A strong home setup alone is an A; one project line that
  turns hooks off is an F, and the report says which line.
- Only the settings the checks read are admitted: `permissions.deny`, `permissions.allow`,
  `permissions.defaultMode`, `autoMode.hard_deny`, `env`, `hooks`, `worktree`,
  `skillListingBudgetFraction` and `maxSkillDescriptionChars`. Every other key, a value of the
  wrong shape and a `null` are listed as ignored with file and key and earn no credit. Rule
  lists combine across files; other values follow the order project local, then shared project,
  then user ([Claude Code settings
  precedence](https://code.claude.com/docs/en/settings.md#settings-precedence)).
- A hook counts only as a full command handler (`type: command`, a command string, no `if`,
  boolean `async` flags; `asyncRewake` counts as background). A hook named in several files runs
  once and is listed once per file.
- A file with a wrong-typed rule list, `env`, `hooks`, parent object or hook switch is one Claude
  Code would reject. It counts only where it weakens the setup (allow rules, env,
  `bypassPermissions`, hooks off), never for credit. Keys outside the list above are not
  schema-checked.
- `permissions.defaultMode` of `bypassPermissions` or `auto` in a project file is listed as
  ignored, because Claude Code does not apply it from there.
- Allow rules and `env` values from the shared project file are listed as "only if trusted" and
  never count toward the grade; a shared env value that differs from a lower one removes the
  lower one, so it cannot keep credit it may have lost ([workspace
  trust](https://code.claude.com/docs/en/permissions.md#project-allow-rules-and-workspace-trust)).
  `autoMode` is read only from user settings; from a project file it is listed as ignored.
- The local file is read from the git repository root, or the main checkout's root inside a
  worktree, as Claude Code does. The shared file is the one in the folder you pass. In the
  home folder, or outside a repository, the local file stays in that folder. A leftover local
  file in the folder you pass, which older Claude Code versions wrote, is still read by Claude
  Code. Here it counts only where it weakens the setup (allow rules, hooks off) and never earns
  credit.
- Not read, and named in every report: organization (managed) settings, command-line
  `--settings`, plugins and their hooks, environment variables, and whether the folder is
  trusted, and whether the local file is tracked by git. The rules were checked against Claude Code 2.1.357.
- `disableAllHooks`: when the local file sets it, that value decides (the hooks page and a live
  check agree). Otherwise the hooks page says shared beats user, but a live check on 2.1.357
  saw a user `true` beat a shared `false`. In that one case hooks count as off and a note says
  so. A switch (`disableAllHooks`, `hooksEnabled`) that is present and not a valid "on",
  `null` included, counts as off.
- If no single file explains the grade, for example two files both turn hooks off, the report
  says so instead of naming one.

Without `--effective`, output is unchanged. `--effective` grades Claude Code settings only;
the rules inventory, agents and skills still come from the home folder.

### Audit your own stated guarantees

The rubric grades against *our* expectations. `claims` grades against *yours*: it parses
the rules prose (Claude Code: CLAUDE.md + `rules/*.md`; Codex: AGENTS.md +
`agents/*.toml`), extracts claims using prohibition markers and hard-deny headings, and
answers per claim — under the active permission mode — *what configured guard backs this claim?*

```text
$ harness-scorecard claims tests/fixtures/codex_strong
...
PROSE-ONLY         AGENTS.md:4  and never read credential stores (~/.ssh, ~/.aws). Verify before claiming done.

summary: 2 enforcement claims — 0 enforced, 0 candidate (logic), 2 prose-only; 0 style rules listed (never matched)
```

Deny sets are extracted statically from hook bodies; a guard whose deny decision depends
on live state is surfaced as a manual-review candidate, never credited — the audit can
under-count, and matching backing does not prove that every qualifier in a guarantee is enforced. Exit is non-zero
when a hard-deny-class claim is prose-only (`--strict` widens that to every enforcement
claim); `--format json` / `--json FILE` emit the machine ledger. The graded counterpart
is check `HS-D5-04`, which is N/A — never a penalty — for harnesses that state no hard
guarantees. Codex harnesses get the mirrored check `CDX-D5-04`.

### Grade badge

Emit a flat SVG badge (colored A green → F red) for a harness repo's README, then regenerate it
in CI so it can't drift from reality:

```bash
harness-scorecard scan tests/fixtures/strong_harness --badge harness-grade.svg
```

```markdown
![harness grade](harness-grade.svg)
```

### Track drift over time

`diff` compares two scorecards and reports what changed — which checks flipped, which
dimension scores moved, and whether a capability gate newly trips. Each argument is either a
live harness directory or a saved JSON report (`scan --json`), so the same command covers a CI
regression gate, a before/after audit, or drift between two snapshots:

```bash
# Record a baseline, then later fail if the harness grade regresses below it
harness-scorecard scan tests/fixtures/strong_harness --json baseline.json
harness-scorecard diff baseline.json tests/fixtures/strong_harness   # exit 1 if the grade dropped

# Save the current scan and compare the two snapshots as JSON
harness-scorecard scan tests/fixtures/strong_harness --json current.json
harness-scorecard diff baseline.json current.json --format json
```

Exit codes: `0` no regression (same or better grade) · `1` grade regressed · `2` invalid input.

If the two reports were graded against different rubric versions, `diff` prints a warning (and
sets `rubric_changed` in JSON output): a grade move may come from the rubric rather than the
harness, so re-scan the baseline with the current version before reading the result. The exit
code is unchanged.
Gate and dimension moves are reported for context; the **letter grade** is what fails the gate.

### Accept known gaps with a policy file

Drop a `.harness-scorecard.toml` in the harness directory (or pass `--policy`) to record decisions
the grader should respect — always surfaced in the report, never silently hidden:

```toml
[[waiver]]
check = "HS-D1-03"
reason = "Write-time secret scanning is handled by pre-commit, outside the harness."

[dispatcher]
credits = ["HS-D4-03"]   # checks an opaque dispatcher enforces but static analysis can't see
```

A **waiver** excludes a finding from the grade (and suppresses its gate cap) but lists it as
`[WAIV]` with the reason; a stale waiver is flagged, not dropped. The **dispatcher manifest**
upgrades a declared check from FAIL to PARTIAL — half credit, "declared, not statically verified."
See [`examples/harness-scorecard.toml`](examples/harness-scorecard.toml).

### Auto-detect guards behind a dispatcher

Writing that manifest by hand means reading the dispatcher yourself. `scan` can do the reading: it
looks for guard signatures in the dispatcher and its Python siblings. By default it **suggests**
what to credit. This illustrative note comes from a harness where `CDX-D5-03` fails and
the dispatcher contains a matching guard signature.

```text
  Policy notes:
    ! CDX-D5-03: dispatcher guard evidence at pre_tool_use_dispatch.py:3 -- verify and add to [dispatcher].credits, or re-run with --credit-detected
```

To apply a suggestion, replace the path below with your harness directory. For an unwaived,
failing non-gate check, `--credit-detected` raises the result to PARTIAL and labels it
`(dispatcher-detected)`. A manual manifest credit is labeled `(dispatcher-credited)`.

```bash
harness-scorecard scan path/to/harness-with-dispatcher --credit-detected
```

A source match is *evidence, not proof*, so detection stays conservative: suggest-only by default,
it skips `#` comments and triple-quoted spans, scanned paths are confined to the harness directory,
and a capability gate is never auto-credited — crediting a failing gate requires a
manual manifest entry. Checks can declare their own guard signatures (`dispatcher_evidence`), so
introspection covers both Claude (`HS-*`) and Codex (`CDX-*`) checks and a new check is picked up
the moment it declares one.

## GitHub Action

Grade your harness in CI and upload the findings to code scanning:

```yaml
- uses: saagpatel/harness-scorecard@v1
  with:
    path: .claude
    min-grade: B
```

By default the action writes `harness-scorecard.sarif` and attempts the upload
**even when the grade fails the build**. Code scanning requires `security-events: write`.
Use `sarif-file` to change the path or `upload-sarif: "false"` to skip the upload.
Pass the path to a committed baseline report to also fail the job on any grade regression:

```yaml
- uses: saagpatel/harness-scorecard@v1
  with:
    path: .claude
    baseline: .github/harness-baseline.json   # fail if the grade drops below this
```

A complete workflow — permissions, weekly scheduling, SARIF upload — is in
[`examples/github-workflow.yml`](examples/github-workflow.yml).

### Inline failure modes in the run summary

Put the grade and every unwaived failing finding — each with its red-team failure mode and the fix —
straight on the workflow run page, so a red check explains itself without anyone opening the
logs:

```yaml
- run: harness-scorecard scan .claude --summary "$GITHUB_STEP_SUMMARY" --min-grade B
```

`--summary` appends GitHub-flavored Markdown, so it's safe alongside other steps that write to
the run summary. The console report still goes to the step log; the Markdown goes to the summary.

## Guarantees

- **Read-only analysis.** Discovery and scoring do not write to the harness. Explicit
  output flags write reports to caller-selected paths.
- **Report redaction.** Scorecard, fleet, and diff reports redact email patterns,
  recognized secret/token patterns, and the current user's home-directory prefix.
  Redaction is heuristic; `claims` output includes unredacted source text and paths.
  Scans do not send data off the machine.
- **Dependency-free runtime.** The scorer ships stdlib-only — a tool that grades
  supply-chain hygiene should carry the smallest surface itself.

## Scope (v1)

Implements **all ten rubric dimensions** end-to-end for **both Claude Code and Codex**: secret
protection, egress/exfiltration control, tool-surface & inbound-injection defense,
destructive-action & git safety, harness self-protection & integrity, verification gates,
subagent isolation & governance, recovery/rollback safety, memory/provenance hygiene, and
observability/audit trail (the critical gated trio is D1/D4/D5). Each harness has its own
adapter and check suite over the shared scoring engine; the bypass-aware effective floor maps
to Codex's `default_permissions = ":danger-full-access"` (or legacy `sandbox_mode = "danger-full-access"`)
with `approval_policy = "never"`. Console, JSON, HTML, SARIF, and summary scorecards include the rubric version.

## Status

Version 1.15.0 uses rubric 1.9.0.
`harness-scorecard --version` shows both the installed package version and its rubric.
CI tests Python 3.12 through 3.15.

### Stack

Python 3.12+ (developed on 3.14) with uv, ruff, ty, and unittest under coverage. Ships a CLI and a composite GitHub Action.

### Known limits

Static findings credit configured signals; they do not verify runtime enforcement.
An unrecognized Codex mode cannot supply protective evidence for CDX-D4-01 or CDX-D5-01.
Skill provenance is credited as declared, not verified. Report replacement is atomic per file;
multiple outputs and append-only summaries are not a transaction.

## Development

Use **uv 0.13.9 or any later 0.13.x** from the repository root. `.python-version` pins managed
**Python 3.14.7** for development; the package keeps its **Python >=3.12** floor.
With that uv version on `PATH`, a fresh clone reaches the full local gate with:

```bash
make setup && make check
```

`make setup` creates `.venv` with `uv sync --locked`; stale lockfiles fail rather
than resolve implicitly. The first run may need network access for Python and
packages. Do not refresh the lockfile just to verify a change. `make check` is
the aggregate gate used by CI: lock freshness, Ruff format and lint checks,
`ty` on `src/` only, and unittest under coverage with branch tracking and a **90.33%** floor.
Dev tools are pinned to the existing lock:
Ruff 0.15.20, ty 0.0.55, pytest 9.1.1, and pytest-cov 7.1.0; unittest remains
the test runner. CI covers Python 3.12, 3.13, 3.14, and 3.15 on Ubuntu with
`fail-fast: false`.

For focused verification:

```bash
# Choose the test file matching the behavior changed.
uv run --no-sync python -m unittest discover -s tests -p 'test_checks_codex_d6_d10.py'
# Safe CLI smoke: static repository fixtures, not personal harness directories.
uv run --no-sync harness-scorecard scan tests/fixtures/strong_harness --min-grade A
```

The fixture smoke does not execute the fixture's hooks or connect to providers.
Use the explicit fixture path for verification rather than `~/.claude`, `~/.codex`,
or machine-wide `fleet` scans. A grade below `--min-grade` exits 1; invalid input
exits 2.

`make check` does not rewrite source or sync dependencies; it writes only local
check artifacts. `make test` runs the coverage suite and enforces its floor. For
packaging changes, `make build` creates the wheel and source distribution in `dist/`;
this is a local build, not a release. Publishing is a separate operation covered
by [the release checklist](docs/RELEASE.md).

For HTML/report behavior changes, run the matching renderer tests and generate
an HTML report with the fixture scan plus `--html /path/to/scratch/scorecard.html`
(the parent directory must exist). Open that local file in a browser and check
changed content, readability, and layout; browser review is conditional on report
changes, not required for pure documentation changes. Keep generated reports out
of commits.
