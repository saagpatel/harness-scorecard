"""Command-line entry point: ``harness-scorecard scan <path>``.

Exit codes mirror a linter contract: 0 = grade meets ``--min-grade`` (default B),
1 = grade below the bar, 2 = invalid input or report-write failure.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from contextlib import suppress
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import TYPE_CHECKING

from harness_scorecard.badge import render_badge
from harness_scorecard.claims import audit_claims, render_claims_console, render_claims_json
from harness_scorecard.diff import diff_scorecards, render_diff_console, render_diff_json
from harness_scorecard.discovery import HarnessConfig
from harness_scorecard.discovery_codex import CodexConfig
from harness_scorecard.dispatch import HARNESS_TYPES, select_adapter
from harness_scorecard.effective_render import clean
from harness_scorecard.effective_report import grade_effective
from harness_scorecard.explain import (
    all_check_ids,
    find_check,
    render_explain_console,
    render_explain_json,
)
from harness_scorecard.fleet import (
    FleetError,
    FleetReport,
    rank_worst_first,
    render_fleet_console,
    render_fleet_json,
)
from harness_scorecard.htmlreport import render_html
from harness_scorecard.introspect import detect_evidence
from harness_scorecard.models import RUBRIC_VERSION, Grade, grade_rank
from harness_scorecard.policy import EMPTY_POLICY, POLICY_FILENAME, find_policy, load_policy
from harness_scorecard.redaction import redact_text
from harness_scorecard.report import from_dict, render_console, render_json
from harness_scorecard.sarif import render_sarif
from harness_scorecard.scoring import score_harness
from harness_scorecard.summary import render_github_summary

if TYPE_CHECKING:
    from harness_scorecard.models import Scorecard
    from harness_scorecard.policy import Policy


def _version_string() -> str:
    """Report the installed package version alongside the rubric version they grade against."""
    try:
        package = version("harness-scorecard")
    except PackageNotFoundError:  # running from a source tree without an install
        package = "0+source"
    return f"harness-scorecard {package} (rubric {RUBRIC_VERSION})"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="harness-scorecard",
        description="Grade a coding-agent harness configuration against the red-team rubric.",
    )
    parser.add_argument("--version", action="version", version=_version_string())
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan and grade a harness directory.")
    scan.add_argument("path", help="Path to the harness directory (e.g. ~/.claude or ~/.codex).")
    scan.add_argument(
        "--type",
        dest="harness_type",
        choices=list(HARNESS_TYPES),
        default="auto",
        help="Harness type (default: auto-detect Claude Code vs Codex).",
    )
    scan.add_argument(
        "--format",
        choices=["console", "json"],
        default="console",
        help="Output format for stdout (default: console).",
    )
    scan.add_argument(
        "--json",
        dest="json_out",
        metavar="FILE",
        help="Also write a JSON report to FILE.",
    )
    scan.add_argument(
        "--html",
        dest="html_out",
        metavar="FILE",
        help="Also write a self-contained HTML scorecard to FILE.",
    )
    scan.add_argument(
        "--sarif",
        dest="sarif_out",
        metavar="FILE",
        help="Also write a SARIF 2.1.0 report to FILE (for CI / code scanning).",
    )
    scan.add_argument(
        "--badge",
        dest="badge_out",
        metavar="FILE",
        help="Also write a flat SVG grade badge to FILE (for a repo README). Refused with "
        "--effective, since a badge cannot say the grade is an effective one.",
    )
    scan.add_argument(
        "--summary",
        dest="summary_out",
        metavar="FILE",
        help="Also write a GitHub-flavored Markdown summary to FILE "
        '(e.g. "$GITHUB_STEP_SUMMARY" in CI).',
    )
    scan.add_argument(
        "--explain",
        action="store_true",
        help="Annotate each non-passing finding with its red-team failure mode "
        "(console output only).",
    )
    scan.add_argument(
        "--min-grade",
        choices=[grade.value for grade in Grade],
        default=Grade.B.value,
        help="Exit non-zero when the harness grades below this band (default: B).",
    )
    scan.add_argument(
        "--policy",
        dest="policy_path",
        metavar="FILE",
        help="Policy file (waivers + dispatcher manifest). Default: auto-discover "
        f"{POLICY_FILENAME} in the harness directory.",
    )
    scan.add_argument(
        "--credit-detected",
        dest="credit_detected",
        action="store_true",
        help="Credit checks whose guard is auto-detected in an opaque dispatcher's source "
        "(by default such evidence only surfaces as a suggestion). Lower-trust than a "
        "hand-verified [dispatcher].credits entry.",
    )

    scan.add_argument(
        "--effective",
        action="store_true",
        help="Treat PATH as one project folder (a repository root, or a folder outside any "
        "repository) and grade your home setup after this project's overrides. The report names "
        "each applied change with file and key, what was not counted, and the change that "
        "weakens the grade most.",
    )
    scan.add_argument(
        "--home",
        metavar="DIR",
        help="With --effective: the Claude home folder holding the user settings "
        "(default: ~/.claude).",
    )

    diff = sub.add_parser(
        "diff",
        help="Compare two scorecards (harness dirs or saved JSON reports) and report the delta.",
    )
    diff.add_argument("baseline", help="Baseline: a harness directory or a saved JSON report.")
    diff.add_argument("current", help="Current: a harness directory or a saved JSON report.")
    diff.add_argument(
        "--type",
        dest="harness_type",
        choices=list(HARNESS_TYPES),
        default="auto",
        help="Harness type for any directory argument (default: auto-detect).",
    )
    diff.add_argument(
        "--format",
        choices=["console", "json"],
        default="console",
        help="Output format for stdout (default: console).",
    )

    fleet = sub.add_parser(
        "fleet",
        help="Grade several harnesses at once and report the distribution + worst offender.",
    )
    fleet.add_argument(
        "paths",
        nargs="+",
        help="Harness directories to grade (globs welcome, e.g. ~/.claude ~/Projects/*/.claude); "
        "with --effective, project folders such as ~/Projects/*/.",
    )
    fleet.add_argument(
        "--type",
        dest="harness_type",
        choices=list(HARNESS_TYPES),
        default="auto",
        help="Harness type for every path (default: auto-detect per path).",
    )
    fleet.add_argument(
        "--format",
        choices=["console", "json"],
        default="console",
        help="Output format for stdout (default: console).",
    )
    fleet.add_argument(
        "--effective",
        action="store_true",
        help="Treat each path as one project folder and grade your home setup after its "
        "overrides. Ranks worst first and names the file and key that weaken each project most. "
        "A folder the loader refuses is listed with its reason, not graded.",
    )
    fleet.add_argument(
        "--home",
        metavar="DIR",
        help="With --effective: the Claude home folder holding the user settings "
        "(default: ~/.claude).",
    )
    fleet.add_argument(
        "--min-grade",
        choices=[grade.value for grade in Grade],
        default=Grade.B.value,
        help="Exit non-zero if any graded harness is below this band (default: B).",
    )

    claims = sub.add_parser(
        "claims",
        help="Audit the rules prose: which stated guarantees are actually enforced "
        "under the active permission mode.",
    )
    claims.add_argument("path", help="Path to a harness directory (e.g. ~/.claude or ~/.codex).")
    claims.add_argument(
        "--type",
        dest="harness_type",
        choices=list(HARNESS_TYPES),
        default="auto",
        help="Harness type (default: auto-detect Claude Code vs Codex).",
    )
    claims.add_argument(
        "--format",
        choices=["console", "json"],
        default="console",
        help="Output format for stdout (default: console).",
    )
    claims.add_argument(
        "--json",
        dest="json_out",
        metavar="FILE",
        help="Also write the JSON ledger to FILE.",
    )
    claims.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero when ANY enforcement claim is prose-only "
        "(default: only hard-deny-class claims gate).",
    )

    explain = sub.add_parser(
        "explain",
        help="Explain one check: its failure mode, the fix, and (for gates) the red-team proof.",
    )
    explain.add_argument(
        "check_id",
        help="A check id to explain, e.g. HS-D4-01 or CDX-D1-01 (case-insensitive).",
    )
    explain.add_argument(
        "--format",
        choices=["console", "json"],
        default="console",
        help="Output format for stdout (default: console).",
    )
    return parser


def _resolve_policy(root: Path, explicit: str | None) -> Policy:
    """Load the explicit ``--policy`` file, else auto-discover one in the harness root."""
    if explicit:
        return load_policy(Path(explicit).expanduser())
    discovered = find_policy(root)
    return load_policy(discovered) if discovered else EMPTY_POLICY


def _write_reports(reports: list[tuple[str, str]], summary: tuple[str, str] | None = None) -> bool:
    """Stage report bytes before replacing files; append summaries only as requested.

    Each replacement is atomic, not the collection of outputs. A later replace or
    summary failure may leave earlier replacements committed.
    """
    staged: list[tuple[Path, Path]] = []
    destination = Path()
    try:
        for raw_path, content in reports:
            destination = Path(raw_path).expanduser()
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=destination.parent,
                prefix=f".{destination.name}.",
                suffix=".tmp",
                delete=False,
            ) as handle:
                temporary = Path(handle.name)
                staged.append((temporary, destination))
                handle.write(content)
        for temporary, destination in staged:
            temporary.replace(destination)
        if summary:
            raw_path, content = summary
            destination = Path(raw_path).expanduser()
            prefix = "\n" if destination.exists() and destination.stat().st_size > 0 else ""
            with destination.open("a", encoding="utf-8") as handle:
                handle.write(prefix + content)
    except OSError as exc:
        reason = exc.strerror or str(exc)
        print(
            f"error: cannot write {redact_text(str(destination))}: {redact_text(reason)}",
            file=sys.stderr,
        )
        return False
    finally:
        for temporary, _destination in staged:
            # Best-effort cleanup must not hide the original write error.
            with suppress(OSError):
                temporary.unlink(missing_ok=True)
    return True


def _plain_card(args: argparse.Namespace) -> Scorecard | None:
    """Grade one harness folder as is. ``None`` after printing an input error."""
    root = Path(args.path).expanduser()
    try:
        config, checks = select_adapter(root, args.harness_type)
        policy = _resolve_policy(root, args.policy_path)
    except (OSError, ValueError) as exc:
        print(f"error: {redact_text(str(exc))}", file=sys.stderr)
        return None
    hooks = getattr(config, "hooks", None) or []
    detected = detect_evidence(root, hooks, checks) if hooks else {}
    return score_harness(
        config, checks, policy, detected=detected, credit_detected=args.credit_detected
    )


def _effective_card(args: argparse.Namespace) -> Scorecard | None:
    """Grade the home setup after one project's overrides. ``None`` after an error."""
    if args.harness_type not in ("auto", "claude-code"):
        print("error: --effective grades Claude Code settings only", file=sys.stderr)
        return None
    try:
        home = Path(args.home).expanduser() if args.home is not None else None
        policy = _resolve_policy(home or Path.home() / ".claude", args.policy_path)
        return grade_effective(
            Path(args.path).expanduser(), home, policy, credit_detected=args.credit_detected
        )
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"error: {clean(str(exc))}", file=sys.stderr)
        return None


def _run_scan(args: argparse.Namespace) -> int:
    if args.home is not None and not args.effective:
        print("error: --home is only used with --effective", file=sys.stderr)
        return 2
    if args.effective and args.badge_out:
        print(
            "error: --badge cannot carry an effective grade; use --effective without it",
            file=sys.stderr,
        )
        return 2
    card = _effective_card(args) if args.effective else _plain_card(args)
    if card is None:
        return 2
    output = (
        render_json(card) if args.format == "json" else render_console(card, explain=args.explain)
    )
    reports = [
        (path, renderer(card))
        for path, renderer in (
            (args.json_out, render_json),
            (args.html_out, render_html),
            (args.sarif_out, render_sarif),
            (args.badge_out, render_badge),
        )
        if path
    ]
    summary = (args.summary_out, render_github_summary(card)) if args.summary_out else None
    if not _write_reports(reports, summary):
        return 2
    print(output)

    return 0 if grade_rank(card.grade) >= grade_rank(Grade(args.min_grade)) else 1


def _run_claims(args: argparse.Namespace) -> int:
    root = Path(args.path).expanduser()
    try:
        config, _checks = select_adapter(root, args.harness_type)
    except (OSError, ValueError) as exc:
        print(f"error: {redact_text(str(exc))}", file=sys.stderr)
        return 2
    if not isinstance(config, HarnessConfig | CodexConfig):
        print(f"error: claims audit is not supported for {config.harness_type}", file=sys.stderr)
        return 2

    report = audit_claims(config)
    output = render_claims_json(report) if args.format == "json" else render_claims_console(report)
    reports = [(args.json_out, render_claims_json(report))] if args.json_out else []
    if not _write_reports(reports):
        return 2
    print(output)

    # Gate philosophy mirrors `scan`: a stated hard guarantee with no surviving
    # enforcement is a failure, not a nit. --strict widens to every enforcement claim.
    gated = report.enforcement_prose_only() if args.strict else report.hard_prose_only()
    return 1 if gated else 0


def _resolve_scorecard(raw_path: str, harness_type: str) -> Scorecard:
    """Resolve an argument to a scorecard: load a ``.json`` report file, else scan a directory."""
    path = Path(raw_path).expanduser()
    if path.is_file():
        return from_dict(json.loads(path.read_text(encoding="utf-8")))
    config, checks = select_adapter(path, harness_type)
    return score_harness(config, checks, _resolve_policy(path, None))


def _run_diff(args: argparse.Namespace) -> int:
    try:
        old = _resolve_scorecard(args.baseline, args.harness_type)
        new = _resolve_scorecard(args.current, args.harness_type)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {redact_text(str(exc))}", file=sys.stderr)
        return 2

    diff = diff_scorecards(old, new)
    output = render_diff_json(diff) if args.format == "json" else render_diff_console(diff)
    print(output)
    return 1 if diff.grade_regressed else 0


def _run_fleet(args: argparse.Namespace) -> int:
    if args.home is not None and not args.effective:
        print("error: --home is only used with --effective", file=sys.stderr)
        return 2
    if args.effective and args.harness_type not in ("auto", "claude-code"):
        print("error: --effective grades Claude Code settings only", file=sys.stderr)
        return 2
    cards: list[Scorecard] = []
    errors: list[FleetError] = []
    for raw_path in args.paths:
        path = Path(raw_path)
        try:
            path = path.expanduser()
            if args.effective:
                home = Path(args.home).expanduser() if args.home is not None else None
                policy = _resolve_policy(home or Path.home() / ".claude", None)
                cards.append(grade_effective(path, home, policy))
            else:
                config, checks = select_adapter(path, args.harness_type)
                cards.append(score_harness(config, checks, _resolve_policy(path, None)))
        except (OSError, ValueError, RuntimeError) as exc:
            errors.append(FleetError(path=str(path), message=str(exc)))

    if args.effective:
        cards = rank_worst_first(cards)
    report = FleetReport(cards=cards, errors=errors, effective=bool(args.effective))
    output = render_fleet_json(report) if args.format == "json" else render_fleet_console(report)
    print(output)

    if errors:
        return 2

    bar = grade_rank(Grade(args.min_grade))
    return 1 if any(grade_rank(card.grade) < bar for card in cards) else 0


def _run_explain(args: argparse.Namespace) -> int:
    check = find_check(args.check_id)
    if check is None:
        ids = all_check_ids()
        claude = [cid for cid in ids if cid.startswith("HS-")]
        codex = [cid for cid in ids if cid.startswith("CDX-")]
        print(
            f"error: unknown check id {args.check_id!r} ({len(ids)} checks available)",
            file=sys.stderr,
        )
        print(f"  Claude Code: {', '.join(claude)}", file=sys.stderr)
        print(f"  Codex:       {', '.join(codex)}", file=sys.stderr)
        return 2
    output = render_explain_json(check) if args.format == "json" else render_explain_console(check)
    print(output)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return _run_scan(args)
    if args.command == "diff":
        return _run_diff(args)
    if args.command == "fleet":
        return _run_fleet(args)
    if args.command == "claims":
        return _run_claims(args)
    if args.command == "explain":
        return _run_explain(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
