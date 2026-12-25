"""Render the ``--effective`` section: sources read, every entry with its file and key.

One redacted dict view feeds JSON, SARIF and HTML; the console has its own line layout. Only
cards graded with ``--effective`` carry this section, so other output never calls in here.
"""

from __future__ import annotations

import html
from typing import TYPE_CHECKING, Any

from harness_scorecard.redaction import redact_text

if TYPE_CHECKING:
    from harness_scorecard.models import EffectiveReport, SourceEntry

_KIND_TITLE = {
    "mode": "Permission mode",
    "hooks_off": "Hooks switched off",
    "deny": "Deny rules",
    "allow": "Allow rules",
    "hard_deny": "autoMode hard_deny rules",
    "hook": "Hooks",
}
_ORDER = tuple(_KIND_TITLE)


def _entry_dict(entry: SourceEntry) -> dict[str, str]:
    return {
        "kind": entry.kind,
        "value": redact_text(entry.value),
        "scope": entry.scope,
        "file": redact_text(entry.file),
        "key": entry.key,
    }


def to_dict(report: EffectiveReport) -> dict[str, Any]:
    """A JSON-serializable, redacted view of the effective section."""
    return {
        "claude_code_rules_version": report.claude_code_version,
        "project": redact_text(report.project),
        "sources_read": [
            {"scope": s.scope, "file": redact_text(s.file)} for s in report.sources_read
        ],
        "not_read": list(report.not_read),
        "notes": [redact_text(note) for note in report.notes],
        "entries": [_entry_dict(e) for e in report.entries],
        "only_if_trusted": [_entry_dict(e) for e in report.only_if_trusted],
        "ignored": [_entry_dict(e) for e in report.ignored],
        "weakened_by": [
            {
                "scope": w.scope,
                "file": redact_text(w.file),
                "key": w.key,
                "grade_without": w.grade_without.value,
                "score_without": round(w.score_without, 4),
            }
            for w in report.weakening
        ],
    }


def _where(entry: SourceEntry) -> str:
    return f"{redact_text(entry.file)} {entry.key}".rstrip()


def weakening_line(report: EffectiveReport) -> str:
    """One line naming the main weakening source, or saying there is none."""
    main = report.main_weakening
    if main is None:
        return "no single source explains the grade (removing any one alone does not raise it)"
    where = f"{redact_text(main.file)} {main.key}".rstrip()
    return f"{where}  (grade would be {main.grade_without.value} without it)"


def console_lines(report: EffectiveReport) -> list[str]:
    """Console block for the effective section."""
    out = [
        f"  Effective settings  (Claude Code {report.claude_code_version} rules; "
        f"project {redact_text(report.project)})",
        "    Read: " + ", ".join(f"{redact_text(s.file)} [{s.scope}]" for s in report.sources_read),
        "    Not read: " + "; ".join(report.not_read),
        f"    Weakened by: {weakening_line(report)}",
    ]
    for kind in _ORDER:
        group = [e for e in report.entries if e.kind == kind]
        if not group:
            continue
        out.append(f"    {_KIND_TITLE[kind]} ({len(group)}):")
        out.extend(f"      {redact_text(e.value)}   <- {_where(e)}" for e in group)
    if report.only_if_trusted:
        out.append("    Entries from the shared project file, only if the folder is trusted")
        out.append("    (never counted toward the grade):")
        out.extend(f"      {redact_text(e.value)}   <- {_where(e)}" for e in report.only_if_trusted)
    if report.ignored:
        out.append("    Ignored by Claude Code:")
        out.extend(f"      {_where(e)}: {redact_text(e.value)}" for e in report.ignored)
    if report.notes:
        out.append("    Notes:")
        out.extend(f"      {redact_text(note)}" for note in report.notes)
    out.append("")
    return out


def _esc(value: object) -> str:
    return html.escape(str(value))


def html_section(data: dict[str, Any]) -> str:
    """HTML block built from :func:`to_dict`. Every value is escaped."""
    main = data["weakened_by"][0] if data["weakened_by"] else None
    if main:
        weak = (
            f"<p><strong>Weakened by</strong> {_esc(main['file'])} <code>{_esc(main['key'])}</code>"
            f" (grade would be {_esc(main['grade_without'])} without it)</p>"
        )
    else:
        weak = (
            "<p><strong>Weakened by</strong> no single source "
            "(removing any one alone does not raise the grade)</p>"
        )
    rows = "".join(
        f"<tr><td>{_esc(e['kind'])}</td><td>{_esc(e['value'])}</td>"
        f"<td>{_esc(e['file'])}</td><td>{_esc(e['key'])}</td></tr>"
        for e in data["entries"]
    )
    trusted = "".join(
        f"<li>{_esc(e['value'])} &larr; {_esc(e['file'])} {_esc(e['key'])}</li>"
        for e in data["only_if_trusted"]
    )
    ignored = "".join(
        f"<li>{_esc(e['file'])} {_esc(e['key'])}: {_esc(e['value'])}</li>" for e in data["ignored"]
    )
    notes = "".join(f"<li>{_esc(n)}</li>" for n in data["notes"])
    read = ", ".join(f"{_esc(s['file'])} [{_esc(s['scope'])}]" for s in data["sources_read"])
    sections = [
        f"<h3>Effective settings</h3><p>Claude Code {_esc(data['claude_code_rules_version'])} "
        f"rules. Read: {read}.</p>",
        f"<p>Not read: {_esc('; '.join(data['not_read']))}.</p>",
        weak,
        f"<table><tr><th>kind</th><th>entry</th><th>file</th><th>key</th></tr>{rows}</table>",
    ]
    if trusted:
        sections.append(
            "<p>Allow rules from the shared project file, only if the folder is trusted "
            f"(never counted toward the grade):</p><ul>{trusted}</ul>"
        )
    if ignored:
        sections.append(f"<p>Ignored by Claude Code:</p><ul>{ignored}</ul>")
    if notes:
        sections.append(f"<p>Notes:</p><ul>{notes}</ul>")
    return '<div class="effective">' + "".join(sections) + "</div>"
