"""Render the ``--effective`` section: home grade, the overrides, what was not counted.

One redacted dict view feeds JSON, SARIF and HTML; the console has its own line layout. Only
cards graded with ``--effective`` carry this section, so other output never calls in here.
"""

from __future__ import annotations

import html
from typing import TYPE_CHECKING, Any

from harness_scorecard.redaction import redact_text

if TYPE_CHECKING:
    from harness_scorecard.models import EffectiveReport, SourceEntry, Weakening

CLAIM = "your home setup's grade after this project's overrides"


def clean(value: str) -> str:
    """Redact, then escape what is not printable (project text must not forge output lines)."""
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in redact_text(value))


def _entry(entry: SourceEntry) -> dict[str, str]:
    return {"file": clean(entry.file), "key": clean(entry.key), "text": clean(entry.text)}


def to_dict(report: EffectiveReport) -> dict[str, Any]:
    """A JSON-serializable, redacted view of the effective section."""
    return {
        "claim": CLAIM,
        "claude_code_rules_version": report.claude_code_version,
        "project": clean(report.project),
        "home_grade": report.home_grade.value,
        "home_score": round(report.home_score, 4),
        "applied": [_entry(e) for e in report.applied],
        "not_counted": [_entry(e) for e in report.not_counted],
        "not_read": list(report.not_read),
        "notes": [redact_text(note) for note in report.notes],
        "weakened_by": [
            {
                "file": clean(w.file),
                "key": clean(w.key),
                "removed": [{"file": clean(f), "key": clean(k)} for f, k in w.removed],
                "grade_without": w.grade_without.value,
                "score_without": round(w.score_without, 4),
            }
            for w in report.weakening
        ],
    }


def where_removed(weakening: Weakening) -> str:
    """Every file and key the calculation removed, as ``file key, file key``."""
    return ", ".join(f"{clean(f)} {clean(k)}" for f, k in weakening.removed)


def weakening_line(report: EffectiveReport) -> str:
    """One line naming the main weakening change, or saying there is none."""
    main = report.main_weakening
    if main is None:
        return "no single project change found (removing any one alone does not raise the grade)"
    return f"{where_removed(main)}  (grade would be {main.grade_without.value} without them)"


def console_lines(report: EffectiveReport, grade: str) -> list[str]:
    """Console block for the effective section."""
    out = [
        f"  Effective settings: {CLAIM}  (Claude Code {report.claude_code_version} rules; "
        f"project {clean(report.project)})",
        f"    Home alone: {report.home_grade.value} {report.home_score:.2f}   "
        f"After overrides: {grade}",
        f"    Weakened by: {weakening_line(report)}",
    ]
    for title, entries in (("Applied", report.applied), ("Not counted", report.not_counted)):
        if entries:
            out.append(f"    {title}:")
            out.extend(f"      {clean(e.file)} {clean(e.key)}: {clean(e.text)}" for e in entries)
    if report.notes:
        out.append("    Notes:")
        out.extend(f"      {redact_text(note)}" for note in report.notes)
    out.append("    Not read: " + "; ".join(report.not_read))
    out.append("")
    return out


def _esc(value: object) -> str:
    return html.escape(str(value))


def html_section(data: dict[str, Any]) -> str:
    """HTML block built from :func:`to_dict`. Every value is escaped."""
    main = data["weakened_by"][0] if data["weakened_by"] else None
    if main:
        named = ", ".join(
            f"{_esc(r['file'])} <code>{_esc(r['key'])}</code>" for r in main["removed"]
        )
        weak = f"{named} (grade would be {_esc(main['grade_without'])} without them)"
    else:
        weak = "no single project change found"

    def rows(entries: list[dict[str, str]]) -> str:
        return "".join(
            f"<li>{_esc(e['file'])} <code>{_esc(e['key'])}</code>: {_esc(e['text'])}</li>"
            for e in entries
        )

    notes = "".join(f"<li>{_esc(n)}</li>" for n in data["notes"])
    return (
        '<div class="effective"><h3>Effective settings</h3>'
        f"<p>{_esc(data['claim'])} (Claude Code {_esc(data['claude_code_rules_version'])} "
        f"rules). Home alone: {_esc(data['home_grade'])}.</p>"
        f"<p><strong>Weakened by</strong> {weak}</p>"
        f"<p>Applied:</p><ul>{rows(data['applied'])}</ul>"
        f"<p>Not counted:</p><ul>{rows(data['not_counted'])}</ul>"
        + (f"<p>Notes:</p><ul>{notes}</ul>" if notes else "")
        + f"<p>Not read: {_esc('; '.join(data['not_read']))}.</p></div>"
    )
