"""Aggregate many graded :class:`~harness_scorecard.models.Scorecard` objects into a fleet view.

A fleet report answers the team/scale questions one scorecard can't: how do my harnesses grade
as a set, which dimension is weakest *across* them, and which harness is the worst offender. It
deliberately does NOT roll up to a single averaged A-F (averaging letter grades is meaningless) --
it shows the distribution and names the floor. Pure: it operates on already-graded scorecards, so
it is filesystem-free and trivially testable; the CLI does the per-path scan loop.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from harness_scorecard.effective_render import clean, where_removed
from harness_scorecard.models import Grade, grade_rank
from harness_scorecard.redaction import redact_text

if TYPE_CHECKING:
    from harness_scorecard.models import DimensionResult, Scorecard

# Best -> worst, the order grades are displayed in the distribution line.
_GRADE_DISPLAY_ORDER: tuple[Grade, ...] = (Grade.A, Grade.B, Grade.C, Grade.D, Grade.F)


@dataclass(frozen=True, slots=True)
class FleetError:
    """A path that could not be graded (not a harness, unreadable, malformed policy, ...)."""

    path: str
    message: str


@dataclass(slots=True)
class FleetReport:
    """The graded fleet: every harness that scored, plus the paths that were skipped."""

    cards: list[Scorecard]
    errors: list[FleetError] = field(default_factory=list)
    # Set by ``fleet --effective``: home setup after each project, worst first.
    effective: bool = False


def grade_distribution(cards: list[Scorecard]) -> dict[Grade, int]:
    """Count of harnesses at each grade, in A->F order (zeros included)."""
    counts = Counter(card.grade for card in cards)
    return {grade: counts.get(grade, 0) for grade in _GRADE_DISPLAY_ORDER}


def _graded_dimensions(card: Scorecard) -> list[DimensionResult]:
    """Dimensions with at least one check that counts toward the grade.

    A dimension that is all N/A or all waived reports 0.00 but is excluded from
    the grade, so it must not be named the weakest.
    """
    return [dim for dim in card.dimensions if any(c.counts_toward_grade for c in dim.checks)]


def _card_weakest_dimension(card: Scorecard) -> DimensionResult | None:
    """The lowest-scoring graded dimension of one harness (ties resolve by list position)."""
    graded = _graded_dimensions(card)
    return min(graded, key=lambda dim: dim.score) if graded else None


def fleet_weakest_dimension(cards: list[Scorecard]) -> tuple[str, str, float] | None:
    """The dimension with the lowest *average* score across the fleet: (id, name, avg).

    Each dimension is averaged only over the harnesses where it is graded (a dimension that is
    all N/A or all waived for a harness is skipped rather than counted as 0.00),
    so averages can rest on different sample sizes. If that skew ever matters, weight by
    coverage here before calling the result "fleet-wide".
    """
    scores: dict[str, list[float]] = {}
    names: dict[str, str] = {}
    for card in cards:
        for dim in _graded_dimensions(card):
            scores.setdefault(dim.id, []).append(dim.score)
            names[dim.id] = dim.name
    if not scores:
        return None
    averages = {dim_id: sum(values) / len(values) for dim_id, values in scores.items()}
    worst_id = min(averages, key=lambda dim_id: averages[dim_id])
    return worst_id, names[worst_id], averages[worst_id]


def worst_offender(cards: list[Scorecard]) -> Scorecard | None:
    """The lowest-graded harness (tie-break: lowest overall score)."""
    if not cards:
        return None
    return min(cards, key=lambda card: (grade_rank(card.grade), card.overall_score))


def rank_worst_first(cards: list[Scorecard]) -> list[Scorecard]:
    """Worst grade first; within a grade, lowest score first; then by path for a stable order."""
    return sorted(cards, key=lambda c: (grade_rank(c.grade), c.overall_score, c.harness_path))


def _effective_notes(cards: list[Scorecard]) -> list[str]:
    """The notes of all effective cards, each once, redacted."""
    notes = [note for card in cards if card.effective for note in card.effective.notes]
    return [redact_text(note) for note in dict.fromkeys(notes)]


def _weakened_by_label(card: Scorecard) -> str:
    main = card.effective.main_weakening if card.effective else None
    if main is None:
        return "-"
    return where_removed(main)


def _weakest_label(card: Scorecard) -> str:
    weakest = _card_weakest_dimension(card)
    if weakest is None or weakest.score >= 1.0:
        return "-"  # nothing is actually weak (a perfect harness has no weakest dimension)
    return f"{weakest.id} {weakest.score:.2f}"


def render_fleet_console(report: FleetReport) -> str:
    """A skimmable, redacted fleet report."""
    cards = report.cards
    noun = "harness" if len(cards) == 1 else "harnesses"
    out: list[str] = [f"Harness Scorecard  fleet  ({len(cards)} {noun})", ""]

    distribution = grade_distribution(cards)
    out.append(
        "  Grades:  "
        + "   ".join(f"{grade.value}x{count}" for grade, count in distribution.items())
    )

    weakest = fleet_weakest_dimension(cards)
    if weakest:
        dim_id, name, avg = weakest
        out.append(f"  Weakest dimension fleet-wide: {dim_id} {redact_text(name)} (avg {avg:.2f})")

    worst = worst_offender(cards)
    if worst:
        out.append(
            f"  Worst offender: {redact_text(worst.harness_path)} "
            f"({worst.grade.value}, {worst.overall_score:.2f})"
        )
    out.append("")

    if report.effective:
        out.append(f"  {'GRADE':<6} {'SCORE':<6} {'WEAKEST':<10} {'WEAKENED BY':<44} PROJECT")
        out.extend(
            f"  {card.grade.value:<6} {card.overall_score:<6.2f} {_weakest_label(card):<10} "
            f"{_weakened_by_label(card):<44} {redact_text(card.harness_path)}"
            for card in cards
        )
        out.append("")
        out.append("  Worst first. Your home setup's grade after each project's overrides.")
        notes = cards[0].effective.not_read if cards and cards[0].effective else []
        if notes:
            out.append("  Not read: " + "; ".join(notes))
        out.extend(f"  Note: {note}" for note in _effective_notes(cards))
    else:
        out.append(f"  {'GRADE':<6} {'SCORE':<6} {'TYPE':<12} {'WEAKEST':<10} HARNESS")
        out.extend(
            f"  {card.grade.value:<6} {card.overall_score:<6.2f} {card.harness_type:<12} "
            f"{_weakest_label(card):<10} {redact_text(card.harness_path)}"
            for card in cards
        )

    if report.errors:
        out.append("")
        out.append(
            "  Refused, not graded (fix the folder or the file named):"
            if report.effective
            else "  Skipped (no gradable harness):"
        )
        text = clean if report.effective else redact_text
        out.extend(f"    - {text(err.path)}: {text(err.message)}" for err in report.errors)
    return "\n".join(out)


def _harness_summary(card: Scorecard) -> dict[str, Any]:
    weakest = _card_weakest_dimension(card)
    summary: dict[str, Any] = {
        "path": redact_text(card.harness_path),
        "harness_type": card.harness_type,
        "grade": card.grade.value,
        "overall_score": round(card.overall_score, 4),
        "weakest_dimension": (
            {"id": weakest.id, "score": round(weakest.score, 4)} if weakest else None
        ),
    }
    if card.effective is not None:
        main = card.effective.main_weakening
        summary["weakened_by"] = (
            {
                "file": clean(main.file),
                "key": clean(main.key),
                "removed": [{"file": clean(f), "key": clean(k)} for f, k in main.removed],
                "grade_without": main.grade_without.value,
            }
            if main
            else None
        )
    return summary


def to_fleet_dict(report: FleetReport) -> dict[str, Any]:
    """A JSON-serializable, redacted view of the fleet report."""
    text = clean if report.effective else redact_text
    weakest = fleet_weakest_dimension(report.cards)
    worst = worst_offender(report.cards)
    data: dict[str, Any] = {
        "harness_count": len(report.cards),
        "grades": {grade.value: count for grade, count in grade_distribution(report.cards).items()},
        "weakest_dimension": (
            {"id": weakest[0], "name": redact_text(weakest[1]), "avg_score": round(weakest[2], 4)}
            if weakest
            else None
        ),
        "worst_offender": (
            {
                "path": redact_text(worst.harness_path),
                "grade": worst.grade.value,
                "overall_score": round(worst.overall_score, 4),
            }
            if worst
            else None
        ),
        "harnesses": [_harness_summary(card) for card in report.cards],
        "errors": [{"path": text(err.path), "message": text(err.message)} for err in report.errors],
    }
    if report.effective:
        data["effective"] = True
        data["notes"] = _effective_notes(report.cards)
    return data


def render_fleet_json(report: FleetReport) -> str:
    return json.dumps(to_fleet_dict(report), indent=2)
