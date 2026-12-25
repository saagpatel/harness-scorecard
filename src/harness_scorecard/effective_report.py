"""Grade an :class:`EffectiveHarness` and say which source weakens it.

The weak source is found by removing one source at a time and grading again: first each whole
file, then each key in the file that helps most. The source whose removal raises the grade
the most is named. Nothing is written; every regrade is an in-memory load of the same files.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from harness_scorecard.checks import ALL_CHECKS
from harness_scorecard.effective import (
    CLAUDE_CODE_VERSION,
    EffectiveHarness,
    Origin,
    load_effective,
)
from harness_scorecard.introspect import detect_evidence
from harness_scorecard.models import (
    EffectiveReport,
    Scorecard,
    SourceEntry,
    Weakening,
    grade_rank,
)
from harness_scorecard.policy import EMPTY_POLICY
from harness_scorecard.redaction import redact_path
from harness_scorecard.scoring import score_harness

if TYPE_CHECKING:
    from collections.abc import Collection
    from pathlib import Path

    from harness_scorecard.policy import Policy


def _score(eff: EffectiveHarness, policy: Policy, *, credit_detected: bool) -> Scorecard:
    hooks = eff.config.hooks
    detected = detect_evidence(eff.config.root, hooks, ALL_CHECKS) if hooks else {}
    return score_harness(
        eff.config, ALL_CHECKS, policy, detected=detected, credit_detected=credit_detected
    )


def _rank(card: Scorecard) -> tuple[int, float]:
    return (grade_rank(card.grade), card.overall_score)


def _entry(kind: str, value: str, origin: Origin) -> SourceEntry:
    return SourceEntry(kind, value, origin.scope, origin.file, origin.key)


def _entries(eff: EffectiveHarness) -> list[SourceEntry]:
    entries: list[SourceEntry] = []
    for kind in ("deny", "allow", "hard_deny"):
        rules = {"deny": eff.config.deny, "allow": eff.config.allow}.get(kind, eff.config.hard_deny)
        for rule in rules:
            entries.extend(_entry(kind, rule, origin) for origin in eff.origin(kind, rule))
    mode_origin = eff.origin("default_mode")
    if mode_origin:
        entries.append(_entry("mode", eff.config.default_mode, mode_origin[0]))
    off = eff.origin("hooks_disabled")
    if off:
        entries.append(_entry("hooks_off", "all hooks off", off[0]))
    for hook, origins in zip(eff.config.hooks, eff.hook_origins, strict=True):
        matcher = hook.matcher or "*"
        # A hook named in several files runs once but is listed once per file.
        entries.extend(
            _entry("hook", f"{hook.event} [{matcher}] {hook.command}", origin) for origin in origins
        )
    return entries


def _report(eff: EffectiveHarness, weakening: list[Weakening]) -> EffectiveReport:
    return EffectiveReport(
        claude_code_version=CLAUDE_CODE_VERSION,
        project=redact_path(str(eff.project)),
        sources_read=[SourceEntry("source", "", o.scope, o.file, "") for o in eff.sources_read],
        entries=_entries(eff),
        only_if_trusted=[
            SourceEntry("trusted_only", t.rule, "shared", t.file, t.key)
            for t in eff.only_if_trusted
        ],
        ignored=[SourceEntry("ignored", i.reason, i.scope, i.file, i.key) for i in eff.ignored],
        not_read=list(eff.not_read),
        notes=list(eff.notes),
        weakening=weakening,
    )


def find_weakening(
    eff: EffectiveHarness,
    base: Scorecard,
    policy: Policy = EMPTY_POLICY,
    *,
    credit_detected: bool = False,
) -> list[Weakening]:
    """Sources whose removal raises the grade or score, best improvement first.

    Each entry is one file, with the key inside it that matters most. When no single key
    explains the gain, ``key`` is empty and the whole file is named.
    """
    project, home = eff.project, eff.home
    found: list[tuple[tuple[int, float], Weakening]] = []
    for source in eff.sources_read:
        best_rank = _rank(base)
        best: tuple[str, Scorecard] | None = None
        # One key at a time first (it names the line to change), then the whole file.
        for key in [*eff.source_keys.get(source.file, []), ""]:
            card = _regrade(project, home, {(source.file, key)}, policy, credit_detected)
            if card is not None and _rank(card) > best_rank:
                best, best_rank = (key, card), _rank(card)
        if best is not None:
            key, card = best
            found.append(
                (
                    best_rank,
                    Weakening(source.scope, source.file, key, card.grade, card.overall_score),
                )
            )
    found.sort(key=lambda item: item[0], reverse=True)
    return [weakening for _, weakening in found]


def _regrade(
    project: Path,
    home: Path,
    drop: Collection[tuple[str, str]],
    policy: Policy,
    credit_detected: bool,  # noqa: FBT001
) -> Scorecard | None:
    try:
        eff = load_effective(project, home=home, drop=drop)
    except FileNotFoundError:
        return None  # the installation itself vanished while grading
    return _score(eff, policy, credit_detected=credit_detected)


def grade_effective(
    project: Path,
    home: Path | None,
    policy: Policy = EMPTY_POLICY,
    *,
    credit_detected: bool = False,
) -> Scorecard:
    """Grade the combined settings for ``project`` and attach the sources and the weak spot."""
    eff = load_effective(project, home=home)
    card = _score(eff, policy, credit_detected=credit_detected)
    weakening = find_weakening(eff, card, policy, credit_detected=credit_detected)
    card.harness_path = redact_path(str(eff.project))
    card.effective = _report(eff, weakening)
    return card
