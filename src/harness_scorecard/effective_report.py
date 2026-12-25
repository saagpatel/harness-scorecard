"""Grade an :class:`EffectiveHarness` and say which source weakens it.

The weak source is found by removing one source at a time and grading again: each whole file,
and each table key a file sets (the loader's ``drop``). Every regrade is an in-memory load of
the same files; nothing is written. Removals that raise the grade or score are listed, biggest
gain first, and a single key is named before the whole file it sits in.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from harness_scorecard.checks import ALL_CHECKS
from harness_scorecard.effective import (
    CLAUDE_CODE_VERSION,
    EffectiveHarness,
    Key,
    Origin,
    load_effective,
)
from harness_scorecard.introspect import detect_evidence
from harness_scorecard.models import EffectiveReport, Scorecard, SourceEntry, Weakening, grade_rank
from harness_scorecard.policy import EMPTY_POLICY
from harness_scorecard.redaction import redact_path
from harness_scorecard.scoring import score_harness

if TYPE_CHECKING:
    from collections.abc import Collection
    from pathlib import Path

    from harness_scorecard.policy import Policy

NOT_READ = (
    "organization (managed) settings",
    "command-line --settings",
    "plugins and their hooks",
    "environment variables",
    "whether the project folder is trusted",
    "whether settings.local.json is tracked by git (a tracked file waits for trust)",
    "keys the checks do not read",
    "the project's own rules, agents, skills and CLAUDE.md (home folder ones are counted)",
    "hook scripts are looked up in the home folder only",
)


def _score(eff: EffectiveHarness, policy: Policy, *, credit_detected: bool) -> Scorecard:
    hooks = eff.config.hooks
    detected = detect_evidence(eff.config.root, hooks, ALL_CHECKS) if hooks else {}
    return score_harness(
        eff.config, ALL_CHECKS, policy, detected=detected, credit_detected=credit_detected
    )


def _entry(eff: EffectiveHarness, kind: str, value: str, origin: Origin) -> SourceEntry:
    return SourceEntry(kind, value, origin.source, eff.files[origin.source], ".".join(origin.key))


def _entries(eff: EffectiveHarness) -> list[SourceEntry]:
    entries = [
        _entry(eff, kind, rule, origin)
        for (kind, rule), origins in eff.rule_origins.items()
        for origin in origins
    ]
    if eff.mode_origin:
        entries.append(_entry(eff, "mode", eff.config.default_mode, eff.mode_origin))
    if eff.hooks_off:
        entries.append(_entry(eff, "hooks_off", "all hooks off", eff.hooks_off))
    for hook, origins in zip(eff.config.hooks, eff.hook_origins, strict=True):
        text = f"{hook.event} [{hook.matcher or '*'}] {hook.command}"
        # A hook named in several files runs once but is listed once per file.
        entries.extend(_entry(eff, "hook", text, origin) for origin in origins)
    return entries


def _report(eff: EffectiveHarness, weakening: list[Weakening]) -> EffectiveReport:
    return EffectiveReport(
        claude_code_version=CLAUDE_CODE_VERSION,
        project=redact_path(str(eff.project)),
        sources_read=[SourceEntry("source", "", s, f, "") for s, f in eff.files.items()],
        entries=_entries(eff),
        only_if_trusted=[_entry(eff, "trusted_only", text, o) for o, text in eff.only_if_trusted],
        ignored=[_entry(eff, "ignored", why, o) for o, why in eff.ignored],
        not_read=list(NOT_READ),
        notes=list(eff.notes),
        weakening=weakening,
    )


def find_weakening(
    eff: EffectiveHarness,
    base: Scorecard,
    home: Path | None,
    policy: Policy = EMPTY_POLICY,
    *,
    credit_detected: bool = False,
) -> list[Weakening]:
    """Removals of one key or one file that raise the grade or score, biggest gain first."""
    rank = (grade_rank(base.grade), base.overall_score)
    found: list[tuple[tuple[int, float, bool], Weakening]] = []
    for source, keys in eff.set_keys.items():
        candidates: list[tuple[Key | None, str]] = [(k, ".".join(k)) for k in keys]
        for key, shown in [*candidates, (None, "")]:
            drop: Collection[tuple[str, Key | None]] = {(source, key)}
            card = _score(
                load_effective(eff.project, home=home, drop=drop),
                policy,
                credit_detected=credit_detected,
            )
            if (grade_rank(card.grade), card.overall_score) > rank:
                where = Weakening(source, eff.files[source], shown, card.grade, card.overall_score)
                found.append(((grade_rank(card.grade), card.overall_score, key is not None), where))
    found.sort(key=lambda item: item[0], reverse=True)
    return [weakening for _, weakening in found]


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
    weakening = find_weakening(eff, card, home, policy, credit_detected=credit_detected)
    card.harness_path = redact_path(str(eff.project))
    card.effective = _report(eff, weakening)
    return card
