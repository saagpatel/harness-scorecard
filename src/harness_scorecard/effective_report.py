"""Grade a project's overrides on top of the home setup, and name the weakening change.

The grade is :func:`load_effective` scored like any harness. The weakening change is found by
leaving one applied project key out at a time and grading again; the change whose removal raises
the grade most is named (a deny rule only raises the grade, so deny keys are not candidates).
Nothing is written.
"""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

from harness_scorecard.checks import ALL_CHECKS
from harness_scorecard.discovery import load_harness
from harness_scorecard.effective import (
    CLAUDE_CODE_VERSION,
    LOCAL,
    SHARED,
    EffectiveHarness,
    load_effective,
)
from harness_scorecard.effective_render import clean
from harness_scorecard.introspect import detect_evidence
from harness_scorecard.models import EffectiveReport, Scorecard, SourceEntry, Weakening, grade_rank
from harness_scorecard.policy import EMPTY_POLICY
from harness_scorecard.redaction import redact_path
from harness_scorecard.scoring import score_harness

if TYPE_CHECKING:
    from pathlib import Path

    from harness_scorecard.discovery import HarnessConfig
    from harness_scorecard.policy import Policy

_HOOK_KEYS = ("disableAllHooks", "hooksEnabled")
NOT_READ = (
    "organization (managed) settings",
    "command-line --settings",
    "plugins and their hooks",
    "environment variables",
    "whether the project folder is trusted",
    "whether settings.local.json is tracked by git",
    "keys the checks do not read",
    "the project's own rules, agents, skills and CLAUDE.md",
    "the known limits of the ordinary scan apply to the home result",
)


def _off(eff: EffectiveHarness) -> bool:
    """True when a project switched the hooks off."""
    return any(c.text == "hooks off" for c in eff.applied)


def _score(
    config: HarnessConfig, policy: Policy, *, credit_detected: bool, hooks_off: bool = False
) -> Scorecard:
    hooks = config.hooks
    if hooks_off:  # the project stopped every hook, so no dispatcher can earn a credit
        policy = replace(policy, dispatcher_credits=())
    detected = detect_evidence(config.root, hooks, ALL_CHECKS) if hooks else {}
    return score_harness(
        config, ALL_CHECKS, policy, detected=detected, credit_detected=credit_detected
    )


def _rank(card: Scorecard) -> tuple[int, float]:
    return (grade_rank(card.grade), card.overall_score)


def find_weakening(
    eff: EffectiveHarness,
    base: Scorecard,
    home: Path | None,
    policy: Policy,
    *,
    credit_detected: bool,
) -> list[Weakening]:
    """Applied project keys whose removal raises the grade or score, biggest gain first."""
    found: list[tuple[tuple[int, float], Weakening]] = []
    groups: dict[str, tuple[str, ...]] = {}
    for change in eff.applied:
        if change.key != "permissions.deny":  # deny rules only raise the grade
            hooks = change.key in _HOOK_KEYS
            groups[change.key] = _HOOK_KEYS if hooks else (change.key,)
    for keys in dict.fromkeys(groups.values()):  # the two hook switches are one candidate
        # The applied entry comes first, then the same keys in the other file, in a fixed order.
        first = [(c.file, c.key) for c in eff.applied if c.key in keys][:1]
        rest = [(file, key) for file in (LOCAL, SHARED) for key in keys]
        left = load_effective(eff.project, home=home, without=list(dict.fromkeys([*first, *rest])))
        card = _score(left.config, policy, credit_detected=credit_detected, hooks_off=_off(left))
        if _rank(card) > _rank(base) and left.removed:
            names = list(left.removed)
            for extra in left.removed[1:]:  # drop a named key whose removal changes nothing
                trial = [n for n in names if n != extra]
                again = load_effective(eff.project, home=home, without=trial)
                score = _score(
                    again.config, policy, credit_detected=credit_detected, hooks_off=_off(again)
                )
                if _rank(score) == _rank(card):
                    names = trial
            found.append((_rank(card), Weakening(tuple(names), card.grade, card.overall_score)))
    found.sort(key=lambda item: item[0], reverse=True)
    return [weakening for _, weakening in found]


def grade_effective(
    project: Path,
    home: Path | None,
    policy: Policy = EMPTY_POLICY,
    *,
    credit_detected: bool = False,
) -> Scorecard:
    """Grade the home setup after ``project``'s overrides; attach the report section."""
    eff = load_effective(project, home=home)
    card = _score(eff.config, policy, credit_detected=credit_detected, hooks_off=_off(eff))
    home_card = _score(load_harness(eff.config.root), policy, credit_detected=credit_detected)
    card.harness_path = clean(redact_path(str(eff.project)))
    card.effective = EffectiveReport(
        claude_code_version=CLAUDE_CODE_VERSION,
        project=clean(redact_path(str(eff.project))),
        home_grade=home_card.grade,
        home_score=home_card.overall_score,
        applied=[SourceEntry(c.file, c.key, c.text) for c in eff.applied],
        not_counted=[SourceEntry(c.file, c.key, c.text) for c in eff.not_counted],
        not_read=list(NOT_READ),
        notes=list(eff.notes),
        weakening=find_weakening(eff, card, home, policy, credit_detected=credit_detected),
    )
    return card
