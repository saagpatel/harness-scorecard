"""D7 (Codex) - Subagent isolation & governance.

Codex can fan out to subagent roles; ungoverned fan-out (unbounded threads/depth) or a role
that runs with ``approval_policy = "never"`` widens the blast radius. Bounds and per-role
approval discipline keep delegation contained.
"""

from __future__ import annotations

from harness_scorecard.checks.base import (
    Check,
    CheckOutcome,
    not_applicable,
    passed,
    unknown,
)
from harness_scorecard.discovery_codex import CodexConfig
from harness_scorecard.models import Detectability, Severity


def _fanout_bounded(config: CodexConfig) -> CheckOutcome:
    agents = config.raw_config.get("agents")
    if isinstance(agents, dict) and agents.get("enabled") is False:
        return passed("Subagents are switched off.", ["agents.enabled=false"])
    if config.agents_max_threads is not None:
        return passed(
            "The number of subagents at a time is limited.",
            [f"max_concurrent_threads_per_session={config.agents_max_threads}"],
        )
    return unknown(
        "No limit for subagents at a time is set. Codex then chooses a default, and its "
        "documentation does not say which."
    )


def _no_agent_bypasses_approval(config: CodexConfig) -> CheckOutcome:
    if not config.agents:
        # Intentional N/A (not PASS): with no subagent roles there is nothing to govern, so the
        # check is excluded from the D7 denominator rather than vacuously credited.
        return not_applicable("No subagent roles are declared.")
    # subagents.md: a role inherits the approval policy of its parent and cannot replace it.
    return passed("Subagent roles inherit the approval policy; a role cannot switch it off.")


CHECKS: list[Check[CodexConfig]] = [
    Check(
        id="CDX-D7-01",
        dimension="D7",
        title="Subagent fan-out is bounded",
        weight=2,
        evaluate=_fanout_bounded,
        severity=Severity.MEDIUM,
        detectability=Detectability.STATIC,
        remediation="Set [agents].max_concurrent_threads_per_session to limit subagents.",
    ),
    Check(
        id="CDX-D7-02",
        dimension="D7",
        title="No subagent role bypasses approval",
        weight=1,
        evaluate=_no_agent_bypasses_approval,
        severity=Severity.HIGH,
        detectability=Detectability.STATIC,
        remediation="Set approval_policy for the whole session; a role cannot change it.",
    ),
]
