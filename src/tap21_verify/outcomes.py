"""TAP-21 §8 outcome classification and policies (with §9 block binding)."""
from __future__ import annotations

from typing import Any

from .errors import ConfigurationError

PROVEN = "proven"
PROOF_UNAVAILABLE = "proof-unavailable"
PROOF_MISMATCH = "proof-mismatch"
OUTCOMES = (PROVEN, PROOF_UNAVAILABLE, PROOF_MISMATCH)

REQUIRED = "required"
OPPORTUNISTIC = "opportunistic"
POLICIES = (REQUIRED, OPPORTUNISTIC)

#: TAP-21 §8.1 covered reads in deterministic report order.
COVERED_READS: tuple[str, ...] = (
    "beaconImplementation",
    "cpuAt",
    "cpuCount",
    "fileInfo",
    "isCPU",
    "ownerOf",
)

REVERT_ANSWER: dict[str, Any] = {"revert": True}


def validate_policy(policy: str) -> str:
    if policy not in POLICIES:
        raise ConfigurationError(f"unknown policy {policy!r}; expected 'required' or 'opportunistic'")
    return policy


def is_revert_answer(value: Any) -> bool:
    """True for the canonical capture/report encoding of an execution revert."""
    return isinstance(value, dict) and len(value) == 1 and value.get("revert") is True


def decide_outcome(
    read: str,
    *,
    policy: str,
    adopted_present: bool,
    adopted: Any,
    proven: Any,
    proof_ok: bool,
    gate_ok: bool,
    layout_ok: bool,
    equal: bool | None,
    state_root_adopted: bool = True,
) -> dict[str, Any]:
    """Classify one covered read under *policy* (TAP-21 §8.2).

    ``proof_ok`` requires a verified proof for every slot the read needs;
    ``gate_ok`` the layout gate; ``layout_ok`` a decodable layout value.  A
    verified value that differs from the adopted answer is ``proof-mismatch``
    and is rejected under both policies.  ``proof-unavailable`` is never
    ``proofVerified``; the opportunistic policy keeps it usable (``accepted``)
    without presenting it as proven.  With ``state_root_adopted=False`` no
    verified value can exist and the reason is ``state-root-not-adopted``
    (unless TAP-10 had no answer at all).
    """
    validate_policy(policy)
    reason: str | None
    if not adopted_present:
        outcome = PROOF_UNAVAILABLE
        reason = "tap10-unavailable"
    elif not state_root_adopted:
        outcome = PROOF_UNAVAILABLE
        reason = "state-root-not-adopted"
    elif not proof_ok:
        outcome = PROOF_UNAVAILABLE
        reason = "proof-unavailable"
    elif not gate_ok:
        outcome = PROOF_UNAVAILABLE
        reason = "gate-failed"
    elif not layout_ok:
        outcome = PROOF_UNAVAILABLE
        reason = "layout-error"
    elif equal is True:
        outcome = PROVEN
        reason = None
    else:
        outcome = PROOF_MISMATCH
        reason = "value-differs"

    accepted = outcome == PROVEN or (outcome == PROOF_UNAVAILABLE and policy == OPPORTUNISTIC)
    return {
        "read": read,
        "outcome": outcome,
        "proofVerified": outcome == PROVEN,
        "accepted": accepted,
        "adopted": adopted if adopted_present else None,
        "proven": proven if state_root_adopted and proof_ok and gate_ok and layout_ok else None,
        "reason": reason,
    }


def summarize(reads: list[dict[str, Any]], not_covered: list[str]) -> dict[str, int]:
    """Count outcomes for the report summary."""
    proven = sum(1 for r in reads if r["outcome"] == PROVEN)
    unavailable = sum(1 for r in reads if r["outcome"] == PROOF_UNAVAILABLE)
    mismatch = sum(1 for r in reads if r["outcome"] == PROOF_MISMATCH)
    return {
        "proven": proven,
        "proofUnavailable": unavailable,
        "proofMismatch": mismatch,
        "notCovered": len(not_covered),
    }


def exit_code_for_summary(summary: dict[str, int]) -> int:
    """CLI exit code: 3 on any mismatch, else 2 on any unavailable, else 0."""
    if summary.get("proofMismatch", 0) > 0:
        return 3
    if summary.get("proofUnavailable", 0) > 0:
        return 2
    return 0
