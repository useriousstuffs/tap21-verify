"""Tests for TAP-21 §8 outcome classification, policies and exit codes."""
from __future__ import annotations

from typing import Any

import pytest

from tap21_verify.errors import ConfigurationError
from tap21_verify.outcomes import (
    COVERED_READS,
    OPPORTUNISTIC,
    OUTCOMES,
    POLICIES,
    PROOF_MISMATCH,
    PROOF_UNAVAILABLE,
    PROVEN,
    REQUIRED,
    REVERT_ANSWER,
    decide_outcome,
    exit_code_for_summary,
    is_revert_answer,
    summarize,
    validate_policy,
)

BASE_KWARGS: dict[str, Any] = {
    "read": "fileInfo",
    "policy": REQUIRED,
    "adopted_present": True,
    "adopted": {"size": 1},
    "proven": {"size": 1},
    "proof_ok": True,
    "gate_ok": True,
    "layout_ok": True,
    "equal": True,
}


def _decide(**overrides: Any) -> dict[str, Any]:
    kwargs = dict(BASE_KWARGS)
    kwargs.update(overrides)
    return decide_outcome(**kwargs)


def test_constants() -> None:
    assert (PROVEN, PROOF_UNAVAILABLE, PROOF_MISMATCH) == ("proven", "proof-unavailable", "proof-mismatch")
    assert OUTCOMES == ("proven", "proof-unavailable", "proof-mismatch")
    assert (REQUIRED, OPPORTUNISTIC) == ("required", "opportunistic")
    assert POLICIES == ("required", "opportunistic")
    assert COVERED_READS == (
        "beaconImplementation",
        "cpuAt",
        "cpuCount",
        "fileInfo",
        "isCPU",
        "ownerOf",
    )
    assert list(COVERED_READS) == sorted(COVERED_READS)
    assert len(set(COVERED_READS)) == 6
    assert REVERT_ANSWER == {"revert": True}


def test_validate_policy() -> None:
    assert validate_policy("required") == "required"
    assert validate_policy("opportunistic") == "opportunistic"
    for bad in ("strict", "REQUIRED", "", None, 1):
        with pytest.raises(ConfigurationError, match="unknown policy"):
            validate_policy(bad)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ({"revert": True}, True),
        ({"revert": 1}, False),  # exact True only, no truthiness
        ({"revert": "true"}, False),
        ({"revert": False}, False),
        ({"revert": True, "reason": "x"}, False),
        ({"revert": True, "revert2": True}, False),
        ({}, False),
        ({"error": True}, False),
        ("revert", False),
        ([True], False),
        (True, False),
        (None, False),
    ],
)
def test_is_revert_answer_is_strict(value: Any, expected: bool) -> None:
    assert is_revert_answer(value) is expected


def test_proven_case_shape() -> None:
    result = _decide()
    assert result == {
        "read": "fileInfo",
        "outcome": PROVEN,
        "proofVerified": True,
        "accepted": True,
        "adopted": {"size": 1},
        "proven": {"size": 1},
        "reason": None,
    }
    # opportunistic changes nothing for proven reads
    assert _decide(policy=OPPORTUNISTIC) == result


def test_value_differs_is_mismatch_under_both_policies() -> None:
    for policy in POLICIES:
        for equal in (False, None):
            result = _decide(policy=policy, equal=equal)
            assert result["outcome"] == PROOF_MISMATCH
            assert result["reason"] == "value-differs"
            assert result["proofVerified"] is False
            assert result["accepted"] is False
            # the verified value and adopted answer are both reported
            assert result["proven"] == {"size": 1}
            assert result["adopted"] == {"size": 1}


def test_adopted_absent_takes_precedence() -> None:
    for policy in POLICIES:
        # Even with every proof/gate/layout flag set, a missing TAP-10 answer
        # is proof-unavailable with reason tap10-unavailable.
        result = _decide(
            policy=policy,
            adopted_present=False,
            adopted="ignored",
            proof_ok=False,
            gate_ok=False,
            layout_ok=False,
            equal=False,
            state_root_adopted=False,
        )
        assert result["outcome"] == PROOF_UNAVAILABLE
        assert result["reason"] == "tap10-unavailable"
        assert result["adopted"] is None
        assert result["proven"] is None
        assert result["proofVerified"] is False
        assert result["accepted"] is (policy == OPPORTUNISTIC)


def test_state_root_not_adopted() -> None:
    for policy in POLICIES:
        result = _decide(
            policy=policy,
            state_root_adopted=False,
            proof_ok=False,
            gate_ok=False,
            layout_ok=False,
            equal=None,
        )
        assert result["outcome"] == PROOF_UNAVAILABLE
        assert result["reason"] == "state-root-not-adopted"
        # the adopted TAP-10 answer is preserved for opportunistic use
        assert result["adopted"] == {"size": 1}
        assert result["proven"] is None
        assert result["proofVerified"] is False
        assert result["accepted"] is (policy == OPPORTUNISTIC)


def test_failure_reasons_and_precedence() -> None:
    # proof missing beats gate failure beats layout failure
    result = _decide(proof_ok=False, gate_ok=False, layout_ok=False, equal=False)
    assert (result["outcome"], result["reason"]) == (PROOF_UNAVAILABLE, "proof-unavailable")
    assert result["proven"] is None

    result = _decide(gate_ok=False, layout_ok=False, equal=False)
    assert (result["outcome"], result["reason"]) == (PROOF_UNAVAILABLE, "gate-failed")
    assert result["proven"] is None

    result = _decide(layout_ok=False, equal=False)
    assert (result["outcome"], result["reason"]) == (PROOF_UNAVAILABLE, "layout-error")
    assert result["proven"] is None


@pytest.mark.parametrize("policy", POLICIES)
def test_proof_unavailable_acceptance_by_policy(policy: str) -> None:
    for override in (
        {"proof_ok": False},
        {"gate_ok": False},
        {"layout_ok": False},
    ):
        result = _decide(policy=policy, **override)
        assert result["outcome"] == PROOF_UNAVAILABLE
        assert result["proofVerified"] is False
        assert result["proven"] is None
        assert result["adopted"] == {"size": 1}
        # opportunistic keeps the adopted answer usable but never proof-verified
        assert result["accepted"] is (policy == OPPORTUNISTIC)
        # accepted under opportunistic does not imply proofVerified
        if policy == OPPORTUNISTIC:
            assert result["accepted"] and not result["proofVerified"]


def test_equal_ignored_when_earlier_checks_fail() -> None:
    # equal=True cannot rescue a failed gate/proof/layout; result is unavailable.
    for override, reason in (
        ({"proof_ok": False}, "proof-unavailable"),
        ({"gate_ok": False}, "gate-failed"),
        ({"layout_ok": False}, "layout-error"),
    ):
        result = _decide(equal=True, **override)
        assert result["outcome"] == PROOF_UNAVAILABLE
        assert result["reason"] == reason
        assert result["proofVerified"] is False
    # equal=False cannot turn a gate failure into a mismatch
    result = _decide(equal=False, gate_ok=False)
    assert result["outcome"] == PROOF_UNAVAILABLE


def test_proven_field_only_when_all_checks_pass_and_root_adopted() -> None:
    # equal=False is a mismatch: the proven value is still reported.
    assert _decide(equal=False)["proven"] == {"size": 1}
    # Any failed flag clears proven, even when equal=True.
    for override in (
        {"proof_ok": False},
        {"gate_ok": False},
        {"layout_ok": False},
    ):
        assert _decide(equal=True, **override)["proven"] is None
    assert _decide(state_root_adopted=False)["proven"] is None


def test_invalid_policy_raises() -> None:
    with pytest.raises(ConfigurationError):
        _decide(policy="lenient")


def test_read_name_echoed_and_proven_value_passthrough() -> None:
    sentinel = object()
    result = _decide(read="cpuAt", adopted=sentinel, proven=None, equal=False)
    assert result["read"] == "cpuAt"
    assert result["adopted"] is sentinel
    assert result["proven"] is None
    assert result["outcome"] == PROOF_MISMATCH


def test_summarize_counts() -> None:
    reads = [
        {"outcome": PROVEN},
        {"outcome": PROVEN},
        {"outcome": PROOF_UNAVAILABLE},
        {"outcome": PROOF_MISMATCH},
        {"outcome": PROOF_MISMATCH},
    ]
    assert summarize(reads, ["accountOf", "extra"]) == {
        "proven": 2,
        "proofUnavailable": 1,
        "proofMismatch": 2,
        "notCovered": 2,
    }
    assert summarize([], []) == {
        "proven": 0,
        "proofUnavailable": 0,
        "proofMismatch": 0,
        "notCovered": 0,
    }


def test_exit_code_precedence() -> None:
    assert exit_code_for_summary({"proven": 6, "proofUnavailable": 0, "proofMismatch": 0, "notCovered": 1}) == 0
    assert exit_code_for_summary({"proven": 5, "proofUnavailable": 1, "proofMismatch": 0, "notCovered": 0}) == 2
    assert exit_code_for_summary({"proven": 4, "proofUnavailable": 2, "proofMismatch": 0, "notCovered": 0}) == 2
    assert exit_code_for_summary({"proven": 5, "proofUnavailable": 0, "proofMismatch": 1, "notCovered": 0}) == 3
    # mismatch wins over unavailable
    assert exit_code_for_summary({"proven": 3, "proofUnavailable": 2, "proofMismatch": 1, "notCovered": 0}) == 3
    # missing keys default to zero; notCovered never changes the exit code
    assert exit_code_for_summary({}) == 0
    assert exit_code_for_summary({"notCovered": 5}) == 0
    assert exit_code_for_summary({"proofUnavailable": 1}) == 2
    assert exit_code_for_summary({"proofUnavailable": 1, "proofMismatch": 2}) == 3
