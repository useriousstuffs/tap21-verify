"""Tests for the chain registry and TAP-21 §7.2-§7.5 layout gates."""
from __future__ import annotations

from dataclasses import FrozenInstanceError
from typing import Any

import pytest
from helpers import EMPTY_CODE_HASH, build_capture, default_site

from tap21_verify.chains import CHAINS, SUPPORTED_CHAIN_IDS, ChainSpec, get_chain
from tap21_verify.decode import evaluate_capture
from tap21_verify.errors import ConfigurationError
from tap21_verify.gates import GateCheck, GateResults, evaluate_gates
from tap21_verify.hex import to_hex
from tap21_verify.layouts import (
    BEACON_IMPLEMENTATION_SLOT,
    BEACON_SLOT,
    IMPLEMENTATION_SLOT,
)
from tap21_verify.proof import AccountProof
from tap21_verify.trie import EMPTY_TRIE_ROOT

# ---------------------------------------------------------------------------
# chains.py
# ---------------------------------------------------------------------------


def test_registry_membership() -> None:
    assert SUPPORTED_CHAIN_IDS == (56, 8453, 196)
    assert set(CHAINS) == {56, 8453, 196}
    assert get_chain(56) is CHAINS[56]
    assert get_chain(8453) is CHAINS[8453]
    assert get_chain(196) is CHAINS[196]


def test_chain_specs_basic_fields() -> None:
    bsc = get_chain(56)
    assert (bsc.name, bsc.short_name, bsc.finality_tag, bsc.max_pin_lag) == (
        "BNB Smart Chain",
        "bnb",
        "finalized",
        400,
    )
    base = get_chain(8453)
    assert (base.name, base.short_name, base.finality_tag, base.max_pin_lag) == ("Base", "base", "safe", 150)
    xlayer = get_chain(196)
    assert (xlayer.name, xlayer.short_name, xlayer.finality_tag, xlayer.max_pin_lag) == (
        "X Layer",
        "xlayer",
        "safe",
        300,
    )


def test_chain_specs_are_normalized_and_frozen() -> None:
    for chain_id, spec in CHAINS.items():
        assert isinstance(spec, ChainSpec) and spec.chain_id == chain_id
        for address in (
            spec.factory,
            spec.factory_implementation,
            spec.site_store,
            spec.site_store_implementation,
            spec.beacon,
            spec.beacon_implementation,
        ):
            assert address == address.lower()
            assert len(address) == 42 and address.startswith("0x")
        for digest in (spec.processor_code_hash, spec.beacon_code_hash):
            assert digest == digest.lower()
            assert len(digest) == 66 and digest.startswith("0x")
        with pytest.raises(FrozenInstanceError):
            spec.max_pin_lag = 1  # type: ignore[misc]


def test_chain_contracts_match_vectors(layouts_doc: dict[str, Any]) -> None:
    for record in layouts_doc["chains"]:
        spec = get_chain(record["chainId"])
        contracts = record["contracts"]
        assert spec.factory == contracts["factory"].lower()
        assert spec.site_store == contracts["siteStore"].lower()
        assert spec.beacon == contracts["beacon"].lower()
        gates = record["gates"]
        assert spec.factory_implementation == gates["factoryImplementation"]["required"]
        assert spec.site_store_implementation == gates["siteStoreImplementation"]["required"]
        assert spec.processor_code_hash == gates["processorCodeHash"]["required"]
        assert spec.beacon == gates["processorBeacon"]["required"]
        assert spec.beacon_implementation == gates["beaconImplementation"]["required"]


def test_bsc_and_xlayer_shared_reference_constants() -> None:
    bsc, base = get_chain(56), get_chain(8453)
    assert bsc.processor_code_hash != base.processor_code_hash
    assert bsc.beacon_code_hash != base.beacon_code_hash
    assert bsc.beacon != base.beacon
    assert bsc.factory != base.factory
    # X Layer uses the same OP-stack contracts as Base in the pinned TAP.
    assert get_chain(196) == ChainSpec(
        chain_id=196,
        name="X Layer",
        short_name="xlayer",
        finality_tag="safe",
        max_pin_lag=300,
        factory=base.factory,
        factory_implementation=base.factory_implementation,
        site_store=base.site_store,
        site_store_implementation=base.site_store_implementation,
        processor_code_hash=base.processor_code_hash,
        beacon=base.beacon,
        beacon_code_hash=base.beacon_code_hash,
        beacon_implementation=base.beacon_implementation,
    )


@pytest.mark.parametrize("bad", [0, 1, 55, 137, 84531, 1960, "56", None, True, False, 56.0, [56]])
def test_get_chain_rejects_unknown_ids(bad: Any) -> None:
    with pytest.raises(ConfigurationError, match="unsupported chain id"):
        get_chain(bad)


# ---------------------------------------------------------------------------
# gates.py helpers
# ---------------------------------------------------------------------------


def _proof(
    *,
    code_hash: bytes = EMPTY_CODE_HASH,
    values: dict[int, int] | None = None,
    exists: bool = True,
) -> AccountProof:
    return AccountProof(
        address=bytes.fromhex("11" * 20),
        exists=exists,
        nonce=1,
        balance=0,
        storage_root=EMPTY_TRIE_ROOT,
        code_hash=code_hash,
        values=dict(values or {}),
    )


def _addr_int(address: str) -> int:
    return int(address, 16)


def _happy_proofs(chain: ChainSpec) -> dict[str, AccountProof]:
    return {
        "factory": _proof(values={IMPLEMENTATION_SLOT: _addr_int(chain.factory_implementation)}),
        "site_store": _proof(values={IMPLEMENTATION_SLOT: _addr_int(chain.site_store_implementation)}),
        "processor": _proof(
            code_hash=bytes.fromhex(chain.processor_code_hash[2:]),
            values={BEACON_SLOT: _addr_int(chain.beacon)},
        ),
        "beacon": _proof(
            code_hash=bytes.fromhex(chain.beacon_code_hash[2:]),
            values={BEACON_IMPLEMENTATION_SLOT: _addr_int(chain.beacon_implementation)},
        ),
    }


def _evaluate(chain: ChainSpec, **overrides: AccountProof | None) -> GateResults:
    proofs = _happy_proofs(chain)
    proofs.update(overrides)
    return evaluate_gates(
        chain,
        factory=proofs["factory"],
        site_store=proofs["site_store"],
        processor=proofs["processor"],
        beacon=proofs["beacon"],
    )


# ---------------------------------------------------------------------------
# gates.py
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("chain_id", [56, 8453, 196])
def test_all_gates_hold_with_valid_proofs(chain_id: int) -> None:
    chain = get_chain(chain_id)
    gates = _evaluate(chain)
    assert gates.factory_holds is True
    assert gates.site_store_holds is True
    assert gates.beacon_holds is True
    assert gates.processor_holds is True
    doc = gates.to_dict()
    assert list(doc) == [
        "factoryImplementation",
        "siteStoreImplementation",
        "processorCodeHash",
        "processorBeacon",
        "beaconImplementation",
    ]
    assert doc["factoryImplementation"] == {
        "proven": chain.factory_implementation,
        "required": chain.factory_implementation,
        "holds": True,
    }
    assert doc["siteStoreImplementation"]["proven"] == chain.site_store_implementation
    assert doc["processorCodeHash"]["proven"] == chain.processor_code_hash
    assert doc["processorBeacon"]["proven"] == chain.beacon
    assert doc["beaconImplementation"]["proven"] == chain.beacon_implementation
    assert all(entry["holds"] is True for entry in doc.values())


def test_all_gates_fail_without_proofs() -> None:
    chain = get_chain(56)
    gates = evaluate_gates(chain, factory=None, site_store=None, processor=None, beacon=None)
    doc = gates.to_dict()
    assert doc["factoryImplementation"] == {
        "proven": None,
        "required": chain.factory_implementation,
        "holds": False,
    }
    assert doc["siteStoreImplementation"] == {
        "proven": None,
        "required": chain.site_store_implementation,
        "holds": False,
    }
    assert doc["processorCodeHash"] == {"proven": None, "required": chain.processor_code_hash, "holds": False}
    assert doc["processorBeacon"] == {"proven": None, "required": chain.beacon, "holds": False}
    assert doc["beaconImplementation"] == {
        "proven": None,
        "required": chain.beacon_implementation,
        "holds": False,
    }
    assert not gates.factory_holds and not gates.site_store_holds
    assert not gates.beacon_holds and not gates.processor_holds


@pytest.mark.parametrize("chain_id", [56, 8453])
def test_factory_gate_variants(chain_id: int) -> None:
    chain = get_chain(chain_id)
    other = get_chain(8453 if chain_id == 56 else 56).factory_implementation
    # wrong implementation: proven is reported, holds is False
    gates = _evaluate(chain, factory=_proof(values={IMPLEMENTATION_SLOT: _addr_int(other)}))
    assert gates.factory_implementation == GateCheck(proven=other, required=chain.factory_implementation, holds=False)
    assert gates.factory_holds is False
    # the other gates are unaffected
    assert gates.site_store_holds and gates.processor_holds and gates.beacon_holds
    # zero word is the zero address, not the required implementation
    gates = _evaluate(chain, factory=_proof(values={IMPLEMENTATION_SLOT: 0}))
    assert gates.factory_implementation.proven == "0x" + "00" * 20
    assert gates.factory_implementation.holds is False
    # non-address word (upper 96 bits set) is not an address
    gates = _evaluate(chain, factory=_proof(values={IMPLEMENTATION_SLOT: (1 << 255) | _addr_int(chain.factory)}))
    assert gates.factory_implementation.proven is None
    assert gates.factory_implementation.holds is False
    # missing slot
    gates = _evaluate(chain, factory=_proof(values={}))
    assert gates.factory_implementation.proven is None
    assert gates.factory_implementation.holds is False


@pytest.mark.parametrize("chain_id", [56, 8453])
def test_site_store_gate_variants(chain_id: int) -> None:
    chain = get_chain(chain_id)
    wrong = "0x" + "12" * 20
    gates = _evaluate(chain, site_store=_proof(values={IMPLEMENTATION_SLOT: _addr_int(wrong)}))
    assert gates.site_store_implementation == GateCheck(
        proven=wrong, required=chain.site_store_implementation, holds=False
    )
    assert gates.site_store_holds is False
    assert gates.factory_holds and gates.processor_holds
    gates = _evaluate(chain, site_store=_proof(values={IMPLEMENTATION_SLOT: 1 << 200}))
    assert gates.site_store_implementation.proven is None
    assert gates.site_store_implementation.holds is False
    gates = _evaluate(chain, site_store=_proof(values={}))
    assert gates.site_store_implementation.holds is False


def test_processor_gate_variants() -> None:
    chain = get_chain(56)
    wrong_code = b"\xab" * 32
    # wrong runtime code hash
    gates = _evaluate(chain, processor=_proof(code_hash=wrong_code, values={BEACON_SLOT: _addr_int(chain.beacon)}))
    assert gates.processor_code_hash == GateCheck(
        proven=to_hex(wrong_code), required=chain.processor_code_hash, holds=False
    )
    assert gates.processor_beacon.holds is True
    assert gates.processor_holds is False  # needs all three
    assert gates.beacon_holds is True

    # missing / wrong beacon slot
    gates = _evaluate(
        chain,
        processor=_proof(
            code_hash=bytes.fromhex(chain.processor_code_hash[2:]),
            values={BEACON_SLOT: _addr_int(get_chain(8453).beacon)},
        ),
    )
    assert gates.processor_code_hash.holds is True
    assert gates.processor_beacon == GateCheck(
        proven=get_chain(8453).beacon, required=chain.beacon, holds=False
    )
    assert gates.processor_holds is False

    gates = _evaluate(chain, processor=None)
    assert gates.processor_code_hash.proven is None
    assert gates.processor_beacon.proven is None
    assert gates.processor_holds is False


def test_beacon_gate_requires_implementation_and_code_hash() -> None:
    chain = get_chain(56)
    # wrong implementation value
    wrong = "0x" + "34" * 20
    gates = _evaluate(
        chain,
        beacon=_proof(
            code_hash=bytes.fromhex(chain.beacon_code_hash[2:]),
            values={BEACON_IMPLEMENTATION_SLOT: _addr_int(wrong)},
        ),
    )
    assert gates.beacon_implementation == GateCheck(
        proven=wrong, required=chain.beacon_implementation, holds=False
    )
    assert gates.beacon_holds is False
    assert gates.processor_holds is False  # full processor gate includes beaconImplementation

    # correct slot value, wrong beacon runtime code hash
    gates = _evaluate(
        chain,
        beacon=_proof(
            code_hash=b"\xcd" * 32,
            values={BEACON_IMPLEMENTATION_SLOT: _addr_int(chain.beacon_implementation)},
        ),
    )
    assert gates.beacon_implementation == GateCheck(
        proven=chain.beacon_implementation, required=chain.beacon_implementation, holds=False
    )
    assert gates.beacon_holds is False
    assert gates.processor_holds is False

    # missing implementation slot
    gates = _evaluate(
        chain,
        beacon=_proof(code_hash=bytes.fromhex(chain.beacon_code_hash[2:]), values={}),
    )
    assert gates.beacon_implementation.proven is None
    assert gates.beacon_implementation.holds is False

    # non-address word in the slot (bit 160 is inside the upper 96 bits)
    gates = _evaluate(
        chain,
        beacon=_proof(
            code_hash=bytes.fromhex(chain.beacon_code_hash[2:]),
            values={BEACON_IMPLEMENTATION_SLOT: (1 << 160) | _addr_int(chain.beacon_implementation)},
        ),
    )
    assert gates.beacon_implementation.proven is None
    assert gates.beacon_implementation.holds is False

    # beacon proof absent entirely
    gates = _evaluate(chain, beacon=None)
    assert gates.beacon_implementation.proven is None
    assert gates.beacon_implementation.holds is False
    assert gates.processor_holds is False


def test_processor_holds_truth_table() -> None:
    chain = get_chain(56)
    code = bytes.fromhex(chain.processor_code_hash[2:])
    beacon_code = bytes.fromhex(chain.beacon_code_hash[2:])
    good_proc = {"code_hash": code, "values": {BEACON_SLOT: _addr_int(chain.beacon)}}
    good_beacon = {"code_hash": beacon_code, "values": {BEACON_IMPLEMENTATION_SLOT: _addr_int(chain.beacon_implementation)}}
    bad_code = {"code_hash": b"\x00" * 32, "values": good_proc["values"]}
    bad_slot = {"code_hash": code, "values": {BEACON_SLOT: 0}}
    bad_beacon = {"code_hash": b"\x00" * 32, "values": good_beacon["values"]}
    assert _evaluate(chain, processor=_proof(**good_proc), beacon=_proof(**good_beacon)).processor_holds
    assert not _evaluate(chain, processor=_proof(**bad_code), beacon=_proof(**good_beacon)).processor_holds
    assert not _evaluate(chain, processor=_proof(**bad_slot), beacon=_proof(**good_beacon)).processor_holds
    assert not _evaluate(chain, processor=_proof(**good_proc), beacon=_proof(**bad_beacon)).processor_holds


def test_gate_check_to_dict_shape() -> None:
    check = GateCheck(proven="0xabc", required="0xdef", holds=False)
    assert check.to_dict() == {"proven": "0xabc", "required": "0xdef", "holds": False}
    assert GateCheck(proven=None, required="0xdef", holds=False).to_dict() == {
        "proven": None,
        "required": "0xdef",
        "holds": False,
    }


def test_evaluate_capture_factory_gate_failure() -> None:
    parts = default_site(factory_impl="0x" + "99" * 20)
    report = evaluate_capture(build_capture(parts))
    gates = report["gates"]
    assert gates["factoryImplementation"]["holds"] is False
    assert gates["siteStoreImplementation"]["holds"] is True
    assert gates["processorCodeHash"]["holds"] is True
    assert gates["processorBeacon"]["holds"] is True
    assert gates["beaconImplementation"]["holds"] is True
    # failed factory gate yields proof-unavailable, never proven, for its reads
    reads = {entry["read"]: entry for entry in report["reads"]}
    for read in ("cpuCount", "cpuAt", "isCPU"):
        assert reads[read]["outcome"] == "proof-unavailable"
        assert reads[read]["reason"] == "gate-failed"
        assert reads[read]["proven"] is None
    # independent gates still classify normally
    assert reads["fileInfo"]["outcome"] == "proven"
    assert reads["ownerOf"]["outcome"] == "proven"
    assert reads["beaconImplementation"]["outcome"] == "proven"
    assert report["summary"] == {"proven": 3, "proofUnavailable": 3, "proofMismatch": 0, "notCovered": 0}


def test_evaluate_capture_processor_gate_failure_cascades() -> None:
    parts = default_site(processor_code_hash="0x" + "11" * 32)
    report = evaluate_capture(build_capture(parts))
    gates = report["gates"]
    assert gates["processorCodeHash"]["holds"] is False
    assert gates["beaconImplementation"]["holds"] is True
    reads = {entry["read"]: entry for entry in report["reads"]}
    assert reads["ownerOf"]["outcome"] == "proof-unavailable"
    assert reads["ownerOf"]["reason"] == "gate-failed"
    assert reads["ownerOf"]["proven"] is None
    for read in ("cpuCount", "cpuAt", "isCPU", "fileInfo", "beaconImplementation"):
        assert reads[read]["outcome"] == "proven"
    assert report["summary"] == {"proven": 5, "proofUnavailable": 1, "proofMismatch": 0, "notCovered": 0}


def test_evaluate_capture_beacon_gate_failure_cascades_to_owner() -> None:
    # A wrong beacon implementation fails beaconImplementation AND the full
    # §7.5 processor gate (which includes beaconImplementation).
    parts = default_site(beacon_impl="0x" + "88" * 20)
    report = evaluate_capture(build_capture(parts))
    gates = report["gates"]
    assert gates["beaconImplementation"]["holds"] is False
    assert gates["processorCodeHash"]["holds"] is True
    assert gates["processorBeacon"]["holds"] is True
    reads = {entry["read"]: entry for entry in report["reads"]}
    for read in ("ownerOf", "beaconImplementation"):
        assert reads[read]["outcome"] == "proof-unavailable"
        assert reads[read]["reason"] == "gate-failed"
        assert reads[read]["proven"] is None
    for read in ("cpuCount", "cpuAt", "isCPU", "fileInfo"):
        assert reads[read]["outcome"] == "proven"
    assert report["summary"] == {"proven": 4, "proofUnavailable": 2, "proofMismatch": 0, "notCovered": 0}
