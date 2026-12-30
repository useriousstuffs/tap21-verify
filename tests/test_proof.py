"""Tests for EIP-1186 account and storage proof verification (TAP-21 §6)."""
from __future__ import annotations

from typing import Any

import pytest
from helpers import (
    EMPTY_CODE_HASH,
    AccountData,
    MiniTrie,
    StateBuilder,
    account_rlp,
    storage_leaf_word,
)

from tap21_verify.errors import InvalidProof, InvalidTrie, Reject
from tap21_verify.hex import to_hex
from tap21_verify.keccak import keccak256
from tap21_verify.proof import EMPTY_CODE_HASH as PROOF_EMPTY_CODE_HASH
from tap21_verify.proof import verify_account
from tap21_verify.trie import EMPTY_TRIE_ROOT

ADDR_A = bytes.fromhex("11" * 20)
ADDR_B = bytes.fromhex("22" * 20)
ADDR_MISSING = bytes.fromhex("33" * 20)
CODE_A = bytes.fromhex("aa" * 32)
CODE_B = bytes.fromhex("bb" * 32)


def _builder() -> StateBuilder:
    return StateBuilder(
        {
            ADDR_A: AccountData(
                nonce=7,
                balance=123456789,
                code_hash=CODE_A,
                storage={
                    0: 1,
                    1: 5,
                    2: (1 << 256) - 1,
                    3: 1 << 200,
                    4: 0x42,
                },
            ),
            ADDR_B: AccountData(nonce=0, balance=0, code_hash=EMPTY_CODE_HASH, storage={}),
        }
    )


def _answer_for(addr: bytes, storage: dict[int, int], code_hash: bytes = EMPTY_CODE_HASH) -> tuple[bytes, dict[str, Any]]:
    """State root and answer for one account with arbitrary raw storage leaves."""
    storage_items = {
        keccak256(slot.to_bytes(32, "big")): storage_leaf_word(word)
        for slot, word in storage.items()
        if word != 0
    }
    storage_trie = MiniTrie(storage_items)
    state_trie = MiniTrie(
        {keccak256(addr): account_rlp(1, 0, storage_trie.root, code_hash)}
    )
    root = state_trie.root
    slots = sorted(storage)
    entries = []
    for slot in slots:
        entries.append(
            {
                "key": hex(slot),
                "value": hex(storage.get(slot, 0)),
                "proof": [to_hex(n) for n in storage_trie.proof(keccak256(slot.to_bytes(32, "big")))],
            }
        )
    answer = {
        "address": to_hex(addr),
        "accountProof": [to_hex(n) for n in state_trie.proof(keccak256(addr))],
        "storageProof": entries,
    }
    return root, answer


def test_verify_existing_account_and_values() -> None:
    builder = _builder()
    slots = [0, 1, 2, 3, 4, 5, 6]
    answer = builder.get_proof(ADDR_A, slots)
    proof = verify_account(builder.state_root, ADDR_A, slots, answer)
    assert proof.address == ADDR_A
    assert proof.exists is True
    assert proof.nonce == 7
    assert proof.balance == 123456789
    assert proof.code_hash == CODE_A
    assert proof.storage_root != EMPTY_TRIE_ROOT
    assert proof.values == {0: 1, 1: 5, 2: (1 << 256) - 1, 3: 1 << 200, 4: 0x42, 5: 0, 6: 0}
    assert proof.word(3) == 1 << 200
    assert proof.word(99) is None
    # upper-case hex digits after a lowercase 0x prefix are accepted
    upper_root = "0x" + builder.state_root.hex().upper()
    upper_addr = "0x" + ADDR_A.hex().upper()
    assert verify_account(upper_root, upper_addr, [0], answer).values == {0: 1}
    assert verify_account(builder.state_root, ADDR_A, [0], answer).values == {0: 1}
    # the 0x prefix itself must be lowercase
    with pytest.raises(Reject):
        verify_account("0X" + builder.state_root.hex(), ADDR_A, [0], answer)
    with pytest.raises(Reject):
        verify_account(builder.state_root, "0X" + ADDR_A.hex(), [0], answer)
    # empty account (all fields zero) and no slots requested
    answer_b = builder.get_proof(ADDR_B, [])
    proof_b = verify_account(builder.state_root, ADDR_B, [], answer_b)
    assert proof_b.exists is True
    assert proof_b.nonce == 0 and proof_b.balance == 0
    assert proof_b.storage_root == EMPTY_TRIE_ROOT
    assert proof_b.code_hash == PROOF_EMPTY_CODE_HASH
    assert proof_b.values == {}


def test_account_proof_to_dict() -> None:
    builder = _builder()
    answer = builder.get_proof(ADDR_A, [0, 2])
    proof = verify_account(builder.state_root, ADDR_A, [0, 2], answer)
    doc = proof.to_dict()
    assert doc == {
        "address": to_hex(ADDR_A),
        "exists": True,
        "nonce": 7,
        "balance": 123456789,
        "storageRoot": to_hex(proof.storage_root),
        "codeHash": to_hex(CODE_A),
        "values": {0: "0x1", 2: hex((1 << 256) - 1)},
    }
    # values dict ordering is by slot; make sure to_dict does not leak internal state
    assert proof.values == {0: 1, 2: (1 << 256) - 1}


def test_absent_account_is_proven_with_zero_values() -> None:
    builder = _builder()
    answer = builder.get_proof(ADDR_MISSING, [0, 9])
    proof = verify_account(builder.state_root, ADDR_MISSING, [0, 9], answer)
    assert proof.exists is False
    assert proof.nonce == 0 and proof.balance == 0
    assert proof.storage_root == EMPTY_TRIE_ROOT
    assert proof.code_hash == EMPTY_CODE_HASH
    assert proof.values == {0: 0, 9: 0}

    # Empty state root: either no nodes or the RLP of the empty string proves absence.
    for account_proof in ([], ["0x80"]):
        answer = {
            "address": to_hex(ADDR_MISSING),
            "accountProof": account_proof,
            "storageHash": to_hex(EMPTY_TRIE_ROOT),
            "storageProof": [{"key": "0x0", "value": "0x0", "proof": []}],
        }
        proof = verify_account(EMPTY_TRIE_ROOT, ADDR_MISSING, [0], answer)
        assert proof.exists is False and proof.values == {0: 0}
        # Omitted address and storageHash fields are tolerated.
        del answer["address"]
        del answer["storageHash"]
        assert verify_account(EMPTY_TRIE_ROOT, ADDR_MISSING, [0], answer).values == {0: 0}


def test_claimed_address_must_match_when_present() -> None:
    builder = _builder()
    answer = builder.get_proof(ADDR_A, [0])
    answer["address"] = to_hex(ADDR_B)
    with pytest.raises(InvalidProof, match="another address"):
        verify_account(builder.state_root, ADDR_A, [0], answer)
    # non-string address field is ignored (TAP-21 §6 does not use it)
    answer["address"] = None
    assert verify_account(builder.state_root, ADDR_A, [0], answer).values == {0: 1}


def test_malformed_top_level_inputs() -> None:
    builder = _builder()
    root = builder.state_root
    for bad_answer in (None, [], "0x80", 1):
        with pytest.raises(InvalidProof, match="not a JSON object"):
            verify_account(root, ADDR_A, [], bad_answer)
    # malformed state root / address raise Reject
    with pytest.raises(Reject):
        verify_account("0x1234", ADDR_A, [], builder.get_proof(ADDR_A, []))
    with pytest.raises(Reject):
        verify_account(root, "0x1234", [], builder.get_proof(ADDR_A, []))
    # bad slots
    answer = builder.get_proof(ADDR_A, [])
    for bad_slots in ("0" * 64, b"\x00", 5, None, [True], [-1], [1 << 256], ["0"], [1.5]):
        with pytest.raises(InvalidProof):
            verify_account(root, ADDR_A, bad_slots, answer)  # type: ignore[arg-type]


def test_wrong_root_and_missing_or_extra_nodes_raise_reject() -> None:
    builder = _builder()
    answer = builder.get_proof(ADDR_A, [0])
    wrong_root = bytes([builder.state_root[0] ^ 1]) + builder.state_root[1:]
    with pytest.raises(InvalidTrie, match="does not hash"):
        verify_account(wrong_root, ADDR_A, [0], answer)
    # accountProof missing entirely or not a list
    for bad in (None, "0x80", 7):
        broken = dict(answer)
        broken["accountProof"] = bad
        with pytest.raises(Reject):
            verify_account(builder.state_root, ADDR_A, [0], broken)
    # truncated account proof
    broken = dict(answer)
    broken["accountProof"] = []
    with pytest.raises(InvalidTrie):
        verify_account(builder.state_root, ADDR_A, [0], broken)
    # extra unused account proof node
    broken = dict(answer)
    broken["accountProof"] = [*answer["accountProof"], answer["accountProof"][0]]
    with pytest.raises(InvalidTrie):
        verify_account(builder.state_root, ADDR_A, [0], broken)


def test_storage_proof_must_be_a_list_and_answer_each_slot_once() -> None:
    builder = _builder()
    base = builder.get_proof(ADDR_A, [0, 1])
    for bad in (None, {}, "0x0", 3):
        broken = dict(base)
        broken["storageProof"] = bad
        with pytest.raises(InvalidProof, match="storageProof is not a list"):
            verify_account(builder.state_root, ADDR_A, [0, 1], broken)

    # requested slot missing
    broken = dict(base)
    broken["storageProof"] = [base["storageProof"][0]]
    with pytest.raises(InvalidProof, match="exactly once"):
        verify_account(builder.state_root, ADDR_A, [0, 1], broken)

    # requested slot answered twice
    broken = dict(base)
    broken["storageProof"] = [base["storageProof"][0], base["storageProof"][0], base["storageProof"][1]]
    with pytest.raises(InvalidProof, match="exactly once"):
        verify_account(builder.state_root, ADDR_A, [0, 1], broken)

    # non-dict entries and non-number keys do not match
    broken = dict(base)
    broken["storageProof"] = ["junk", {"key": "0", "value": "0x1", "proof": []}, {"key": 0, "value": "0x1"}]
    with pytest.raises(InvalidProof, match="exactly once"):
        verify_account(builder.state_root, ADDR_A, [0, 1], broken)

    # unpadded / leading-zero slot keys match by numeric value
    prefix = "0x" + "0" * 60
    normalized = dict(base)
    for entry in normalized["storageProof"]:
        entry["key"] = prefix + entry["key"][2:].rjust(4, "0")
    assert verify_account(builder.state_root, ADDR_A, [0, 1], normalized).values == {0: 1, 1: 5}


def test_claimed_storage_values_must_match_proof() -> None:
    builder = _builder()
    base = builder.get_proof(ADDR_A, [0, 1])

    wrong = dict(base)
    wrong["storageProof"] = [dict(base["storageProof"][0], value="0x2"), base["storageProof"][1]]
    with pytest.raises(InvalidProof, match="claimed storage value"):
        verify_account(builder.state_root, ADDR_A, [0, 1], wrong)

    for bad_value in ("0x", "0X1", 1, None, "0x01x"):
        wrong = dict(base)
        wrong["storageProof"] = [dict(base["storageProof"][0], value=bad_value), base["storageProof"][1]]
        with pytest.raises(InvalidProof, match="claimed storage value"):
            verify_account(builder.state_root, ADDR_A, [0, 1], wrong)

    # leading zeros in a claimed storage value are accepted (TAP-21 numbers allow them)
    ok = dict(base)
    ok["storageProof"] = [dict(base["storageProof"][0], value="0x0001"), base["storageProof"][1]]
    assert verify_account(builder.state_root, ADDR_A, [0, 1], ok).values == {0: 1, 1: 5}


def test_storage_trie_proof_tampering_is_rejected() -> None:
    builder = _builder()
    base = builder.get_proof(ADDR_A, [0])
    entry = base["storageProof"][0]
    # remove the storage proof nodes
    broken = dict(base)
    broken["storageProof"] = [dict(entry, proof=[])]
    with pytest.raises(Reject):
        verify_account(builder.state_root, ADDR_A, [0], broken)
    # flip a byte in the storage proof
    nodes = [bytes.fromhex(n[2:]) for n in entry["proof"]]
    nodes[-1] = bytes([nodes[-1][0] ^ 1]) + nodes[-1][1:]
    broken = dict(base)
    broken["storageProof"] = [dict(entry, proof=[to_hex(n) for n in nodes])]
    with pytest.raises(Reject):
        verify_account(builder.state_root, ADDR_A, [0], broken)
    # storageProof not a list of hex nodes
    for bad_proof in (None, "0x80", [123]):
        broken = dict(base)
        broken["storageProof"] = [dict(entry, proof=bad_proof)]
        with pytest.raises(Reject):
            verify_account(builder.state_root, ADDR_A, [0], broken)


def test_storage_hash_claim_is_checked_when_present() -> None:
    builder = _builder()
    base = builder.get_proof(ADDR_A, [0])
    ok = dict(base)
    ok["storageHash"] = to_hex(verify_account(builder.state_root, ADDR_A, [0], base).storage_root)
    assert verify_account(builder.state_root, ADDR_A, [0], ok).values == {0: 1}
    bad = dict(base)
    bad["storageHash"] = "0x" + "00" * 32
    with pytest.raises(InvalidProof, match="storageHash differs"):
        verify_account(builder.state_root, ADDR_A, [0], bad)
    bad["storageHash"] = "not-hex"
    with pytest.raises(InvalidProof, match="storageHash differs"):
        verify_account(builder.state_root, ADDR_A, [0], bad)


def _single_account_answer(payload: bytes) -> tuple[bytes, dict[str, Any]]:
    addr = bytes.fromhex("66" * 20)
    trie = MiniTrie({keccak256(addr): payload})
    return trie.root, {
        "address": to_hex(addr),
        "accountProof": [to_hex(n) for n in trie.proof(keccak256(addr))],
        "storageProof": [],
    }


def test_account_rlp_field_validation_variants() -> None:
    from tap21_verify.rlp import encode_rlp

    addr_bytes = bytes.fromhex("66" * 20)
    root_ok = EMPTY_TRIE_ROOT
    code_ok = EMPTY_CODE_HASH

    cases: list[tuple[bytes, str]] = [
        # wrong field count / RLP shape
        (encode_rlp(b"abc"), "four-item list"),
        (encode_rlp([]), "four-item list"),
        (encode_rlp([b"", b"", b"", b"", b""]), "four-item list"),
        # non-string field
        (encode_rlp([b"", b"", [b"x"], code_ok]), "account fields must be strings"),
        # leading zero in nonce or balance
        (encode_rlp([b"\x00", b"", root_ok, code_ok]), "leading zero"),
        (encode_rlp([b"", b"\x00\x01", root_ok, code_ok]), "leading zero"),
        # root/code hash length
        (encode_rlp([b"\x01", b"", root_ok[:31], code_ok]), "must be 32 bytes"),
        (encode_rlp([b"\x01", b"", root_ok, code_ok[:31]]), "must be 32 bytes"),
        (encode_rlp([b"\x01", b"", root_ok + b"\x00", code_ok]), "must be 32 bytes"),
    ]
    for payload, message in cases:
        root, answer = _single_account_answer(payload)
        with pytest.raises(InvalidProof, match=message):
            verify_account(root, addr_bytes, [], answer)

    # Valid account RLP with zero and non-zero nonce/balance (minimal encodings).
    payload = encode_rlp([b"", b"", root_ok, code_ok])
    root, answer = _single_account_answer(payload)
    proof = verify_account(root, addr_bytes, [], answer)
    assert proof.nonce == 0 and proof.balance == 0
    payload = encode_rlp([b"\x01\x00", b"\x01\x00\x00", root_ok, code_ok])
    root, answer = _single_account_answer(payload)
    proof = verify_account(root, addr_bytes, [], answer)
    assert proof.nonce == 256 and proof.balance == 65536


@pytest.mark.parametrize(
    "storage_leaf_bytes",
    [
        b"\x80",  # RLP of empty string
        b"\x00",  # RLP of a zero byte
        b"\xa0" + b"\x01" * 32,  # RLP of 32 bytes
        b"\xe1" + b"\x01" * 33,  # RLP of 33 bytes (invalid for a storage word)
        b"\xc1\x01",  # RLP list, not a string
        b"\x81\x81",  # non-canonical? valid RLP of byte 0x81 actually (length 1, value >= 0x80)
        b"\x00\x01",  # trailing bytes after the RLP item -> invalid RLP
    ],
)
def test_invalid_storage_leaf_encodings_are_rejected(storage_leaf_bytes: bytes) -> None:
    addr = bytes.fromhex("77" * 20)
    slot = 5
    storage_trie = MiniTrie({keccak256(slot.to_bytes(32, "big")): storage_leaf_bytes})
    state_trie = MiniTrie({keccak256(addr): account_rlp(1, 0, storage_trie.root, EMPTY_CODE_HASH)})
    answer = {
        "address": to_hex(addr),
        "accountProof": [to_hex(n) for n in state_trie.proof(keccak256(addr))],
        "storageProof": [
            {
                "key": hex(slot),
                "value": "0x1",
                "proof": [to_hex(n) for n in storage_trie.proof(keccak256(slot.to_bytes(32, "big")))],
            }
        ],
    }
    with pytest.raises(Reject):
        verify_account(state_trie.root, addr, [slot], answer)


def test_storage_value_length_boundaries() -> None:
    # 1-byte and 32-byte non-zero values are valid; the maximum word proves.
    root, answer = _answer_for(ADDR_A, {1: 0x7F, 2: (1 << 256) - 1})
    proof = verify_account(root, ADDR_A, [1, 2], answer)
    assert proof.values == {1: 0x7F, 2: (1 << 256) - 1}
    # slot 0 is "0x0" and accepted as absent
    root, answer = _answer_for(ADDR_B, {})
    answer["storageProof"] = [{"key": "0x0", "value": "0x0", "proof": []}]
    assert verify_account(root, ADDR_B, [0], answer).values == {0: 0}
    # explicit "0x80" proof for an empty storage trie is accepted
    answer["storageProof"] = [{"key": "0x0", "value": "0x0", "proof": ["0x80"]}]
    assert verify_account(root, ADDR_B, [0], answer).values == {0: 0}
    # other non-empty proof for an empty trie is rejected
    answer["storageProof"] = [{"key": "0x0", "value": "0x0", "proof": ["0xc0"]}]
    with pytest.raises(Reject):
        verify_account(root, ADDR_B, [0], answer)
