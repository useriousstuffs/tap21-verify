"""Property-based tests (Hypothesis) for the pure parsing/encoding primitives.

These tests never touch the network: they exercise RLP, trie proofs, ABI
word encoding and the slot/quantity helpers with generated inputs.
"""
from __future__ import annotations

import contextlib

from helpers import MiniTrie
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from tap21_verify.errors import Reject
from tap21_verify.hex import encode_quantity, parse_quantity
from tap21_verify.layouts import slot_hex
from tap21_verify.rlp import decode_rlp, encode_rlp
from tap21_verify.session import HeadObservation, Observation, adopt_read, select_pin
from tap21_verify.trie import walk_proof
from tap21_verify.words import address_word, address_word_hex

settings(max_examples=25, suppress_health_check=[HealthCheck.function_scoped_fixture])

rlp_item = st.recursive(
    st.binary(max_size=4),
    lambda children: st.lists(children, max_size=3),
    max_leaves=4,
)

mapping = st.dictionaries(st.binary(min_size=1, max_size=4), st.binary(min_size=1, max_size=4), max_size=6)


@given(item=rlp_item)
def test_rlp_roundtrip(item: object) -> None:
    encoded = encode_rlp(item)
    assert isinstance(encoded, bytes)
    assert decode_rlp(encoded) == item


@given(data=st.binary())
def test_decode_rlp_garbage_only_rejects(data: bytes) -> None:
    with contextlib.suppress(Reject):
        decode_rlp(data)


@given(mapping=mapping)
def test_mini_trie_proof_roundtrip(mapping: dict[bytes, bytes]) -> None:
    trie = MiniTrie(dict(mapping))
    for key, value in mapping.items():
        proof = trie.proof(key)
        assert walk_proof(trie.root, key, proof) == value


@given(
    root=st.binary(max_size=8),
    key=st.binary(max_size=4),
    proof=st.lists(st.binary(min_size=1, max_size=4)),
    secure=st.booleans(),
)
def test_walk_proof_garbage_only_rejects(
    root: bytes, key: bytes, proof: list[bytes], secure: bool
) -> None:
    with contextlib.suppress(Reject):
        walk_proof(root, key, proof, secure)


@given(word=st.integers(min_value=0, max_value=(1 << 160) - 1))
def test_address_word_roundtrip(word: int) -> None:
    hexstr = address_word_hex(word)
    assert hexstr is not None and len(hexstr) == 42 and hexstr.startswith("0x")
    assert address_word(hexstr) == word.to_bytes(20, "big")


@given(slot=st.integers(min_value=0, max_value=(1 << 256) - 1))
def test_slot_hex_roundtrip(slot: int) -> None:
    text = slot_hex(slot)
    assert text.startswith("0x") and len(text) == 66
    assert int(text[2:], 16) == slot


@given(value=st.integers(min_value=0, max_value=(1 << 256) - 1))
def test_quantity_roundtrip(value: int) -> None:
    assert parse_quantity(encode_quantity(value)) == value


def test_select_pin_invariants() -> None:
    observations = [
        HeadObservation("a", 0, 100, 0.0),
        HeadObservation("b", 0, 105, 0.1),
    ]
    result = select_pin(observations, num_operators=2, max_pin_lag=1000)
    assert result.block is not None
    assert result.pin_lag == max(result.operator_heads.values()) - result.block
    assert result.block <= min(result.operator_heads.values()) - 2
    assert result.pin_lag <= 1000


def test_adopt_read_default_requires_two_operators() -> None:
    same = [Observation("a", 0, ("hex", "0x01")), Observation("b", 0, ("hex", "0x01"))]
    assert adopt_read(same, mode="default", num_operators=2).adopted is True
    single = [Observation("a", 0, ("hex", "0x01"))]
    # a client configured with a single operator may adopt that operator's answer
    assert adopt_read(single, mode="default", num_operators=1).adopted is True
    # ... but never with two operators configured
    assert adopt_read(single, mode="default", num_operators=2).adopted is False
