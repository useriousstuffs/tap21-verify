"""Tests for strict hex/number helpers, canonical RLP and Merkle-Patricia proof walking."""
from __future__ import annotations

from typing import Any

import pytest
from helpers import MiniTrie

from tap21_verify.errors import InvalidRlp, InvalidTrie, Reject
from tap21_verify.hex import (
    decode_address,
    decode_hex,
    encode_quantity,
    hex_string_equals,
    is_address_string,
    is_hex_digits,
    is_hex_string,
    is_number,
    is_uint256,
    normalize_address,
    number_equals,
    parse_quantity,
    to_hex,
    word_hex,
)
from tap21_verify.keccak import keccak256
from tap21_verify.rlp import decode_rlp, encode_rlp, encoded_length, rlp_decode, rlp_encode
from tap21_verify.trie import EMPTY_TRIE_ROOT, walk_proof

# ---------------------------------------------------------------------------
# Keccak-256
# ---------------------------------------------------------------------------


def test_keccak_known_vectors() -> None:
    assert to_hex(keccak256(b"")) == "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert to_hex(keccak256(b"abc")) == "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    assert to_hex(keccak256(b"\x80")) == to_hex(EMPTY_TRIE_ROOT)
    assert (
        to_hex(keccak256(b"The quick brown fox jumps over the lazy dog"))
        == "0x4d741b6f1eb29cb2a9b9911c82f56fa8d73b04959d3d9d222895df6c0b28aa15"
    )
    # Inputs above the 136-byte rate absorb multiple blocks; length stays 32.
    for size in (135, 136, 137, 272, 1000):
        digest = keccak256(bytes(i & 0xFF for i in range(size)))
        assert len(digest) == 32
    assert keccak256(b"a" * 136) != keccak256(b"a" * 137)


# ---------------------------------------------------------------------------
# hex.py
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("", False),
        ("0", True),
        ("09aAfF", True),
        ("0x12", False),
        ("12g", False),
    ],
)
def test_is_hex_digits(value: str, expected: bool) -> None:
    assert is_hex_digits(value) is expected


def test_decode_hex_accepts_bytes_and_strict_strings() -> None:
    assert decode_hex(b"\x01\x02") == b"\x01\x02"
    assert decode_hex(bytearray(b"\x01\x02"), 2) == b"\x01\x02"
    assert decode_hex("0x") == b""
    assert decode_hex("0x00aBff") == b"\x00\xab\xff"
    assert decode_hex("0x00aBff", 3) == b"\x00\xab\xff"


@pytest.mark.parametrize(
    "value",
    [
        "0X00",  # uppercase prefix is not accepted
        "0x0",  # odd length
        "00",
        "0xzz",
        "0x 00",
        123,
        None,
        ["0x00"],
    ],
)
def test_decode_hex_rejects_malformed(value: object) -> None:
    with pytest.raises(Reject):
        decode_hex(value)


def test_decode_hex_rejects_wrong_length() -> None:
    with pytest.raises(Reject, match="expected 4 bytes"):
        decode_hex("0x0102", 4)
    with pytest.raises(Reject):
        decode_hex(b"\x01", 2)


def test_to_hex_lowercases() -> None:
    assert to_hex(b"\xAB\xcd") == "0xabcd"
    assert to_hex(b"") == "0x"


def test_is_hex_string_and_equals() -> None:
    assert is_hex_string("0x", 0)
    assert not is_hex_string("0x", 1)
    assert not is_hex_string("0x00", 0)
    assert is_hex_string("0x00", 1)
    assert is_hex_string("0x" + "ab" * 32, 32)
    assert is_hex_string("0x" + "AB" * 32, 32)
    assert not is_hex_string("0X" + "ab" * 32, 32)
    assert not is_hex_string("0x" + "ab" * 31, 32)
    assert not is_hex_string("0x" + "zz" * 32, 32)
    assert not is_hex_string(None, 32)
    assert not is_hex_string(123, 32)
    assert hex_string_equals("0x" + "AB" * 32, b"\xab" * 32)
    assert not hex_string_equals("0x" + "ab" * 31, b"\xab" * 32)
    assert not hex_string_equals(None, b"\xab")


def test_address_helpers() -> None:
    mixed = "0x68224F668083c29e9800Be2a646d42d18cedF7e2"
    assert decode_address(mixed) == bytes.fromhex("68224f668083c29e9800be2a646d42d18cedf7e2")
    assert normalize_address(mixed) == mixed.lower()
    assert normalize_address(bytes.fromhex("68" * 20)) == "0x" + "68" * 20
    assert is_address_string(mixed)
    assert not is_address_string("0x" + "68" * 19)
    assert not is_address_string("68224f668083c29e9800be2a646d42d18cedf7e2")
    with pytest.raises(Reject):
        normalize_address("0x1234")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("0x0", True),
        ("0x0000", True),
        ("0xAbCd", True),
        ("0x", False),
        ("0X1", False),
        ("1", False),
        ("0x1g", False),
        (" 0x1", False),
        (1, False),
        (None, False),
        (b"\x01", False),
    ],
)
def test_is_number(value: object, expected: bool) -> None:
    assert is_number(value) is expected


def test_number_equals() -> None:
    assert number_equals("0x0", 0)
    assert number_equals("0x0000", 0)
    assert number_equals("0x00007B", 123)
    assert number_equals("0x7b", 123)
    assert not number_equals("0x7c", 123)
    assert not number_equals("0x7b", -1)
    assert not number_equals("123", 123)
    assert not number_equals(123, 123)
    assert not number_equals("0x", 0)


def test_parse_and_encode_quantity() -> None:
    assert parse_quantity("0x0") == 0
    assert parse_quantity("0x0007b") == 123
    assert parse_quantity("0xABC") == 0xABC
    for bad in ("0x", "0X1", "12", 12, None, "0x1g", "0x 1"):
        with pytest.raises(Reject):
            parse_quantity(bad)
    assert encode_quantity(0) == "0x0"
    assert encode_quantity(124927736) == "0x7723ef8"
    for bad in (-1, True, False, 1.5, "1", None):
        with pytest.raises(ValueError):
            encode_quantity(bad)  # type: ignore[arg-type]
    for value in (0, 1, 255, 256, 2**64 - 1):
        assert parse_quantity(encode_quantity(value)) == value


def test_is_uint256_and_word_hex() -> None:
    assert is_uint256(0)
    assert is_uint256((1 << 256) - 1)
    assert not is_uint256(1 << 256)
    assert not is_uint256(-1)
    assert not is_uint256(True)
    assert not is_uint256(False)
    assert not is_uint256("0")
    assert word_hex(0) == "0x0"
    assert word_hex(1173) == "0x495"
    with pytest.raises(Reject):
        word_hex(1 << 256)
    with pytest.raises(Reject):
        word_hex(True)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# rlp.py
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("item", "encoded_hex"),
    [
        (b"", "0x80"),
        (b"\x00", "0x00"),
        (b"\x7f", "0x7f"),
        (b"\x80", "0x8180"),
        (b"dog", "0x83646f67"),
        ([], "0xc0"),
        ([b"cat", b"dog"], "0xc88363617483646f67"),
        ([b"a", [b"b", [b"c"]]], "0xc561c362c163"),
    ],
)
def test_rlp_known_encodings(item: Any, encoded_hex: str) -> None:
    assert to_hex(encode_rlp(item)) == encoded_hex
    assert decode_rlp(encoded_hex) == item


def test_rlp_long_strings_and_lists() -> None:
    # 55-byte payload still uses the short form; 56 bytes uses 0xb8 0x38.
    short = b"a" * 55
    encoded_short = encode_rlp(short)
    assert encoded_short[0] == 0xB7 and len(encoded_short) == 56
    assert decode_rlp(encoded_short) == short
    long = b"a" * 56
    assert encode_rlp(long)[:2] == b"\xb8\x38"
    assert len(long) == 56 and decode_rlp(encode_rlp(long)) == long
    longer = bytes(range(256))
    assert encode_rlp(longer)[:3] == b"\xb9\x01\x00"
    assert decode_rlp(encode_rlp(longer)) == longer

    # List payloads below/at/above the 56-byte boundary, with multi-byte lengths.
    small_list = [b"x" * 54]  # payload 1 + 54 = 55 bytes
    assert encode_rlp(small_list)[0] == 0xF7
    medium_list = [b"x" * 55]  # payload 1 + 55 = 56 bytes
    assert encode_rlp(medium_list)[:2] == b"\xf8\x38"
    big_list = [b"y" * 300, [b"z"]]
    assert encode_rlp(big_list)[:3] == b"\xf9\x01\x31"
    assert decode_rlp(encode_rlp(big_list)) == big_list
    # 3-byte length-of-length for a payload above 65535 bytes.
    huge = [b"q" * 70000]
    encoded = encode_rlp(huge)
    assert encoded[:4] == b"\xfa\x01\x11\x74"
    assert decode_rlp(encoded) == huge


def test_rlp_encoded_length_matches_encoding() -> None:
    samples: list[Any] = [
        b"",
        b"\x00",
        b"\x7f",
        b"\x80",
        b"a" * 55,
        b"a" * 56,
        [b"a", b"b" * 60, [[b"c"] * 30]],
        [b"x" * 70000],
        [[b""] * 60],
    ]
    for item in samples:
        assert encoded_length(item) == len(encode_rlp(item))
    with pytest.raises(InvalidRlp):
        encoded_length("not-an-item")  # type: ignore[arg-type]
    with pytest.raises(InvalidRlp):
        encoded_length([b"ok", 5])  # type: ignore[list-item]


def test_rlp_encode_rejects_non_items() -> None:
    with pytest.raises(TypeError):
        encode_rlp("text")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        encode_rlp([1])  # type: ignore[list-item]


def test_rlp_roundtrip_nested_and_bytes_inputs() -> None:
    item: Any = [b"", b"\x00\xff", [b"ab" * 40, [b"c", []]]]
    encoded = encode_rlp(item)
    assert decode_rlp(encoded) == item
    assert decode_rlp(bytearray(encoded)) == item
    assert rlp_decode(rlp_encode(item)) == item


def test_rlp_nesting_limit() -> None:
    item: Any = b"x"
    for _ in range(64):
        item = [item]
    encoded = encode_rlp(item)
    assert decode_rlp(encoded) == item
    deeper: Any = [item]
    with pytest.raises(InvalidRlp, match="nesting"):
        decode_rlp(encode_rlp(deeper))


@pytest.mark.parametrize(
    "encoded_hex",
    [
        "0x",  # no item
        "0x81",  # short string overruns input
        "0x8100",  # single byte below 0x80 must be encoded as itself
        "0x8180" "00",  # trailing byte after a valid item
        "0xb800",  # long string length-of-length 1 with leading zero
        "0xb801",  # long string claimed length 1 (< 56)
        "0xb838" + "61" * 10,  # long string overruns input
        "0xb9" "00" "38" + "61" * 56,  # leading zero in 2-byte string length
        "0xb9" "01",  # length-of-length overruns input
        "0xc1",  # list payload overruns input
        "0xc1" "81",  # child inside list overruns list
        "0xf800",  # long list leading zero
        "0xf801",  # long list payload length < 56
        "0xf838" + "61" * 10,  # long list overruns
        "0xf9" "01",  # list length-of-length overrun
        "0xc2c0c0c0",  # trailing bytes / overrun mix
    ],
)
def test_rlp_rejects_non_canonical_or_malformed(encoded_hex: str) -> None:
    with pytest.raises(InvalidRlp):
        decode_rlp(encoded_hex)


def test_rlp_decode_rejects_bad_outer_hex() -> None:
    for bad in ("0X80", "0x8", "80", "0xzz", 12, None):
        with pytest.raises(InvalidRlp):
            decode_rlp(bad)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# trie.py
# ---------------------------------------------------------------------------

TRIE_KEYS: dict[bytes, bytes] = {
    b"a": b"1",
    b"ab": b"2",
    b"abc": b"3",
    b"abd": b"4",
    b"\x00\xff\x10\x20": b"x" * 40,
    b"\x00\xff\x10\x21": b"y" * 5,
    b"\x10": b"long-value-" * 10,
    b"\x11": b"short",
}


def test_trie_walks_all_keys_plain_and_secure() -> None:
    trie = MiniTrie(TRIE_KEYS)
    secure_items = {keccak256(key): value for key, value in TRIE_KEYS.items()}
    secure = MiniTrie(secure_items)
    for key, value in TRIE_KEYS.items():
        proof = [to_hex(node) for node in trie.proof(key)]
        assert walk_proof(trie.root, key, proof) == value
        # bytes / bytearray inputs behave identically
        assert walk_proof(bytearray(trie.root), bytearray(key), [bytes(n) for n in trie.proof(key)]) == value
        hashed = keccak256(key)
        secure_proof = [to_hex(node) for node in secure.proof(hashed)]
        assert walk_proof(to_hex(secure.root), to_hex(hashed), secure_proof, secure=True) == value
        assert walk_proof(secure.root, hashed, secure.proof(hashed), secure=True) == value


def test_trie_proves_absence() -> None:
    trie = MiniTrie(TRIE_KEYS)
    secure = MiniTrie({keccak256(key): value for key, value in TRIE_KEYS.items()})
    for missing in (b"b", b"abcd", b"abe", b"ac", b"\x00\xff\x10\x22", b"\x00", b"\x12", b"\xff"):
        proof = [to_hex(node) for node in trie.proof(missing)]
        assert walk_proof(trie.root, missing, proof) is None
        assert walk_proof(trie.root, missing, proof, secure=False) is None
        hashed = keccak256(missing)
        secure_proof = [to_hex(node) for node in secure.proof(hashed)]
        assert walk_proof(secure.root, hashed, secure_proof, secure=True) is None


def test_trie_supports_embedded_nodes() -> None:
    # Two tiny leaves whose encoded nodes are below 32 bytes are embedded in the branch.
    embedded_items = {b"\x10": b"a", b"\x20": b"b"}
    embedded = MiniTrie(embedded_items)
    for key, value in embedded_items.items():
        raw_proof = embedded.proof(key)
        assert len(raw_proof) == 1  # only the root is a separate proof node
        assert walk_proof(embedded.root, key, [to_hex(n) for n in raw_proof]) == value
    # Prefix keys exercise branch values in plain tries and empty-path leaves.
    prefix_items = {b"\x12": b"v1", b"\x123": b"v2", b"\x1234": b"v3"}
    prefix_trie = MiniTrie(prefix_items)
    for key, value in prefix_items.items():
        proof = [to_hex(n) for n in prefix_trie.proof(key)]
        assert walk_proof(prefix_trie.root, key, proof) == value
    assert walk_proof(prefix_trie.root, b"\x124", [to_hex(n) for n in prefix_trie.proof(b"\x124")]) is None


def test_trie_empty_root() -> None:
    assert walk_proof(EMPTY_TRIE_ROOT, b"any", []) is None
    assert walk_proof(EMPTY_TRIE_ROOT, b"any", ["0x80"]) is None
    assert walk_proof(EMPTY_TRIE_ROOT, b"\x00" * 32, (), secure=True) is None
    with pytest.raises(InvalidTrie, match="empty trie"):
        walk_proof(EMPTY_TRIE_ROOT, b"any", ["0x80", "0x80"])
    with pytest.raises(InvalidTrie, match="empty trie"):
        walk_proof(EMPTY_TRIE_ROOT, b"any", ["0xc0"])


def test_trie_rejects_bad_arguments() -> None:
    trie = MiniTrie(TRIE_KEYS)
    proof = [to_hex(n) for n in trie.proof(b"a")]
    with pytest.raises(InvalidTrie, match="invalid trie root"):
        walk_proof("0x1234", b"a", proof)
    with pytest.raises(InvalidTrie, match="invalid trie key"):
        walk_proof(trie.root, "0x1", proof)
    with pytest.raises(InvalidTrie, match="secure-mode key"):
        walk_proof(trie.root, b"short", proof, secure=True)
    with pytest.raises(InvalidTrie, match="not a list"):
        walk_proof(trie.root, b"a", "0x80")
    with pytest.raises(InvalidTrie, match="not a list"):
        walk_proof(trie.root, b"a", None)
    with pytest.raises(InvalidTrie, match="invalid proof node"):
        walk_proof(trie.root, b"a", ["0xzz"])
    with pytest.raises(InvalidTrie, match="invalid proof node"):
        walk_proof(trie.root, b"a", [None])


def test_trie_rejects_tampering_and_extra_or_missing_nodes() -> None:
    trie = MiniTrie(TRIE_KEYS)
    key = b"\x00\xff\x10\x20"
    raw_proof = trie.proof(key)
    assert len(raw_proof) >= 2
    proof = [to_hex(n) for n in raw_proof]

    tampered = list(proof)
    node = bytearray(raw_proof[-1])
    node[-1] ^= 0x01
    tampered[-1] = to_hex(bytes(node))
    with pytest.raises(InvalidTrie, match="does not hash"):
        walk_proof(trie.root, key, tampered)

    with pytest.raises(InvalidTrie, match="proof ends"):
        walk_proof(trie.root, key, proof[:-1])
    with pytest.raises(InvalidTrie, match="unused proof nodes"):
        walk_proof(trie.root, key, [*proof, proof[0]])
    with pytest.raises(InvalidTrie, match="does not hash"):
        walk_proof(b"\x00" * 32, key, proof)


def _root_and_proof(node: Any, key: bytes = b"\x00") -> tuple[bytes, list[str]]:
    encoded = encode_rlp(node)
    return keccak256(encoded), [to_hex(encoded)]


def test_trie_rejects_structural_node_errors() -> None:
    # root hash does not commit to an RLP list
    encoded = encode_rlp(b"not-a-list")
    with pytest.raises(InvalidTrie, match="not an RLP list"):
        walk_proof(keccak256(encoded), b"\x00", [to_hex(encoded)])

    # a node with neither 2 nor 17 items
    root, proof = _root_and_proof([b"a"])
    with pytest.raises(InvalidTrie, match="neither 2 nor 17"):
        walk_proof(root, b"\x00", proof)

    # branch child with a length other than 0 or 32
    branch: list[Any] = [b""] * 17
    branch[0] = b"\x01"
    root, proof = _root_and_proof(branch)
    with pytest.raises(InvalidTrie, match="branch child has invalid length"):
        walk_proof(root, b"\x00", proof)

    # branch value slot must be a byte string
    branch = [b""] * 16 + [[]]
    root, proof = _root_and_proof(branch)
    with pytest.raises(InvalidTrie, match="branch value slot"):
        walk_proof(root, b"\x00", proof)

    # branch value in a secure trie at the end of the path: an extension consumes
    # all 64 nibbles of the 32-byte key and points to a branch holding a value.
    branch = [b""] * 16 + [b"value"]
    hp_full_path = b"\x00" + b"\x00" * 32  # even leaf-flag 0 + 64 path nibbles
    ext_node: list[Any] = [hp_full_path, branch]
    encoded_ext = encode_rlp(ext_node)
    with pytest.raises(InvalidTrie, match="branch value in a secure trie"):
        walk_proof(keccak256(encoded_ext), b"\x00" * 32, [to_hex(encoded_ext)], secure=True)

    # branch value encountered mid-path in a secure trie
    branch = [b""] * 17
    branch[16] = b"value"
    root, proof = _root_and_proof(branch)
    with pytest.raises(InvalidTrie, match="branch value in a secure trie"):
        walk_proof(root, b"\x00" * 32, proof, secure=True)

    # plain trie can return a branch value at the end of the path
    assert walk_proof(root, b"", proof) == b"value"

    # empty branch child means absence
    branch = [b""] * 17
    root, proof = _root_and_proof(branch)
    assert walk_proof(root, b"\x01", proof) is None

    # embedded node with a 32+ byte encoding is rejected
    big_child: list[Any] = [b"\x20", b"x" * 40]
    branch = [b""] * 17
    branch[0] = big_child
    root, proof = _root_and_proof(branch)
    with pytest.raises(InvalidTrie, match="embedded node encoding"):
        walk_proof(root, b"\x00", proof)

    # branch child string whose length is neither 0 nor 32
    branch = [b""] * 17
    branch[0] = b"\x01\x02"
    root, proof = _root_and_proof(branch)
    with pytest.raises(InvalidTrie, match="branch child has invalid length"):
        walk_proof(root, b"\x00", proof)


def test_trie_rejects_bad_path_and_leaf_nodes() -> None:
    # two-item node whose path is not a byte string
    root, proof = _root_and_proof([[], b"v"])
    with pytest.raises(InvalidTrie, match="node path is not a non-empty string"):
        walk_proof(root, b"\x00", proof)

    # empty encoded path
    root, proof = _root_and_proof([b"", b"v"])
    with pytest.raises(InvalidTrie, match="node path is not a non-empty string"):
        walk_proof(root, b"\x00", proof)

    # hex-prefix flag above 3 (byte 0x40 in a leaf position)
    root, proof = _root_and_proof([b"\x40", b"v"])
    with pytest.raises(InvalidTrie, match="hex-prefix flag"):
        walk_proof(root, b"\x00", proof)

    # even-length path with a non-zero padding nibble
    root, proof = _root_and_proof([b"\x01", b"v"])
    with pytest.raises(InvalidTrie, match="non-zero padding"):
        walk_proof(root, b"\x00", proof)

    # non-byte path item
    root, proof = _root_and_proof([[b"\x20"], b"v"])
    with pytest.raises(InvalidTrie, match="node path is not a non-empty string"):
        walk_proof(root, b"\x00", proof)

    # leaf value must be a non-empty string
    root, proof = _root_and_proof([b"\x20", b""])
    with pytest.raises(InvalidTrie, match="leaf value"):
        walk_proof(root, b"\x00", proof)
    root, proof = _root_and_proof([b"\x20", []])
    with pytest.raises(InvalidTrie, match="leaf value"):
        walk_proof(root, b"\x00", proof)

    # extension with an empty path (flag 0, padding 0)
    root, proof = _root_and_proof([b"\x00", b"\x00" * 32])
    with pytest.raises(InvalidTrie, match="extension has an empty path"):
        walk_proof(root, b"\x00", proof)

    # extension child reference must be a 32-byte hash or an embedded list
    root, proof = _root_and_proof([b"\x10", b"\x01\x02"])
    with pytest.raises(InvalidTrie, match="not 32 bytes"):
        walk_proof(root, b"\x00", proof)

    # secure leaf with a path length different from the remaining key
    root, proof = _root_and_proof([b"\x20", b"v"])
    with pytest.raises(InvalidTrie, match="secure leaf path length"):
        walk_proof(root, b"\x00" * 32, proof, secure=True)
    # plain leaf whose path is a proper prefix of the remaining key is absence
    assert walk_proof(root, b"\x00", [to_hex(encode_rlp([b"\x20", b"v"]))]) is None
