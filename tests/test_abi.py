"""Tests for the minimal strict Solidity ABI layer."""
from __future__ import annotations

from typing import Any

import pytest
from helpers import abi_address, abi_file_info, abi_word

from tap21_verify.abi import (
    SEL_CPU_AT,
    SEL_CPU_COUNT,
    SEL_FILE_INFO,
    SEL_IMPLEMENTATION,
    SEL_IS_CPU,
    SEL_OWNER_OF,
    AbiError,
    cpu_at_call,
    cpu_count_call,
    decode_address_word,
    decode_file_info_return,
    decode_uint256,
    file_info_call,
    implementation_call,
    is_cpu_call,
    owner_of_call,
    selector,
)
from tap21_verify.errors import Reject
from tap21_verify.hex import to_hex

CONTAINER = "0x86ddaef00401e3f10418398d67d7189fc458ea95"

# ---------------------------------------------------------------------------
# Selectors and calldata
# ---------------------------------------------------------------------------


def test_selectors_match_canonical_values() -> None:
    assert to_hex(SEL_CPU_COUNT) == "0xa94da8a7"
    assert to_hex(SEL_CPU_AT) == "0x4bc7cbbd"
    assert to_hex(SEL_IS_CPU) == "0x5f5a364f"
    assert to_hex(SEL_OWNER_OF) == "0x6352211e"
    assert to_hex(SEL_IMPLEMENTATION) == "0x5c60da1b"
    assert to_hex(SEL_FILE_INFO) == "0x6c609107"
    assert len(SEL_CPU_COUNT) == 4
    # selector() is the first 4 bytes of keccak256(utf8(signature))
    assert selector("cpuCount()") == SEL_CPU_COUNT
    assert selector("transfer(address,uint256)") == bytes.fromhex("a9059cbb")


def test_no_argument_calls() -> None:
    assert cpu_count_call() == "0xa94da8a7"
    assert implementation_call() == "0x5c60da1b"


def test_uint_calls_encode_one_word() -> None:
    assert cpu_at_call(0) == "0x4bc7cbbd" + "00" * 32
    assert cpu_at_call(1) == "0x4bc7cbbd" + "00" * 31 + "01"
    assert cpu_at_call(4246) == "0x4bc7cbbd" + format(4246, "064x")
    assert owner_of_call(4246) == "0x6352211e" + format(4246, "064x")
    assert cpu_at_call((1 << 256) - 1) == "0x4bc7cbbd" + "ff" * 32
    assert owner_of_call((1 << 256) - 1) == "0x6352211e" + "ff" * 32
    for bad in (-1, 1 << 256, True, False, "1", None, 1.5):
        with pytest.raises(Exception) as excinfo:
            cpu_at_call(bad)  # type: ignore[arg-type]
        assert type(excinfo.value).__name__ == "Reject"
        with pytest.raises(Exception) as excinfo:
            owner_of_call(bad)  # type: ignore[arg-type]
        assert type(excinfo.value).__name__ == "Reject"


def test_address_calls_encode_one_word() -> None:
    expected = "0x5f5a364f" + "00" * 12 + CONTAINER[2:]
    assert is_cpu_call(CONTAINER) == expected
    # mixed-case input is normalized to lowercase hex
    mixed = "0x86DDAEF00401e3F10418398D67D7189FC458EA95"
    assert is_cpu_call(mixed) == expected
    assert is_cpu_call(bytes.fromhex(CONTAINER[2:])) == expected
    assert owner_of_call(0) == "0x6352211e" + "00" * 32
    for bad in ("0x1234", "no-prefix", 5, None, b"\x00" * 19, b"\x00" * 21):
        with pytest.raises(Reject):
            is_cpu_call(bad)  # type: ignore[arg-type]


def test_file_info_call_encoding() -> None:
    sel = "0x6c609107"
    for path in ("index.html", "", "a" * 32, "a" * 33, "caf\u00e9/\u4f60\u597d.html", "x" * 100):
        raw = path.encode("utf-8")
        padded = raw + bytes((-len(raw)) % 32)
        expected = (
            sel
            + "00" * 12
            + CONTAINER[2:]
            + format(64, "064x")
            + format(len(raw), "064x")
            + padded.hex()
        )
        got = file_info_call(CONTAINER, path)
        assert got == expected
        assert len(got[2:]) % 2 == 0
    # empty path has only the head and the zero length word
    empty = file_info_call(CONTAINER, "")
    assert empty == sel + "00" * 12 + CONTAINER[2:] + format(64, "064x") + "00" * 32
    # exactly 32-byte path has no extra padding word (4 selector bytes + 4 words)
    exactly = file_info_call(CONTAINER, "a" * 32)
    assert len(exactly) == 2 + 2 * (4 + 4 * 32)
    # mixed-case container is normalized
    mixed = "0x86DDAEF00401e3F10418398D67D7189FC458EA95"
    assert file_info_call(mixed, "index.html") == file_info_call(CONTAINER, "index.html")
    for bad in ("0x1234", "bad", None, 5):
        with pytest.raises(Reject):
            file_info_call(bad, "index.html")  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Decoders
# ---------------------------------------------------------------------------


def test_decode_uint256_valid() -> None:
    assert decode_uint256("0x" + "00" * 32) == 0
    assert decode_uint256("0x" + "00" * 31 + "01") == 1
    assert decode_uint256("0x" + "ff" * 32) == (1 << 256) - 1
    assert decode_uint256("0x" + "AB" * 32) == int("ab" * 32, 16)
    assert decode_uint256(bytes.fromhex("00" * 31 + "2a")) == 42
    assert decode_uint256(bytearray(bytes(31) + b"\x07")) == 7


@pytest.mark.parametrize(
    "bad",
    [
        "0x",  # empty
        "0x" + "00" * 31,  # 31 bytes
        "0x" + "00" * 33,  # 33 bytes
        "0x" + "0" * 63,  # odd length
        "00" * 32,  # missing 0x
        "0X" + "00" * 32,  # uppercase prefix
        "0x" + "zz" * 32,  # non-hex
        0,
        None,
        ["0x" + "00" * 32],
        b"\x00" * 31,
        b"\x00" * 33,
    ],
)
def test_decode_uint256_rejects_malformed(bad: Any) -> None:
    with pytest.raises(AbiError):
        decode_uint256(bad)


def test_decode_address_word() -> None:
    good = abi_address(CONTAINER)
    assert decode_address_word(good) == CONTAINER
    mixed = "0x86DDAEF00401e3F10418398D67D7189FC458EA95"
    assert decode_address_word(abi_address(mixed)) == CONTAINER
    assert decode_address_word(abi_word(0)) == "0x" + "00" * 20
    assert decode_address_word(abi_word((1 << 160) - 1)) == "0x" + "ff" * 20
    assert decode_address_word(bytes.fromhex(good[2:])) == CONTAINER
    # any bit in the upper 96 bits makes the word not an address
    for bit in (160, 161, 200, 255):
        with pytest.raises(AbiError, match="upper 96 bits"):
            decode_address_word(abi_word((1 << bit) | int(CONTAINER, 16)))
    with pytest.raises(AbiError, match="expected one 32-byte word"):
        decode_address_word("0x" + "00" * 31)
    with pytest.raises(AbiError):
        decode_address_word("not-hex")


def _file_info_bytes(info: dict[str, Any], *, offset: int = 160, pad_byte: bytes = b"\x00") -> bytes:
    raw = info["contentType"].encode("utf-8")
    padded = raw + bytes((-len(raw)) % 32)
    head = (
        int(info["size"]).to_bytes(32, "big")
        + offset.to_bytes(32, "big")
        + bytes.fromhex(info["sha256Hash"][2:])
        + int(info["updatedAt"]).to_bytes(32, "big")
        + int(info["chunkCount"]).to_bytes(32, "big")
    )
    return head + len(raw).to_bytes(32, "big") + padded


INFO: dict[str, Any] = {
    "size": 19770,
    "updatedAt": 1789981231,
    "sha256Hash": "0x" + "ab" * 32,
    "chunkCount": 3,
    "contentType": "text/html; charset=utf-8",
}


def test_decode_file_info_return_happy() -> None:
    assert decode_file_info_return(abi_file_info(INFO)) == INFO
    assert decode_file_info_return(bytes.fromhex(abi_file_info(INFO)[2:])) == INFO
    assert decode_file_info_return(bytearray(_file_info_bytes(INFO))) == INFO
    # upper-case SHA-256 hex from the RPC is normalized to lowercase
    upper = dict(INFO, sha256Hash="0x" + "AB" * 32)
    assert decode_file_info_return(abi_file_info(upper)) == INFO


@pytest.mark.parametrize(
    "content_type",
    ["", "a", "text/plain", "text/html; charset=utf-8", "x" * 32, "x" * 33, "caf\u00e9", "\u4f60\u597d" * 20],
)
def test_decode_file_info_return_string_variants(content_type: str) -> None:
    info = dict(INFO, contentType=content_type)
    assert decode_file_info_return(abi_file_info(info)) == info


def test_decode_file_info_return_field_bounds() -> None:
    info = dict(INFO, size=(1 << 32) - 1, updatedAt=(1 << 40) - 1, chunkCount=(1 << 256) - 1)
    assert decode_file_info_return(abi_file_info(info)) == info
    zero = dict(INFO, size=0, updatedAt=0, chunkCount=0, contentType="")
    assert decode_file_info_return(abi_file_info(zero)) == zero
    # size overflows uint32
    raw = bytearray(_file_info_bytes(INFO))
    raw[0:32] = (1 << 32).to_bytes(32, "big")
    with pytest.raises(AbiError, match="uint32"):
        decode_file_info_return(bytes(raw))
    # updatedAt overflows uint40
    raw = bytearray(_file_info_bytes(INFO))
    raw[96:128] = (1 << 40).to_bytes(32, "big")
    with pytest.raises(AbiError, match="uint40"):
        decode_file_info_return(bytes(raw))


def test_decode_file_info_return_canonical_layout_checks() -> None:
    base = _file_info_bytes(INFO)
    # invalid inputs
    for bad in (None, 5, "0x", "0x1234", b"\x00" * 10):
        with pytest.raises(AbiError):
            decode_file_info_return(bad)
    # shorter than five head words
    with pytest.raises(AbiError, match="shorter than its five head words"):
        decode_file_info_return(base[:159])
    # five words only (no length word)
    with pytest.raises(AbiError, match="no string length word"):
        decode_file_info_return(base[:160])
    # non-canonical offset (offset points into head)
    with pytest.raises(AbiError, match="non-canonical string offset"):
        decode_file_info_return(_file_info_bytes(INFO, offset=128))
    with pytest.raises(AbiError, match="non-canonical string offset"):
        decode_file_info_return(_file_info_bytes(INFO, offset=0))
    # trailing bytes after the padded string
    with pytest.raises(AbiError, match="does not match the returned data size"):
        decode_file_info_return(base + b"\x00" * 32)
    with pytest.raises(AbiError, match="does not match the returned data size"):
        decode_file_info_return(base + b"\x00")
    # missing bytes inside the padded region
    with pytest.raises(AbiError, match="does not match the returned data size"):
        decode_file_info_return(base[:-1])
    # declared length crossing the padding boundary (24 + 9 = 33 -> needs 64 bytes)
    raw = bytearray(base)
    raw[160:192] = (len(INFO["contentType"]) + 9).to_bytes(32, "big")
    with pytest.raises(AbiError, match="does not match the returned data size"):
        decode_file_info_return(bytes(raw))
    # a length that still fits the padded word is canonical ABI: the NUL byte is data
    raw = bytearray(base)
    raw[160:192] = (len(INFO["contentType"]) + 1).to_bytes(32, "big")
    decoded = decode_file_info_return(bytes(raw))
    assert decoded["contentType"] == INFO["contentType"] + "\x00"


def test_decode_file_info_return_rejects_nonzero_padding_and_bad_utf8() -> None:
    # length 3 inside one padded word; padding byte at offset 160+32+3 must be zero
    info = dict(INFO, contentType="abc")
    raw = bytearray(_file_info_bytes(info))
    raw[-1] = 0x01
    with pytest.raises(AbiError, match="padding is not zero"):
        decode_file_info_return(bytes(raw))
    # invalid UTF-8 in the string payload
    raw = bytearray(_file_info_bytes(info))
    raw[160 + 32] = 0xFF
    with pytest.raises(AbiError, match="not valid UTF-8"):
        decode_file_info_return(bytes(raw))
    # length 0 with a trailing padded word is non-canonical (should have no tail)
    raw = bytearray(_file_info_bytes(dict(INFO, contentType="")))
    raw.extend(b"\x00" * 32)
    with pytest.raises(AbiError, match="does not match the returned data size"):
        decode_file_info_return(bytes(raw))
    # empty string with exact canonical size decodes
    raw = _file_info_bytes(dict(INFO, contentType=""))
    assert len(raw) == 6 * 32
    assert decode_file_info_return(raw)["contentType"] == ""
