"""Tests for TAP-21 §7 storage-slot arithmetic and fileInfo decoding."""
from __future__ import annotations

from typing import Any

import pytest

from tap21_verify.errors import ConfigurationError, LayoutError, LayoutUnavailable, Reject
from tap21_verify.hex import to_hex
from tap21_verify.keccak import keccak256
from tap21_verify.layouts import (
    BEACON_IMPLEMENTATION_SLOT,
    BEACON_SLOT,
    CPU_COUNT_SLOT,
    IMPLEMENTATION_SLOT,
    MAX_CONTENT_CHUNKS,
    MODULUS,
    OWNER_OF_MAPPING_SLOT,
    LayoutSlots,
    compute_slots,
    content_type_chunk_slots,
    cpu_at_slot,
    decode_file_info,
    decode_file_info_from_mapping,
    file_record_slot,
    files_mapping_slot,
    is_cpu_slot,
    owner_of_slot,
    site_record_slot,
    slot_hex,
    uint256_bytes,
)

CONTAINER = "0x86ddaef00401e3f10418398d67d7189fc458ea95"
PATH = "index.html"
PROCESSOR = "0x50a994e71615474b55559ff4f500928fbc339dd9"
TOKEN_ID = 4246
VECTOR_INPUTS: dict[str, Any] = {
    "container": CONTAINER,
    "path": PATH,
    "processor": PROCESSOR,
    "tokenId": TOKEN_ID,
    "processorNumber": 0,
}


def test_slot_constants() -> None:
    assert int("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc", 16) == IMPLEMENTATION_SLOT
    assert int("a3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50", 16) == BEACON_SLOT
    assert int("80bb2b638cc20bc4d0a60d66940f3ab4a00c1d7b313497ca82fb0b4ab0079302", 16) == OWNER_OF_MAPPING_SLOT
    assert CPU_COUNT_SLOT == 6
    assert BEACON_IMPLEMENTATION_SLOT == 1
    assert MAX_CONTENT_CHUNKS == 4096
    assert MODULUS == 1 << 256


def test_uint256_bytes() -> None:
    assert uint256_bytes(0) == bytes(32)
    assert uint256_bytes(1) == bytes(31) + b"\x01"
    assert uint256_bytes((1 << 256) - 1) == b"\xff" * 32
    with pytest.raises(Reject):
        uint256_bytes(1 << 256)
    for bad in (-1, True, False, "1", None, 1.0):
        with pytest.raises(Reject):
            uint256_bytes(bad)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "slot_fn",
    [site_record_slot, files_mapping_slot],
)
def test_site_slots_reject_bad_container(slot_fn: Any) -> None:
    for bad in ("0x1234", "no-prefix", 5, None, [], b"\x00" * 19, b"\x00" * 21):
        with pytest.raises(Reject):
            slot_fn(bad)


def test_site_and_file_slots_reject_bad_path() -> None:
    for bad in (b"index.html", 5, None, ["index.html"]):
        with pytest.raises(Reject):
            file_record_slot(CONTAINER, bad)  # type: ignore[arg-type]
    for bad_container in ("0x1234", None, 5):
        with pytest.raises(Reject):
            file_record_slot(bad_container, PATH)


def test_site_slot_wraparound_is_modular() -> None:
    # The addition of 1 wraps modulo 2**256 for all-ff container-derived hashes only
    # through keccak output; instead assert the arithmetic identity directly.
    s = site_record_slot(CONTAINER)
    assert 0 <= s < MODULUS
    assert files_mapping_slot(CONTAINER) == (s + 2) % MODULUS


def test_known_slot_formulas_against_vectors(layouts_doc: dict[str, Any]) -> None:
    for chain in layouts_doc["chains"]:
        inputs = chain["inputs"]
        container = inputs["container"]
        path = inputs["path"]
        s = site_record_slot(container)
        files = files_mapping_slot(container)
        f = file_record_slot(container, path)
        expected = chain["slots"]
        assert slot_hex(s) == expected["site"]
        assert slot_hex(files) == expected["files"]
        assert slot_hex(f) == expected["file"] == expected["chunkCount"] == expected["file"]
        assert slot_hex((f + 1) % MODULUS) == expected["sizeAndUpdatedAt"]
        assert slot_hex((f + 2) % MODULUS) == expected["sha256Hash"]
        assert slot_hex((f + 3) % MODULUS) == expected["contentType"]
        assert slot_hex(CPU_COUNT_SLOT) == expected["cpuCount"]
        assert slot_hex(cpu_at_slot(inputs["processorNumber"])) == expected["cpuAt"]
        assert slot_hex(is_cpu_slot(inputs["processor"])) == expected["isCPU"]
        assert slot_hex(owner_of_slot(inputs["tokenId"])) == expected["ownerOf"]


def test_compute_slots_matches_vector_map(layouts_doc: dict[str, Any]) -> None:
    for chain in layouts_doc["chains"]:
        inputs = chain["inputs"]
        slots = compute_slots(
            chain["chainId"],
            inputs["container"],
            inputs["path"],
            token_id=inputs["tokenId"],
            processor=inputs["processor"],
            processor_number=inputs["processorNumber"],
        )
        assert slots.to_dict() == chain["slots"]
    # spot-check exact hex strings of chain 56
    bsc = next(c for c in layouts_doc["chains"] if c["chainId"] == 56)
    assert bsc["slots"]["site"] == "0xd541adfe182ca4c0d08ed40413aaeea0df64e863fb7fa1bc779c8ed65d50a537"
    assert bsc["slots"]["files"] == "0xd541adfe182ca4c0d08ed40413aaeea0df64e863fb7fa1bc779c8ed65d50a539"


def test_compute_slots_partial_inputs() -> None:
    slots = compute_slots(56, CONTAINER, PATH)
    assert set(slots.to_dict()) == {
        "site",
        "files",
        "file",
        "chunkCount",
        "sizeAndUpdatedAt",
        "sha256Hash",
        "contentType",
        "cpuCount",
    }
    assert slots.cpu_at is None and slots.is_cpu is None and slots.owner_of is None

    only_token = compute_slots(56, CONTAINER, PATH, token_id=7)
    assert only_token.owner_of == owner_of_slot(7)
    assert "ownerOf" in only_token.to_dict() and "cpuAt" not in only_token.to_dict()
    assert "isCPU" not in only_token.to_dict()

    only_processor = compute_slots(56, CONTAINER, PATH, processor=PROCESSOR)
    assert only_processor.is_cpu == is_cpu_slot(PROCESSOR)
    assert "isCPU" in only_processor.to_dict() and "ownerOf" not in only_processor.to_dict()
    assert "cpuAt" not in only_processor.to_dict()

    only_number = compute_slots(56, CONTAINER, PATH, processor_number=3)
    assert only_number.cpu_at == cpu_at_slot(3)
    assert "cpuAt" in only_number.to_dict() and "isCPU" not in only_number.to_dict()
    assert "ownerOf" not in only_number.to_dict()


def test_compute_slots_normalizes_container_and_processor() -> None:
    mixed_container = "0x86DDAEF00401e3F10418398D67D7189FC458EA95"
    mixed_processor = "0x50A994E71615474B55559FF4F500928FBC339DD9"
    a = compute_slots(56, CONTAINER, PATH, processor=PROCESSOR, token_id=TOKEN_ID)
    b = compute_slots(56, mixed_container, PATH, processor=mixed_processor, token_id=TOKEN_ID)
    assert a == b
    # byte containers are accepted directly by the slot functions
    assert site_record_slot(bytes.fromhex(CONTAINER[2:])) == site_record_slot(CONTAINER)
    assert is_cpu_slot(bytes.fromhex(PROCESSOR[2:])) == is_cpu_slot(PROCESSOR)


def test_compute_slots_errors() -> None:
    with pytest.raises(ConfigurationError):
        compute_slots(1, CONTAINER, PATH)
    with pytest.raises(Reject):
        compute_slots(56, CONTAINER, b"index.html")  # type: ignore[arg-type]
    with pytest.raises(Reject):
        compute_slots(56, "0x1234", PATH)
    with pytest.raises(Reject):
        compute_slots(56, CONTAINER, PATH, token_id=-1)
    with pytest.raises(Reject):
        compute_slots(56, CONTAINER, PATH, token_id=1 << 256)
    with pytest.raises(Reject):
        compute_slots(56, CONTAINER, PATH, processor_number=-1)
    with pytest.raises(Reject):
        compute_slots(56, CONTAINER, PATH, processor="0x1234")


def test_slot_helpers_reject_out_of_range_inputs() -> None:
    for bad in (-1, 1 << 256, True, False, "1", None, 1.5):
        with pytest.raises(Reject):
            cpu_at_slot(bad)  # type: ignore[arg-type]
        with pytest.raises(Reject):
            owner_of_slot(bad)  # type: ignore[arg-type]
        with pytest.raises(Reject):
            slot_hex(bad)  # type: ignore[arg-type]


def test_slot_hex_is_zero_padded_64_digits() -> None:
    assert slot_hex(0) == "0x" + "00" * 32
    assert slot_hex(6) == "0x" + "0" * 63 + "6"
    assert len(slot_hex(1 << 255)) == 66


def test_cpu_at_slot_is_wrapping_addition() -> None:
    base = int.from_bytes(keccak256(uint256_bytes(6)), "big")
    assert cpu_at_slot(0) == base
    assert cpu_at_slot(5) == (base + 5) % MODULUS


def test_layout_slots_properties_wrap_modulo() -> None:
    slots = LayoutSlots(site=0, files=2, file=MODULUS - 1, cpu_at=5, is_cpu=6, owner_of=7)
    assert slots.chunk_count == MODULUS - 1
    assert slots.size_and_updated_at == 0
    assert slots.sha256_hash == 1
    assert slots.content_type == 2
    out = slots.to_dict()
    assert out["sizeAndUpdatedAt"] == slot_hex(0)
    assert out["sha256Hash"] == slot_hex(1)
    assert out["contentType"] == slot_hex(2)
    assert out["cpuAt"] == slot_hex(5)
    assert out["isCPU"] == slot_hex(6)
    assert out["ownerOf"] == slot_hex(7)


# ---------------------------------------------------------------------------
# content_type_chunk_slots
# ---------------------------------------------------------------------------


def _long_chunks(file_slot: int, length: int) -> list[int]:
    base = int.from_bytes(keccak256(uint256_bytes((file_slot + 3) % MODULUS)), "big")
    return [(base + k) % MODULUS for k in range((length + 31) // 32)]


def test_content_type_chunk_slots_short_strings() -> None:
    f = file_record_slot(CONTAINER, PATH)
    # Short Solidity string words always have the low bit clear.
    for text in ("", "a", "text/html; charset=utf-8"):
        n = len(text.encode())
        word = int.from_bytes(text.encode() + bytes(31 - n) + bytes([2 * n]), "big")
        assert content_type_chunk_slots(f, word) == []


def test_content_type_chunk_slots_long_strings() -> None:
    f = file_record_slot(CONTAINER, PATH)
    for length in (1, 31, 32, 33, 64, 65, 100):
        word = 2 * length + 1
        slots = content_type_chunk_slots(f, word)
        assert slots == _long_chunks(f, length)
        assert len(slots) == (length + 31) // 32
    # 1-byte long form still has one chunk.
    assert len(content_type_chunk_slots(f, 3)) == 1
    # The word value 1 encodes length 0: no chunks.
    assert content_type_chunk_slots(f, 1) == []


def test_content_type_chunk_slots_boundaries() -> None:
    f = 12345
    max_len = MAX_CONTENT_CHUNKS * 32
    slots = content_type_chunk_slots(f, 2 * max_len + 1)
    assert slots is not None and len(slots) == MAX_CONTENT_CHUNKS
    assert content_type_chunk_slots(f, 2 * (max_len + 1) + 1) is None
    # smaller bounds via max_chunks
    assert content_type_chunk_slots(f, 2 * 32 + 1, max_chunks=1) == _long_chunks(f, 32)
    assert content_type_chunk_slots(f, 2 * 33 + 1, max_chunks=1) is None
    assert content_type_chunk_slots(f, 2 * 32 + 1, max_chunks=0) is None


def test_content_type_chunk_slots_wraps_content_slot() -> None:
    # F = 2**256 - 3 -> F + 3 wraps to slot 0.
    f = MODULUS - 3
    base = int.from_bytes(keccak256(uint256_bytes(0)), "big")
    assert content_type_chunk_slots(f, 2 * 64 + 1) == [base, (base + 1) % MODULUS]


def test_content_type_chunk_slots_errors() -> None:
    for bad in (-1, 1 << 256, True, "1", None):
        with pytest.raises(Reject):
            content_type_chunk_slots(bad, 1)  # type: ignore[arg-type]
        with pytest.raises(Reject):
            content_type_chunk_slots(5, bad)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# decode_file_info
# ---------------------------------------------------------------------------


def _short_word(text: str) -> int:
    raw = text.encode("utf-8")
    assert len(raw) <= 31
    return int.from_bytes(raw + bytes(31 - len(raw)) + bytes([2 * len(raw)]), "big")


def _file_words(
    *,
    chunk_count: int = 1,
    size: int = 19770,
    updated_at: int = 1789981231,
    sha256: bytes = bytes(range(32)),
    content_word: int | None = None,
    extra: dict[int, int] | None = None,
) -> tuple[int, dict[int, int]]:
    f = 5000
    words: dict[int, int] = {
        f: chunk_count,
        f + 1: size | (updated_at << 32),
        f + 2: int.from_bytes(sha256, "big"),
        f + 3: _short_word("text/html") if content_word is None else content_word,
    }
    if extra:
        words.update(extra)
    return f, words


def _decoder(words: dict[int, int]) -> Any:
    def get_word(slot: int) -> int:
        if slot not in words:
            raise LayoutUnavailable(f"slot {slot} not proven")
        return words[slot]

    return get_word


def test_decode_file_info_short_string() -> None:
    f, words = _file_words()
    info = decode_file_info(_decoder(words), f)
    assert info == {
        "size": 19770,
        "updatedAt": 1789981231,
        "sha256Hash": to_hex(bytes(range(32))),
        "chunkCount": 1,
        "contentType": "text/html",
    }
    # exact short-string boundaries: 0..31 bytes, including multi-byte UTF-8
    for text in ("", "a", "x" * 31, "caf\u00e9", "\u4f60\u597d"):
        raw = text.encode("utf-8")
        assert len(raw) <= 31
        _, words = _file_words(content_word=_short_word(text))
        assert decode_file_info(_decoder(words), f)["contentType"] == text


def test_decode_file_info_field_masking_and_bounds() -> None:
    f, words = _file_words(size=(1 << 32) - 1, updated_at=(1 << 40) - 1)
    # bits above 72 are ignored for the packed size/updatedAt word
    words[f + 1] |= 0xDEAD << 72
    info = decode_file_info(_decoder(words), f)
    assert info["size"] == (1 << 32) - 1
    assert info["updatedAt"] == (1 << 40) - 1
    # zero values and all-ones sha256 word are accepted
    _, words = _file_words(size=0, updated_at=0, sha256=b"\xff" * 32)
    words[f] = 0
    info = decode_file_info(_decoder(words), f)
    assert info["size"] == 0 and info["updatedAt"] == 0 and info["chunkCount"] == 0
    assert info["sha256Hash"] == "0x" + "ff" * 32


def test_decode_file_info_short_length_limits() -> None:
    f = 5000
    # low byte 62 -> length 31 (max short)
    base = _short_word("a" * 31)
    assert decode_file_info(_decoder({**_file_words()[1], f + 3: base}), f)["contentType"] == "a" * 31
    # final byte 64 -> even, length 32 -> LayoutError
    bad = int.from_bytes(b"a" * 31 + bytes([64]), "big")
    with pytest.raises(LayoutError, match="short string length exceeds 31"):
        decode_file_info(_decoder({**_file_words()[1], f + 3: bad}), f)
    # the short length comes only from the low byte; remaining bytes beyond the
    # declared length are ignored (even non-zero ones)
    word = int.from_bytes(b"A" + b"\xff" * 30 + bytes([2]), "big")
    info = decode_file_info(_decoder({**_file_words()[1], f + 3: word}), f)
    assert info["contentType"] == "A"


def test_decode_file_info_long_string() -> None:
    f = 5000
    text = "text/plain; charset=utf-8; " + "x" * 100
    raw = text.encode("utf-8")
    base_slot = f + 3
    base = int.from_bytes(keccak256(uint256_bytes(base_slot)), "big")
    extra: dict[int, int] = {}
    for k in range(0, len(raw), 32):
        chunk = raw[k:k + 32].ljust(32, b"\x00")
        extra[base + k // 32] = int.from_bytes(chunk, "big")
    _, words = _file_words(content_word=2 * len(raw) + 1, extra=extra)
    info = decode_file_info(_decoder(words), f)
    assert info["contentType"] == text

    # exact 32-byte and 64-byte lengths are not NUL-trimmed
    for n in (32, 33, 64):
        raw = bytes([ord("a") + (i % 26) for i in range(n)])
        extra = {}
        for k in range(0, n, 32):
            extra[base + k // 32] = int.from_bytes(raw[k:k + 32].ljust(32, b"\x00"), "big")
        _, words = _file_words(content_word=2 * n + 1, extra=extra)
        assert decode_file_info(_decoder(words), f)["contentType"] == raw.decode("ascii")


def test_decode_file_info_long_multibyte_utf8() -> None:
    f = 5000
    text = "\u4f60\u597d" * 30  # 180 UTF-8 bytes
    raw = text.encode("utf-8")
    base = int.from_bytes(keccak256(uint256_bytes(f + 3)), "big")
    extra = {
        base + k // 32: int.from_bytes(raw[k:k + 32].ljust(32, b"\x00"), "big")
        for k in range(0, len(raw), 32)
    }
    _, words = _file_words(content_word=2 * len(raw) + 1, extra=extra)
    assert decode_file_info(_decoder(words), f)["contentType"] == text


def test_decode_file_info_chunk_bound() -> None:
    f, words = _file_words()
    max_len = MAX_CONTENT_CHUNKS * 32
    words[f + 3] = 2 * (max_len + 1) + 1
    with pytest.raises(LayoutUnavailable, match="chunk bound"):
        decode_file_info(_decoder(words), f)
    # exactly at the bound is accepted if every chunk slot is proven
    words[f + 3] = 2 * max_len + 1
    base = int.from_bytes(keccak256(uint256_bytes(f + 3)), "big")
    words.update({(base + k) % MODULUS: 0 for k in range(MAX_CONTENT_CHUNKS)})
    info = decode_file_info(_decoder(words), f)
    assert info["contentType"] == "\x00" * max_len
    # custom max_chunks makes the bound observable with small inputs
    _, words = _file_words(content_word=2 * 33 + 1)
    with pytest.raises(LayoutUnavailable, match="chunk bound"):
        decode_file_info(_decoder(words), f, max_chunks=1)
    with pytest.raises(LayoutUnavailable):
        decode_file_info_from_mapping(words, f, max_chunks=1)


def test_decode_file_info_missing_slots_are_unavailable() -> None:
    f, words = _file_words()
    for drop in (f, f + 1, f + 2, f + 3):
        partial = {k: v for k, v in words.items() if k != drop}
        sink: list[int] = []

        def get_word(slot: int, _partial: dict[int, int] = partial, _sink: list[int] = sink) -> int:
            _sink.append(slot)
            if slot not in _partial:
                raise LayoutUnavailable(f"slot {slot} not proven")
            return _partial[slot]

        with pytest.raises(LayoutUnavailable):
            decode_file_info(get_word, f)
        assert len(sink) >= 1
    # slots unrelated to fileInfo (such as F + 10) are never read
    sink = []
    decode_file_info(lambda slot: sink.append(slot) or words[slot], f)
    assert set(sink) == {f, f + 1, f + 2, f + 3}
    with pytest.raises(LayoutUnavailable):
        decode_file_info_from_mapping(words, f + 10)


def test_decode_file_info_missing_long_chunk_is_unavailable() -> None:
    f, words = _file_words(content_word=2 * 64 + 1)
    base = int.from_bytes(keccak256(uint256_bytes(f + 3)), "big")
    words[base] = int.from_bytes(b"A" * 32, "big")
    # second chunk is missing
    with pytest.raises(LayoutUnavailable):
        decode_file_info(_decoder(words), f)
    words[base + 1] = int.from_bytes(b"B" * 32, "big")
    assert decode_file_info(_decoder(words), f)["contentType"] == "A" * 32 + "B" * 32


def test_decode_file_info_invalid_utf8_is_layout_error() -> None:
    f, words = _file_words()
    bad_short = int.from_bytes(b"\xff" + bytes(30) + bytes([2]), "big")
    with pytest.raises(LayoutError, match="not valid UTF-8"):
        decode_file_info(_decoder({**words, f + 3: bad_short}), f)
    # long string split across chunks with an invalid byte sequence
    raw = b"ok" + b"\xff\xfe" + b"tail"
    base = int.from_bytes(keccak256(uint256_bytes(f + 3)), "big")
    extra = {
        base + k // 32: int.from_bytes(raw[k:k + 32].ljust(32, b"\x00"), "big")
        for k in range(0, len(raw), 32)
    }
    with pytest.raises(LayoutError, match="not valid UTF-8"):
        decode_file_info(_decoder({**words, f + 3: 2 * len(raw) + 1, **extra}), f)


def test_decode_file_info_rejects_non_word_values() -> None:
    f, words = _file_words()
    for bad in (-1, 1 << 256, True, "1", None, b"\x00" * 32):
        with pytest.raises(LayoutError, match="did not return a 32-byte word"):
            decode_file_info(_decoder({**words, f + 1: bad}), f)  # type: ignore[dict-item]
    # non-word from a long chunk slot
    long_words = {**words, f + 3: 2 * 32 + 1}
    base = int.from_bytes(keccak256(uint256_bytes(f + 3)), "big")
    with pytest.raises(LayoutError, match="did not return a 32-byte word"):
        decode_file_info(_decoder({**long_words, base: 1 << 256}), f)


def test_decode_file_info_rejects_bad_file_slot() -> None:
    f, words = _file_words()
    for bad in (-1, 1 << 256, True, "5000", None):
        with pytest.raises(Reject):
            decode_file_info(_decoder(words), bad)  # type: ignore[arg-type]


def test_decode_file_info_wraps_base_slots() -> None:
    # F = 2**256 - 2 -> F+1 = 2**256-1, F+2 = 0, F+3 = 1
    f = MODULUS - 2
    words = {
        f: 3,
        MODULUS - 1: 100 | (200 << 32),
        0: int.from_bytes(b"\x11" * 32, "big"),
        1: _short_word("ok"),
    }
    info = decode_file_info(_decoder(words), f)
    assert info == {
        "size": 100,
        "updatedAt": 200,
        "sha256Hash": "0x" + "11" * 32,
        "chunkCount": 3,
        "contentType": "ok",
    }
    # long content at wrapped slot 1 uses keccak256(uint256(1)) as its chunk base
    long_words = {**words, 1: 2 * 33 + 1}
    base = int.from_bytes(keccak256(uint256_bytes(1)), "big")
    long_words[base] = int.from_bytes(b"a" * 32, "big")
    long_words[(base + 1) % MODULUS] = int.from_bytes(b"b".ljust(32, b"\x00"), "big")
    assert decode_file_info(_decoder(long_words), f)["contentType"] == "a" * 32 + "b"
