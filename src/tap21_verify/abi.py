"""Minimal Solidity ABI encoding/decoding for the covered TAP-21 reads.

Only the calls TAP-21 §8.1 needs are implemented: ``cpuCount()``,
``cpuAt(uint256)``, ``isCPU(address)``, ``ownerOf(uint256)``,
``fileInfo(address,string)`` and ``implementation()``.  Decoders are strict
(canonical words, canonical dynamic-string layout) and raise :class:`AbiError`.
"""
from __future__ import annotations

from typing import Any

from .errors import AbiError, Reject
from .hex import decode_hex, is_uint256, normalize_address, to_hex
from .keccak import keccak256
from .words import address_word_hex

WORD_BYTES = 32


def selector(signature: str) -> bytes:
    """First four bytes of ``keccak256(utf8(signature))``."""
    return keccak256(signature.encode("utf-8"))[:4]


SEL_CPU_COUNT = selector("cpuCount()")
SEL_CPU_AT = selector("cpuAt(uint256)")
SEL_IS_CPU = selector("isCPU(address)")
SEL_OWNER_OF = selector("ownerOf(uint256)")
SEL_IMPLEMENTATION = selector("implementation()")
SEL_FILE_INFO = selector("fileInfo(address,string)")


def _word(value: int) -> bytes:
    if not is_uint256(value):
        raise Reject("ABI word out of range")
    return value.to_bytes(WORD_BYTES, "big")


def _address_word(addr: str) -> bytes:
    return bytes(12) + decode_hex(normalize_address(addr), 20)


def _calldata(head: bytes, tail: bytes = b"") -> str:
    return to_hex(head + tail)


def cpu_count_call() -> str:
    return _calldata(SEL_CPU_COUNT)


def cpu_at_call(processor_number: int) -> str:
    return _calldata(SEL_CPU_AT, _word(processor_number))


def is_cpu_call(address: str) -> str:
    return _calldata(SEL_IS_CPU, _address_word(address))


def owner_of_call(token_id: int) -> str:
    return _calldata(SEL_OWNER_OF, _word(token_id))


def implementation_call() -> str:
    return _calldata(SEL_IMPLEMENTATION)


def file_info_call(container: str, path: str) -> str:
    """Calldata for ``fileInfo(address container, string path)``."""
    raw_path = path.encode("utf-8")
    padded_len = ((len(raw_path) + WORD_BYTES - 1) // WORD_BYTES) * WORD_BYTES
    tail = _word(len(raw_path)) + raw_path + bytes(padded_len - len(raw_path))
    head = _address_word(container) + _word(2 * WORD_BYTES)  # offset of the string tail
    return _calldata(SEL_FILE_INFO, head + tail)


def _return_bytes(data: object) -> bytes:
    if not isinstance(data, (str, bytes, bytearray)):
        raise AbiError("call result is not hex data")
    try:
        return decode_hex(data)
    except Reject as exc:
        raise AbiError(f"call result is not canonical hex: {exc}") from exc


def decode_uint256(data: object) -> int:
    """Decode one canonical 32-byte ABI word as an unsigned integer."""
    raw = _return_bytes(data)
    if len(raw) != WORD_BYTES:
        raise AbiError(f"expected one 32-byte word, got {len(raw)} bytes")
    return int.from_bytes(raw, "big")


def decode_address_word(data: object) -> str:
    """Decode one 32-byte ABI word as an address word (upper 96 bits must be zero)."""
    value = decode_uint256(data)
    addr = address_word_hex(value)
    if addr is None:
        raise AbiError("ABI address word has non-zero upper 96 bits")
    return addr


def decode_file_info_return(data: object) -> dict[str, Any]:
    """Decode the strict canonical return of ``fileInfo(address,string)``.

    Returns a ``fileInfo`` dictionary with ``size``, ``updatedAt``,
    ``sha256Hash``, ``chunkCount`` and ``contentType``.
    """
    raw = _return_bytes(data)
    if len(raw) < 5 * WORD_BYTES:
        raise AbiError("fileInfo return data shorter than its five head words")
    words = [int.from_bytes(raw[i * WORD_BYTES:(i + 1) * WORD_BYTES], "big") for i in range(5)]
    size, offset, sha256_word, updated_at, chunk_count = words
    if size >= (1 << 32):
        raise AbiError("fileInfo size does not fit uint32")
    if updated_at >= (1 << 40):
        raise AbiError("fileInfo updatedAt does not fit uint40")
    if offset != 5 * WORD_BYTES:
        raise AbiError("fileInfo return has a non-canonical string offset")
    total = len(raw)
    if total < 6 * WORD_BYTES:
        raise AbiError("fileInfo return data has no string length word")
    length = int.from_bytes(raw[offset:offset + WORD_BYTES], "big")
    padded = ((length + WORD_BYTES - 1) // WORD_BYTES) * WORD_BYTES
    start = offset + WORD_BYTES
    if start + padded != total:
        raise AbiError("fileInfo string length does not match the returned data size")
    payload = raw[start:start + length]
    if any(raw[start + length:start + padded]):
        raise AbiError("fileInfo string padding is not zero")
    try:
        content_type = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AbiError("fileInfo contentType is not valid UTF-8") from exc
    return {
        "size": size,
        "updatedAt": updated_at,
        "sha256Hash": "0x" + sha256_word.to_bytes(WORD_BYTES, "big").hex(),
        "chunkCount": chunk_count,
        "contentType": content_type,
    }


__all__ = [
    "AbiError",
    "SEL_CPU_AT",
    "SEL_CPU_COUNT",
    "SEL_FILE_INFO",
    "SEL_IMPLEMENTATION",
    "SEL_IS_CPU",
    "SEL_OWNER_OF",
    "cpu_at_call",
    "cpu_count_call",
    "decode_address_word",
    "decode_file_info_return",
    "decode_uint256",
    "file_info_call",
    "implementation_call",
    "is_cpu_call",
    "owner_of_call",
    "selector",
]
