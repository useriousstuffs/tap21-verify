"""Canonical RLP decoding and encoding (TAP-21 §4)."""
from __future__ import annotations

from .errors import InvalidRlp, Reject
from .hex import decode_hex

RlpItem = bytes | list["RlpItem"]
HexLike = str | bytes | bytearray
MAX_NESTING = 64


def _length_of_length(payload_length: int) -> int:
    """Number of big-endian bytes needed for a length >= 56."""
    return (payload_length.bit_length() - 1) // 8 + 1


def encoded_length(item: RlpItem) -> int:
    """Length in bytes of the canonical RLP encoding of an already decoded item."""
    if isinstance(item, bytes):
        n = len(item)
        if n == 1 and item[0] < 0x80:
            return 1
        if n < 56:
            return 1 + n
        return 1 + _length_of_length(n) + n
    if isinstance(item, list):
        payload = 0
        for child in item:
            payload += encoded_length(child)
        if payload < 56:
            return 1 + payload
        return 1 + _length_of_length(payload) + payload
    raise InvalidRlp("not an RLP item")


def encode_rlp(item: RlpItem) -> bytes:
    """Canonical RLP encoding of bytes or a (possibly nested) list of items."""
    if isinstance(item, bytes):
        n = len(item)
        if n == 1 and item[0] < 0x80:
            return item
        if n < 56:
            return bytes([0x80 + n]) + item
        length = n.to_bytes(_length_of_length(n), "big")
        return bytes([0xB7 + len(length)]) + length + item
    if isinstance(item, list):
        payload = b"".join(encode_rlp(child) for child in item)
        n = len(payload)
        if n < 56:
            return bytes([0xC0 + n]) + payload
        length = n.to_bytes(_length_of_length(n), "big")
        return bytes([0xF7 + len(length)]) + length + payload
    raise TypeError("RLP items are bytes or lists of items")


def _parse(data: bytes, pos: int, end: int, depth: int) -> tuple[RlpItem, int]:
    if pos >= end:
        raise InvalidRlp("rlp: no item")
    prefix = data[pos]
    pos += 1

    if prefix < 0x80:
        return data[pos - 1:pos], pos

    if prefix <= 0xB7:
        n = prefix - 0x80
        if pos + n > end:
            raise InvalidRlp("rlp: short string overruns input")
        if n == 1 and data[pos] < 0x80:
            raise InvalidRlp("rlp: single byte below 0x80 must be encoded as itself")
        return data[pos:pos + n], pos + n

    if prefix <= 0xBF:
        length_of_length = prefix - 0xB7
        if pos + length_of_length > end or data[pos] == 0:
            raise InvalidRlp("rlp: bad long-string length")
        length = int.from_bytes(data[pos:pos + length_of_length], "big")
        pos += length_of_length
        if length < 56 or pos + length > end:
            raise InvalidRlp("rlp: bad long-string length or overrun")
        return data[pos:pos + length], pos + length

    if prefix <= 0xF7:
        payload_length = prefix - 0xC0
    else:
        length_of_length = prefix - 0xF7
        if pos + length_of_length > end or data[pos] == 0:
            raise InvalidRlp("rlp: bad long-list length")
        payload_length = int.from_bytes(data[pos:pos + length_of_length], "big")
        pos += length_of_length
        if payload_length < 56:
            raise InvalidRlp("rlp: long-list length below 56")

    if depth > MAX_NESTING:
        raise InvalidRlp("rlp: nesting deeper than 64 lists")
    if pos + payload_length > end:
        raise InvalidRlp("rlp: list payload overruns input")
    stop = pos + payload_length
    items: list[RlpItem] = []
    while pos < stop:
        child, pos = _parse(data, pos, stop, depth + 1)
        items.append(child)
    return items, stop


def decode_rlp(data: HexLike) -> RlpItem:
    """Decode exactly one canonical RLP item, enforcing TAP-21 §4."""
    try:
        raw = decode_hex(data)
    except Reject as exc:
        raise InvalidRlp(str(exc)) from exc
    item, pos = _parse(raw, 0, len(raw), 1)
    if pos != len(raw):
        raise InvalidRlp("rlp: trailing bytes after outer item")
    return item


# Names used by the Day-1 proof of concept; kept as convenient aliases.
rlp_decode = decode_rlp
rlp_encode = encode_rlp
