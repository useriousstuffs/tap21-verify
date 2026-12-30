"""Strict hex, address, quantity and number helpers (TAP-21 §1, §5, §6, §7.1)."""
from __future__ import annotations

from .errors import Reject

HexInput = str | bytes | bytearray
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def is_hex_digits(text: str) -> bool:
    """True when *text* is a non-empty string of hex digits (either case)."""
    return bool(text) and all(ch in _HEX_DIGITS for ch in text)


def decode_hex(value: object, length: int | None = None) -> bytes:
    """Decode bytes or a strict ``0x``-prefixed, even-length hex string.

    The prefix must be lowercase ``0x``; hex digits may be in either case.
    """
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    elif isinstance(value, str):
        if not value.startswith("0x") or len(value) % 2 != 0:
            raise Reject("expected lowercase 0x-prefixed even-length hex")
        digits = value[2:]
        if not all(ch in _HEX_DIGITS for ch in digits):
            raise Reject("invalid hex digit")
        raw = bytes.fromhex(digits)
    else:
        raise Reject("expected bytes or a 0x-prefixed hex string")
    if length is not None and len(raw) != length:
        raise Reject(f"expected {length} bytes, got {len(raw)}")
    return raw


def to_hex(raw: bytes) -> str:
    """Lowercase ``0x``-prefixed hex."""
    return "0x" + raw.hex()


def is_hex_string(value: object, byte_length: int) -> bool:
    """True for ``0x`` + 2*byte_length hex digits (either digit case)."""
    return (
        isinstance(value, str)
        and len(value) == 2 + 2 * byte_length
        and value.startswith("0x")
        and all(ch in _HEX_DIGITS for ch in value[2:])
    )


def hex_string_equals(value: object, expected: bytes) -> bool:
    """Compare a JSON hex string with *expected* bytes, case-insensitively."""
    return is_hex_string(value, len(expected)) and isinstance(value, str) and value.lower() == to_hex(expected)


def decode_address(value: object) -> bytes:
    """Decode a 20-byte address from bytes or strict hex."""
    return decode_hex(value, 20)


def normalize_address(value: object) -> str:
    """Return a lowercase 0x-prefixed 20-byte address."""
    return to_hex(decode_address(value))


def is_address_string(value: object) -> bool:
    """True for ``0x`` plus 40 hex digits, the form answers use for addresses."""
    return is_hex_string(value, 20)


def is_number(value: object) -> bool:
    """TAP-21 §6 step 4: ``0x`` + one or more hex digits, leading zeros allowed.

    Uppercase ``0X``, decimal strings, JSON numbers and surrounding whitespace
    are not numbers.
    """
    if not isinstance(value, str) or not value.startswith("0x") or len(value) <= 2:
        return False
    return all(ch in _HEX_DIGITS for ch in value[2:])


def number_equals(value: object, expected: int) -> bool:
    """True when *value* is a TAP-21 number equal to *expected*."""
    if not is_number(value) or not isinstance(value, str) or expected < 0:
        return False
    digits = value[2:].lower().lstrip("0") or "0"
    return digits == format(expected, "x")


def parse_quantity(value: object) -> int:
    """Parse a JSON-RPC quantity (``0x`` + hex digits) into a non-negative int."""
    if not isinstance(value, str) or not value.startswith("0x") or len(value) <= 2:
        raise Reject("expected a 0x-prefixed quantity")
    digits = value[2:]
    if not all(ch in _HEX_DIGITS for ch in digits):
        raise Reject("invalid quantity digit")
    return int(digits, 16)


def encode_quantity(value: int) -> str:
    """Encode a non-negative integer as a minimal JSON-RPC quantity."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("quantity must be a non-negative integer")
    return hex(value)


def is_uint256(value: object) -> bool:
    """True for a plain int in ``[0, 2**256)`` (booleans excluded)."""
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < (1 << 256)


def word_hex(value: int) -> str:
    """Format a proven storage word as minimal lowercase hex (``0x0``, ``0x494``)."""
    if not is_uint256(value):
        raise Reject("word out of range")
    return hex(value)
