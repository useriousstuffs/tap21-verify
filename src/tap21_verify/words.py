"""Address words: a 32-byte word is an address only if its upper 96 bits are 0 (§1, §7.1)."""
from __future__ import annotations

from .errors import InvalidWord
from .hex import is_number, to_hex

WORD_MODULUS = 1 << 256


def address_word(word: object) -> bytes | None:
    """Return the 20-byte address in *word*, or ``None`` if its upper 96 bits are non-zero.

    Accepts a plain int in ``[0, 2**256)``, up to 32 bytes (left-padded with
    zeros), or a TAP-21 number string (``0x`` + hex digits).  Anything else is
    rejected.  The zero word is the zero address, not "not an address".
    """
    if isinstance(word, int) and not isinstance(word, bool):
        if not 0 <= word < WORD_MODULUS:
            raise InvalidWord("word out of range")
        raw = word.to_bytes(32, "big")
    elif isinstance(word, (bytes, bytearray)):
        if len(word) > 32:
            raise InvalidWord("word longer than 32 bytes")
        raw = bytes(word).rjust(32, b"\x00")
    elif isinstance(word, str) and is_number(word):
        value = int(word[2:], 16)
        if value >= WORD_MODULUS:
            raise InvalidWord("word out of range")
        raw = value.to_bytes(32, "big")
    else:
        raise InvalidWord("not a 32-byte word")
    if raw[:12] != bytes(12):
        return None
    return raw[12:]


def address_word_hex(word: object) -> str | None:
    """Like :func:`address_word`, returning lowercase ``0x`` hex instead of bytes."""
    addr = address_word(word)
    return None if addr is None else to_hex(addr)
