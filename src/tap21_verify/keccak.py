"""Pure-Python Keccak-256 with Ethereum padding (not SHA3-256)."""
from __future__ import annotations

MASK64 = (1 << 64) - 1
RATE = 136  # 1088 bits

ROUND_CONSTANTS = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

# Rotation offsets indexed by x + 5*y.
ROTATIONS = (
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
)


def _keccak_f(state: list[int]) -> list[int]:
    """Keccak-f[1600].  ``state`` is 25 64-bit lanes in x + 5*y order."""
    a = state
    for rc in ROUND_CONSTANTS:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        a = [
            a[i]
            ^ c[(i - 1) % 5]
            ^ (((c[(i + 1) % 5] << 1) | (c[(i + 1) % 5] >> 63)) & MASK64)
            for i in range(25)
        ]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                src = x + 5 * y
                rot = ROTATIONS[src]
                lane = a[src]
                if rot:
                    lane = ((lane << rot) | (lane >> (64 - rot))) & MASK64
                b[y + 5 * ((2 * x + 3 * y) % 5)] = lane
        a = [
            b[i] ^ ((~b[(i // 5) * 5 + (i + 1) % 5]) & b[(i // 5) * 5 + (i + 2) % 5])
            for i in range(25)
        ]
        a[0] ^= rc
    return a


def keccak256(data: bytes) -> bytes:
    """Ethereum Keccak-256: rate 136 bytes, domain byte 0x01, final bit 0x80."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("keccak256 expects bytes-like input")
    raw = bytes(data)
    state = [0] * 25
    padded = bytearray(raw) + bytearray(RATE - len(raw) % RATE)
    padded[len(raw)] ^= 0x01
    padded[-1] ^= 0x80
    for offset in range(0, len(padded), RATE):
        for i in range(RATE // 8):
            start = offset + 8 * i
            state[i] ^= int.from_bytes(padded[start:start + 8], "little")
        state = _keccak_f(state)
    return b"".join(state[i].to_bytes(8, "little") for i in range(4))
