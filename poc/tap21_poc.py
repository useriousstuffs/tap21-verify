"""TAP-21 Proof-Verified Reads - single-file Day-1 proof of concept.

Zero third-party dependencies (Python 3.10+). Covers TAP-21 sections 1, 4, 5, 6
and 7.1: strict RLP, Merkle-Patricia proof walk (plain and secure, embedded
nodes, proofs of absence), EIP-1186 account + storage proof checking, and
address words. Unaudited prototype; the full package adds layouts, gates,
outcomes, TAP-10 state-root pinning and the CLI.

Run the conformance suite:  python poc/run_vectors.py vectors/tap-21
"""
from __future__ import annotations

EMPTY_TRIE_ROOT = bytes.fromhex("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421")  # keccak256(0x80)
EMPTY_CODE_HASH = bytes.fromhex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")  # keccak256(b"")
_HEX = frozenset("0123456789abcdefABCDEF")
_M64 = (1 << 64) - 1


class Reject(ValueError):
    """TAP-21 rejection: invalid RLP, invalid proof or invalid proof answer."""


# --- Keccak-256 (Ethereum flavour: domain padding 0x01..0x80, not SHA3-256) -----
_RC = (0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
       0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
       0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
       0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
       0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
       0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008)
_ROT = (0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14)


def _keccak_f(a: list[int]) -> list[int]:
    for rc in _RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        a = [a[i] ^ c[(i - 1) % 5] ^ ((c[(i + 1) % 5] << 1 | c[(i + 1) % 5] >> 63) & _M64) for i in range(25)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                k, r = x + 5 * y, _ROT[x + 5 * y]
                b[y + 5 * ((2 * x + 3 * y) % 5)] = ((a[k] << r) | (a[k] >> (64 - r))) & _M64 if r else a[k]
        a = [b[i] ^ (~b[(i // 5) * 5 + (i + 1) % 5] & b[(i // 5) * 5 + (i + 2) % 5]) for i in range(25)]
        a[0] ^= rc
    return a


def keccak256(data: bytes) -> bytes:
    rate, a = 136, [0] * 25
    m = bytearray(data) + bytearray(rate - len(data) % rate)
    m[len(data)] ^= 0x01
    m[-1] ^= 0x80
    for off in range(0, len(m), rate):
        for i in range(rate // 8):
            a[i] ^= int.from_bytes(m[off + 8 * i:off + 8 * i + 8], "little")
        a = _keccak_f(a)
    return b"".join(a[i].to_bytes(8, "little") for i in range(4))


# --- Hex, nibbles, hex-prefix, encoded length ----------------------------------
def _hx(v, n: int | None = None) -> bytes:
    """Bytes from bytes or lowercase/uppercase 0x-prefixed even-length hex."""
    if isinstance(v, (bytes, bytearray)):
        b = bytes(v)
    elif isinstance(v, str) and v[:2] == "0x" and len(v) % 2 == 0 and all(c in _HEX for c in v[2:]):
        b = bytes.fromhex(v[2:])
    else:
        raise Reject("bad hex")
    if n is not None and len(b) != n:
        raise Reject("bad length")
    return b


def _nibbles(b: bytes) -> list[int]:
    return [n for x in b for n in (x >> 4, x & 15)]


def _hp(s: bytes):
    """Hex-prefix decode -> (is_leaf, path nibbles)."""
    flag = s[0] >> 4
    if flag > 3:
        raise Reject("hex-prefix flag")
    n = _nibbles(s)
    if flag & 1:
        return bool(flag & 2), n[1:]
    if n[1] != 0:
        raise Reject("hex-prefix padding")
    return bool(flag & 2), n[2:]


def _enc_len(item) -> int:
    """RLP encoded length of an already decoded item."""
    if isinstance(item, bytes):
        n = len(item)
        return 1 if n == 1 and item[0] < 0x80 else (1 + n if n < 56 else 2 + (n.bit_length() - 1) // 8 + n)
    payload = sum(_enc_len(c) for c in item)
    return 1 + payload if payload < 56 else 2 + (payload.bit_length() - 1) // 8 + payload


# --- TAP-21 section 4: strict canonical RLP -------------------------------------
def rlp_decode(data) -> bytes | list:
    data = _hx(data)

    def parse(pos: int, end: int, depth: int):
        if pos >= end:
            raise Reject("rlp: no item")
        p, pos = data[pos], pos + 1
        if p < 0x80:
            return data[pos - 1:pos], pos
        if p <= 0xb7:
            n = p - 0x80
            if pos + n > end or (n == 1 and data[pos] < 0x80):
                raise Reject("rlp: bad short string")
            return data[pos:pos + n], pos + n
        if p <= 0xbf:
            ll = p - 0xb7
            if pos + ll > end or data[pos] == 0:
                raise Reject("rlp: bad length")
            n, pos = int.from_bytes(data[pos:pos + ll], "big"), pos + ll
            if n < 56 or pos + n > end:
                raise Reject("rlp: bad long string")
            return data[pos:pos + n], pos + n
        if p <= 0xf7:
            n = p - 0xc0
        else:
            ll = p - 0xf7
            if pos + ll > end or data[pos] == 0:
                raise Reject("rlp: bad length")
            n, pos = int.from_bytes(data[pos:pos + ll], "big"), pos + ll
            if n < 56:
                raise Reject("rlp: bad long list")
        if depth > 64 or pos + n > end:
            raise Reject("rlp: nesting or overrun")
        stop, out = pos + n, []
        while pos < stop:
            v, pos = parse(pos, stop, depth + 1)
            out.append(v)
        return out, stop

    item, pos = parse(0, len(data), 1)
    if pos != len(data):
        raise Reject("rlp: trailing bytes")
    return item


# --- TAP-21 section 5: Merkle-Patricia proof walk --------------------------------
def walk_proof(root, key, proof, secure: bool = False) -> bytes | None:
    """Return the value (non-empty bytes), None if absent, or raise Reject."""
    root = _hx(root, 32)
    if not isinstance(proof, list):
        raise Reject("proof not a list")
    nodes = [_hx(p) for p in proof]
    key_bytes = _hx(key)
    if secure and len(key_bytes) != 32:
        raise Reject("secure key not 32 bytes")
    if root == EMPTY_TRIE_ROOT:
        if nodes in ([], [b"\x80"]):
            return None
        raise Reject("non-empty proof for empty trie")
    path, i, j, ref = _nibbles(key_bytes), 0, 0, root
    while True:
        if isinstance(ref, bytes):  # hash reference: consume a proof node
            if j >= len(nodes) or keccak256(nodes[j]) != ref:
                raise Reject("node does not hash to reference")
            node, j = rlp_decode(nodes[j]), j + 1
            if not isinstance(node, list):
                raise Reject("node is not a list")
        else:  # embedded node
            node = ref
        if len(node) == 17:  # branch
            if not all((isinstance(c, bytes) and len(c) in (0, 32)) or isinstance(c, list) for c in node[:16]) \
                    or not isinstance(node[16], bytes):
                raise Reject("branch shape")
            if i == len(path):
                if secure:
                    raise Reject("branch value in secure trie")
                result = node[16] or None
            elif secure and node[16]:
                raise Reject("branch value in secure trie")
            else:
                child, i = node[path[i]], i + 1
                if isinstance(child, bytes) and not child:
                    result = None
                else:
                    ref = child if isinstance(child, list) else _hx(child, 32)
                    if isinstance(ref, list) and _enc_len(ref) >= 32:
                        raise Reject("embedded node too long")
                    continue
        elif len(node) == 2:  # leaf or extension
            k, v = node
            if not isinstance(k, bytes) or not k:
                raise Reject("empty node key")
            leaf, npath = _hp(k)
            if leaf:
                if not isinstance(v, bytes) or not v:
                    raise Reject("leaf without value")
                if path[i:] == npath:
                    result = v
                elif secure and len(npath) != len(path) - i:
                    raise Reject("secure leaf path length")
                else:
                    result = None
            else:
                if not npath:
                    raise Reject("empty extension path")
                if path[i:i + len(npath)] != npath:
                    result = None  # extension diverges: absent
                else:
                    i, child = i + len(npath), v
                    ref = child if isinstance(child, list) else _hx(child, 32)
                    if isinstance(ref, list) and _enc_len(ref) >= 32:
                        raise Reject("embedded node too long")
                    continue
        else:
            raise Reject("node arity")
        if j != len(nodes):
            raise Reject("unused proof nodes")
        return result


# --- TAP-21 section 6: account and storage proofs ---------------------------------
def _is_number(x) -> bool:
    """section 6.4: '0x' + one or more hex digits, leading zeros allowed, no 0X."""
    return isinstance(x, str) and x[:2] == "0x" and len(x) > 2 and all(c in _HEX for c in x[2:])


def verify_account(state_root, address, slots: list[int], answer) -> dict:
    """Check an eth_getProof answer against state_root (section 6). Raises Reject."""
    root, address = _hx(state_root, 32), _hx(address, 20)
    if not isinstance(answer, dict):
        raise Reject("answer is not an object")
    if isinstance(answer.get("address"), str) and answer["address"].lower() != "0x" + address.hex():
        raise Reject("answer names another address")
    raw = walk_proof(root, keccak256(address), answer.get("accountProof"), secure=True)
    if raw is None:
        exists, nonce, balance, sroot, chash = False, 0, 0, EMPTY_TRIE_ROOT, EMPTY_CODE_HASH
    else:
        f = rlp_decode(raw)
        if not (isinstance(f, list) and len(f) == 4 and all(isinstance(x, bytes) for x in f)):
            raise Reject("account is not [nonce, balance, storageRoot, codeHash]")
        nonce_b, bal_b, sroot, chash = f
        if nonce_b[:1] == b"\x00" or bal_b[:1] == b"\x00" or len(sroot) != 32 or len(chash) != 32:
            raise Reject("account field encoding")
        exists, nonce, balance = True, int.from_bytes(nonce_b, "big"), int.from_bytes(bal_b, "big")
        if "storageHash" in answer and not (
                isinstance(answer["storageHash"], str) and answer["storageHash"].lower() == "0x" + sroot.hex()):
            raise Reject("storageHash differs from proven storageRoot")
    entries = answer.get("storageProof")
    if not isinstance(entries, list):
        raise Reject("storageProof is not a list")
    values = {}
    for s in slots:
        if not isinstance(s, int) or not 0 <= s < 1 << 256:
            raise Reject("slot out of range")
        hits = [e for e in entries if isinstance(e, dict) and _is_number(e.get("key")) and int(e["key"], 16) == s]
        if len(hits) != 1:
            raise Reject("slot not answered exactly once")
        entry = hits[0]
        val = walk_proof(sroot, keccak256(s.to_bytes(32, "big")), entry.get("proof"), secure=True)
        if val is None:
            word = 0
        else:
            v = rlp_decode(val)
            if not (isinstance(v, bytes) and 1 <= len(v) <= 32 and v[0] != 0):
                raise Reject("storage value encoding")
            word = int.from_bytes(v, "big")
        if not (_is_number(entry.get("value")) and int(entry["value"], 16) == word):
            raise Reject("claimed value differs from proven word")
        values[s] = word
    return {"exists": exists, "nonce": nonce, "balance": balance,
            "storageRoot": sroot, "codeHash": chash, "values": values}


# --- TAP-21 section 7.1: a word read as an address ---------------------------------
def address_word(word) -> bytes | None:
    """20-byte address if the word's upper 96 bits are zero, else None."""
    if isinstance(word, int) and not isinstance(word, bool) and 0 <= word < 1 << 256:
        b = word.to_bytes(32, "big")
    elif isinstance(word, (bytes, bytearray)) and len(word) <= 32:
        b = bytes(word).rjust(32, b"\x00")
    elif isinstance(word, str) and word[:2] == "0x" and len(word) > 2 and all(c in _HEX for c in word[2:]):
        v = int(word[2:], 16)
        if v >= 1 << 256:
            raise Reject("word out of range")
        b = v.to_bytes(32, "big")
    else:
        raise Reject("not a 32-byte word")
    return b[12:] if b[:12] == bytes(12) else None
