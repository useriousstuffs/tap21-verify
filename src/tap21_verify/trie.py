"""Merkle-Patricia proof walking, plain and secure (TAP-21 §5)."""
from __future__ import annotations

from .errors import InvalidTrie, Reject
from .hex import decode_hex
from .keccak import keccak256
from .rlp import RlpItem, decode_rlp, encoded_length

EMPTY_TRIE_ROOT = bytes.fromhex(
    "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
)  # keccak256(0x80)

HexLike = str | bytes | bytearray
NodeRef = bytes | list[RlpItem]


def _nibbles(raw: bytes) -> list[int]:
    return [n for byte in raw for n in (byte >> 4, byte & 0x0F)]


def _hex_prefix_decode(encoded: bytes) -> tuple[bool, list[int]]:
    """Decode hex-prefix encoding -> (is_leaf, path nibbles)."""
    if not encoded:
        raise InvalidTrie("empty hex-prefix path")
    flag = encoded[0] >> 4
    if flag > 3:
        raise InvalidTrie("hex-prefix flag above 3")
    nibbles = _nibbles(encoded)
    if flag & 1:
        return bool(flag & 2), nibbles[1:]
    if nibbles[1] != 0:
        raise InvalidTrie("even hex-prefix path has non-zero padding nibble")
    return bool(flag & 2), nibbles[2:]


def _child_ref(child: RlpItem) -> NodeRef:
    """Resolve a branch/extension child reference.

    A 32-byte string is a hash reference; a list is an embedded node whose
    encoded length must be below 32 bytes; anything else is rejected (§5 item 6).
    """
    if isinstance(child, bytes):
        if len(child) != 32:
            raise InvalidTrie("child reference is not 32 bytes")
        return child
    if isinstance(child, list):
        if encoded_length(child) >= 32:
            raise InvalidTrie("embedded node encoding is 32 bytes or longer")
        return child
    raise InvalidTrie("child reference is neither a 32-byte string nor a list")


def walk_proof(root: HexLike, key: HexLike, proof: object, secure: bool = False) -> bytes | None:
    """Walk a Merkle-Patricia proof per TAP-21 §5.

    Return the non-empty value bytes, ``None`` when the proof shows the key is
    absent, or raise :class:`InvalidTrie` (a :class:`~tap21_verify.errors.Reject`
    subclass) for any malformed root, key, proof entry or node.
    """
    try:
        root_bytes = decode_hex(root, 32)
    except Reject as exc:
        raise InvalidTrie(f"invalid trie root: {exc}") from exc
    try:
        key_bytes = decode_hex(key)
    except Reject as exc:
        raise InvalidTrie(f"invalid trie key: {exc}") from exc
    if secure and len(key_bytes) != 32:
        raise InvalidTrie("secure-mode key must be 32 bytes")
    if not isinstance(proof, (list, tuple)):
        raise InvalidTrie("proof is not a list")
    nodes: list[bytes] = []
    for entry in proof:
        try:
            nodes.append(decode_hex(entry))
        except Reject as exc:
            raise InvalidTrie(f"invalid proof node encoding: {exc}") from exc

    if root_bytes == EMPTY_TRIE_ROOT:
        if not nodes or (len(nodes) == 1 and nodes[0] == b"\x80"):
            return None
        raise InvalidTrie("non-empty proof for the empty trie")

    path = _nibbles(key_bytes)
    i = 0
    j = 0
    ref: NodeRef = root_bytes

    while True:
        if isinstance(ref, bytes):
            if j >= len(nodes):
                raise InvalidTrie("proof ends before the walk reached a value or absence")
            if keccak256(nodes[j]) != ref:
                raise InvalidTrie("proof node does not hash to its reference")
            decoded = decode_rlp(nodes[j])
            j += 1
            if not isinstance(decoded, list):
                raise InvalidTrie("trie node is not an RLP list")
            node = decoded
        else:
            node = ref

        result: bytes | None
        if len(node) == 17:
            for child in node[:16]:
                if isinstance(child, bytes):
                    if len(child) not in (0, 32):
                        raise InvalidTrie("branch child has invalid length")
                elif not isinstance(child, list):
                    raise InvalidTrie("branch child has invalid type")
            if not isinstance(node[16], bytes):
                raise InvalidTrie("branch value slot is not a string")
            if i == len(path):
                if secure:
                    raise InvalidTrie("branch value in a secure trie")
                result = node[16] or None
            elif secure and node[16]:
                raise InvalidTrie("branch value in a secure trie")
            else:
                child = node[path[i]]
                i += 1
                if isinstance(child, bytes) and not child:
                    result = None
                else:
                    ref = _child_ref(child)
                    continue
        elif len(node) == 2:
            encoded_path, value = node
            if not isinstance(encoded_path, bytes) or not encoded_path:
                raise InvalidTrie("node path is not a non-empty string")
            is_leaf, node_path = _hex_prefix_decode(encoded_path)
            if is_leaf:
                if not isinstance(value, bytes) or not value:
                    raise InvalidTrie("leaf value is not a non-empty string")
                if path[i:] == node_path:
                    result = value
                elif secure and len(node_path) != len(path) - i:
                    raise InvalidTrie("secure leaf path length differs from remaining key")
                else:
                    result = None
            else:
                if not node_path:
                    raise InvalidTrie("extension has an empty path")
                if path[i:i + len(node_path)] != node_path:
                    result = None
                else:
                    i += len(node_path)
                    ref = _child_ref(value)
                    continue
        else:
            raise InvalidTrie("trie node has neither 2 nor 17 items")

        if j != len(nodes):
            raise InvalidTrie("unused proof nodes")
        return result
