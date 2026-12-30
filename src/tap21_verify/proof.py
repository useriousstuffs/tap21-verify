"""EIP-1186 account and storage proof verification (TAP-21 §6)."""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from .errors import InvalidProof
from .hex import decode_address, decode_hex, hex_string_equals, is_number, number_equals, to_hex
from .keccak import keccak256
from .rlp import decode_rlp
from .trie import EMPTY_TRIE_ROOT, walk_proof

EMPTY_CODE_HASH = bytes.fromhex(
    "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
)  # keccak256(b"")
SLOT_LIMIT = 1 << 256


@dataclass(frozen=True)
class AccountProof:
    """Values proven by one EIP-1186 account answer against a state root."""

    address: bytes
    exists: bool
    nonce: int
    balance: int
    storage_root: bytes
    code_hash: bytes
    values: dict[int, int]

    def word(self, slot: int) -> int | None:
        """A proven storage word, or ``None`` if the slot was not requested."""
        return self.values.get(slot)

    def to_dict(self) -> dict[str, Any]:
        """Hex-oriented representation for reports and debugging."""
        return {
            "address": to_hex(self.address),
            "exists": self.exists,
            "nonce": self.nonce,
            "balance": self.balance,
            "storageRoot": to_hex(self.storage_root),
            "codeHash": to_hex(self.code_hash),
            "values": {slot: hex(word) for slot, word in sorted(self.values.items())},
        }


def _validated_slots(slots: Sequence[int]) -> list[int]:
    if isinstance(slots, (str, bytes, bytearray)) or not isinstance(slots, Sequence):
        raise InvalidProof("slots is not a sequence")
    out: list[int] = []
    for slot in slots:
        if isinstance(slot, bool) or not isinstance(slot, int) or not 0 <= slot < SLOT_LIMIT:
            raise InvalidProof("slot out of range")
        out.append(slot)
    return out


def verify_account(
    state_root: bytes | bytearray | str,
    address: bytes | bytearray | str,
    slots: Sequence[int],
    answer: object,
) -> AccountProof:
    """Check an ``eth_getProof`` answer against *state_root* for *address* and *slots*.

    Every malformed or inconsistent answer raises a :class:`Reject` subclass.
    No field of *answer* other than the ones TAP-21 §6 names is used.
    """
    root = decode_hex(state_root, 32)
    addr = decode_address(address)
    requested = _validated_slots(slots)

    if not isinstance(answer, dict):
        raise InvalidProof("proof answer is not a JSON object")
    claimed_address = answer.get("address")
    if isinstance(claimed_address, str) and not hex_string_equals(claimed_address, addr):
        raise InvalidProof("answer names another address")

    account_raw = walk_proof(root, keccak256(addr), answer.get("accountProof"), secure=True)
    if account_raw is None:
        exists = False
        nonce = 0
        balance = 0
        storage_root = EMPTY_TRIE_ROOT
        code_hash = EMPTY_CODE_HASH
    else:
        fields = decode_rlp(account_raw)
        if not isinstance(fields, list) or len(fields) != 4:
            raise InvalidProof("account RLP is not a four-item list")
        nonce_b, balance_b, storage_root_b, code_hash_b = fields
        if not (
            isinstance(nonce_b, bytes)
            and isinstance(balance_b, bytes)
            and isinstance(storage_root_b, bytes)
            and isinstance(code_hash_b, bytes)
        ):
            raise InvalidProof("account fields must be strings")
        if nonce_b[:1] == b"\x00" or balance_b[:1] == b"\x00":
            raise InvalidProof("account nonce or balance has a leading zero byte")
        if len(storage_root_b) != 32 or len(code_hash_b) != 32:
            raise InvalidProof("account storageRoot and codeHash must be 32 bytes")
        exists = True
        nonce = int.from_bytes(nonce_b, "big")
        balance = int.from_bytes(balance_b, "big")
        storage_root = storage_root_b
        code_hash = code_hash_b
        if "storageHash" in answer and not hex_string_equals(answer["storageHash"], storage_root):
            raise InvalidProof("storageHash differs from the proven storageRoot")

    entries = answer.get("storageProof")
    if not isinstance(entries, list):
        raise InvalidProof("storageProof is not a list")

    values: dict[int, int] = {}
    for slot in requested:
        hits = [
            entry
            for entry in entries
            if isinstance(entry, dict)
            and is_number(entry.get("key"))
            and number_equals(entry["key"], slot)
        ]
        if len(hits) != 1:
            raise InvalidProof("requested slot is not answered exactly once")
        entry = hits[0]
        raw = walk_proof(
            storage_root,
            keccak256(slot.to_bytes(32, "big")),
            entry.get("proof"),
            secure=True,
        )
        if raw is None:
            word = 0
        else:
            encoded = decode_rlp(raw)
            if not isinstance(encoded, bytes) or not 1 <= len(encoded) <= 32 or encoded[0] == 0:
                raise InvalidProof("storage value is not 1 to 32 bytes without a leading zero")
            word = int.from_bytes(encoded, "big")
        if not is_number(entry.get("value")) or not number_equals(entry["value"], word):
            raise InvalidProof("claimed storage value differs from the proven word")
        values[slot] = word

    return AccountProof(
        address=addr,
        exists=exists,
        nonce=nonce,
        balance=balance,
        storage_root=storage_root,
        code_hash=code_hash,
        values=values,
    )
