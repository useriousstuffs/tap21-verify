"""Test helpers: synthetic secure MPT/state builder, site fixture and vector fake transport.

Nothing here is imported by the package; these helpers let tests construct
valid proofs for arbitrary synthetic state (so gates, layouts and outcome
paths can be exercised without network access) and replay the pinned mainnet
vector as a fake JSON-RPC provider.
"""
from __future__ import annotations

import copy
import threading
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from tap21_verify.abi import (
    cpu_at_call,
    cpu_count_call,
    file_info_call,
    implementation_call,
    is_cpu_call,
    owner_of_call,
)
from tap21_verify.chains import ChainSpec, get_chain
from tap21_verify.decode import (
    AccountEntry,
    BlockRef,
    Capture,
    Contracts,
    Inputs,
)
from tap21_verify.errors import RevertError, RpcError
from tap21_verify.hex import decode_address, encode_quantity, normalize_address, to_hex
from tap21_verify.keccak import keccak256
from tap21_verify.layouts import (
    BEACON_IMPLEMENTATION_SLOT,
    BEACON_SLOT,
    CPU_COUNT_SLOT,
    IMPLEMENTATION_SLOT,
    MODULUS,
    cpu_at_slot,
    file_record_slot,
    is_cpu_slot,
    owner_of_slot,
)
from tap21_verify.outcomes import COVERED_READS
from tap21_verify.rlp import encode_rlp
from tap21_verify.trie import EMPTY_TRIE_ROOT
from tap21_verify.words import WORD_MODULUS

EMPTY_CODE_HASH = keccak256(b"")

# ---------------------------------------------------------------------------
# ABI return encoders
# ---------------------------------------------------------------------------


def abi_word(value: int) -> str:
    return "0x" + value.to_bytes(32, "big").hex()


def abi_address(address: str) -> str:
    return abi_word(int(normalize_address(address), 16))


def abi_file_info(info: dict[str, Any]) -> str:
    raw = info["contentType"].encode("utf-8")
    padded = raw + bytes((-len(raw)) % 32)
    head = (
        int(info["size"]).to_bytes(32, "big")
        + (5 * 32).to_bytes(32, "big")
        + bytes.fromhex(info["sha256Hash"][2:])
        + int(info["updatedAt"]).to_bytes(32, "big")
        + int(info["chunkCount"]).to_bytes(32, "big")
    )
    tail = len(raw).to_bytes(32, "big") + padded
    return "0x" + (head + tail).hex()


def solidity_string_slots(file_slot: int, text: str, *, force_long: bool = False) -> dict[int, int]:
    """Storage slots holding a Solidity ``string`` at ``F + 3`` (short or long form)."""
    raw = text.encode("utf-8")
    n = len(raw)
    base_slot = (file_slot + 3) % MODULUS
    if n <= 31 and not force_long:
        # Solidity short-string layout: data bytes, zero padding, final byte 2*len.
        data = raw + bytes(31 - n) + bytes([n * 2])
        return {base_slot: int.from_bytes(data, "big")}
    data_base = int.from_bytes(keccak256(base_slot.to_bytes(32, "big")), "big")
    slots: dict[int, int] = {base_slot: n * 2 + 1}
    for k in range(0, n, 32):
        chunk = raw[k:k + 32].ljust(32, b"\x00")
        slots[(data_base + k // 32) % MODULUS] = int.from_bytes(chunk, "big")
    return slots


# ---------------------------------------------------------------------------
# Synthetic Merkle-Patricia trie with proof generation
# ---------------------------------------------------------------------------


def _nibbles(data: bytes) -> tuple[int, ...]:
    return tuple(n for byte in data for n in (byte >> 4, byte & 0x0F))


def _hex_prefix(nibbles: Sequence[int], leaf: bool) -> bytes:
    flag = 2 if leaf else 0
    rest = list(nibbles)
    out: list[int] = []
    if len(rest) % 2 == 1:
        flag |= 1
        out.append(flag * 16 + rest[0])
        rest = rest[1:]
    else:
        out.append(flag * 16)
    for k in range(0, len(rest), 2):
        out.append(rest[k] * 16 + rest[k + 1])
    return bytes(out)


class _Node:
    __slots__ = ("item", "encoded", "kind", "nibbles", "value", "children")

    def __init__(
        self,
        item: list[Any],
        kind: str,
        nibbles: Sequence[int] = (),
        value: bytes | None = None,
        children: dict[int, _Node] | None = None,
    ) -> None:
        self.item = item
        self.encoded = encode_rlp(item)
        self.kind = kind
        self.nibbles = tuple(nibbles)
        self.value = value
        self.children: dict[int, _Node] = children or {}


def _child_ref(child: _Node) -> Any:
    """Hash reference for a node of 32+ encoded bytes, else the embedded node itself."""
    return keccak256(child.encoded) if len(child.encoded) >= 32 else child.item


def _make_branch(value: bytes | None, entries: list[tuple[tuple[int, ...], bytes]]) -> _Node:
    items: list[Any] = [b""] * 17
    if value is not None:
        items[16] = value
    groups: dict[int, list[tuple[tuple[int, ...], bytes]]] = {}
    for path, val in entries:
        groups.setdefault(path[0], []).append((path[1:], val))
    children: dict[int, _Node] = {}
    for nibble in sorted(groups):
        child = _build_node(groups[nibble])
        children[nibble] = child
        items[nibble] = _child_ref(child)
    return _Node(items, "branch", (), value, children)


def _build_node(entries: list[tuple[tuple[int, ...], bytes]]) -> _Node:
    if not entries:
        raise ValueError("empty trie node")
    if len(entries) == 1:
        # A single entry is a leaf; its path may be empty (branch child case).
        path, value = entries[0]
        return _Node([_hex_prefix(path, True), value], "leaf", path, value)
    empty = [val for path, val in entries if not path]
    if empty:
        if len(empty) != 1:
            raise ValueError("duplicate key in trie")
        rest = [(path, val) for path, val in entries if path]
        return _make_branch(empty[0], rest)
    prefix = entries[0][0]
    for path, _ in entries[1:]:
        k = 0
        while k < len(prefix) and k < len(path) and prefix[k] == path[k]:
            k += 1
        prefix = prefix[:k]
    if prefix:
        child = _build_node([(path[len(prefix):], val) for path, val in entries])
        return _Node([_hex_prefix(prefix, False), _child_ref(child)], "extension", prefix, None, {0: child})
    return _make_branch(None, entries)


class MiniTrie:
    """Canonical Merkle-Patricia trie over raw (already hashed, for secure tries) byte keys."""

    def __init__(self, items: dict[bytes, bytes]) -> None:
        if any(not v for v in items.values()):
            raise ValueError("trie values must be non-empty")
        self._root: _Node | None = None
        if not items:
            self.root = EMPTY_TRIE_ROOT
        else:
            entries = [(_nibbles(key), value) for key, value in items.items()]
            node = _build_node(entries)
            self._root = node
            self.root = keccak256(node.encoded)

    def proof(self, key: bytes) -> list[bytes]:
        """Encoded nodes visited while looking *key* up (root always first)."""
        if self._root is None:
            return []
        path = _nibbles(key)
        node = self._root
        out: list[bytes] = [node.encoded]
        i = 0
        while node.kind != "leaf":
            if node.kind == "extension":
                n = len(node.nibbles)
                if path[i:i + n] != node.nibbles:
                    return out
                i += n
                child = node.children[0]
            else:
                if i == len(path):
                    return out
                child = node.children.get(path[i])
                if child is None:
                    return out
                i += 1
            if len(child.encoded) >= 32:
                out.append(child.encoded)
            node = child
        return out


def _minimal_int(value: int) -> bytes:
    return b"" if value == 0 else value.to_bytes((value.bit_length() + 7) // 8, "big")


def account_rlp(nonce: int, balance: int, storage_root: bytes, code_hash: bytes) -> bytes:
    return encode_rlp([_minimal_int(nonce), _minimal_int(balance), storage_root, code_hash])


def storage_leaf_word(word: int) -> bytes:
    if word <= 0 or word >= WORD_MODULUS:
        raise ValueError("storage word out of range")
    return encode_rlp(word.to_bytes((word.bit_length() + 7) // 8, "big"))


@dataclass
class AccountData:
    nonce: int = 1
    balance: int = 0
    code_hash: bytes = EMPTY_CODE_HASH
    storage: dict[int, int] = field(default_factory=dict)


class StateBuilder:
    """Build a synthetic Ethereum state trie and EIP-1186 answers for it."""

    def __init__(self, accounts: dict[bytes, AccountData]) -> None:
        self._accounts = accounts
        self._storage_tries: dict[bytes, MiniTrie] = {}
        self._storage_roots: dict[bytes, bytes] = {}
        state_items: dict[bytes, bytes] = {}
        for address, acct in accounts.items():
            storage_items: dict[bytes, bytes] = {}
            for slot, word in acct.storage.items():
                if word == 0:
                    continue
                storage_items[keccak256(slot.to_bytes(32, "big"))] = storage_leaf_word(word)
            trie = MiniTrie(storage_items)
            self._storage_tries[address] = trie
            self._storage_roots[address] = trie.root
            state_items[keccak256(address)] = account_rlp(acct.nonce, acct.balance, trie.root, acct.code_hash)
        self._state_trie = MiniTrie(state_items)
        self.state_root = self._state_trie.root

    def get_proof(self, address: bytes | str, slots: Sequence[int]) -> dict[str, Any]:
        addr = decode_address(address)
        account_proof = [to_hex(node) for node in self._state_trie.proof(keccak256(addr))]
        acct = self._accounts.get(addr)
        entries: list[dict[str, Any]] = []
        for slot in slots:
            if acct is None:
                entries.append({"key": hex(slot), "value": "0x0", "proof": []})
            else:
                word = acct.storage.get(slot, 0)
                trie = self._storage_tries[addr]
                nodes = [to_hex(node) for node in trie.proof(keccak256(slot.to_bytes(32, "big")))]
                entries.append({"key": hex(slot), "value": hex(word), "proof": nodes})
        if acct is None:
            return {
                "address": to_hex(addr),
                "accountProof": account_proof,
                "balance": "0x0",
                "codeHash": to_hex(EMPTY_CODE_HASH),
                "nonce": "0x0",
                "storageHash": to_hex(EMPTY_TRIE_ROOT),
                "storageProof": entries,
            }
        return {
            "address": to_hex(addr),
            "accountProof": account_proof,
            "balance": hex(acct.balance),
            "codeHash": to_hex(acct.code_hash),
            "nonce": hex(acct.nonce),
            "storageHash": to_hex(self._storage_roots[addr]),
            "storageProof": entries,
        }


# ---------------------------------------------------------------------------
# Synthetic TAP-21 site fixture (happy path with easy mutations)
# ---------------------------------------------------------------------------

DEFAULT_CONTAINER = "0x86ddaef00401e3f10418398d67d7189fc458ea95"
DEFAULT_PROCESSOR = "0x50a994e71615474b55559ff4f500928fbc339dd9"
DEFAULT_OWNER = "0x571d447f4f24688ec35ccf07f1d6993655f6af15"
DEFAULT_TOKEN_ID = 4246
DEFAULT_SHA256 = "0x275c896aa347670b19e8ed11256165dbabadb0f9e3c947370b591130acb507b8"
DEFAULT_CONTENT_TYPE = "text/html; charset=utf-8"

ACCOUNT_NAMES = ("factory", "siteStore", "processor", "beacon")


@dataclass
class SiteParts:
    """Mutable description of one synthetic site used to build captures."""

    chain: ChainSpec
    inputs: Inputs
    contracts: Contracts
    slots: dict[str, dict[int, int]]
    reads: dict[str, Any]
    code_hashes: dict[str, bytes] = field(default_factory=dict)
    policy: str = "required"
    block_number: int = 1_000
    pin_lag: int | None = 5

    def account_address(self, name: str) -> str:
        if name == "factory":
            return self.chain.factory
        if name == "siteStore":
            return self.chain.site_store
        if name == "processor":
            if self.contracts.processor is None:
                raise ValueError("site has no processor contract")
            return self.contracts.processor
        if name == "beacon":
            return self.chain.beacon
        raise KeyError(name)


def default_site(
    *,
    chain_id: int = 56,
    path: str = "index.html",
    token_id: int = DEFAULT_TOKEN_ID,
    processor_number: int = 0,
    cpu_count: int = 3,
    processor: str = DEFAULT_PROCESSOR,
    owner: str | None = DEFAULT_OWNER,
    content_type: str = DEFAULT_CONTENT_TYPE,
    size: int = 19770,
    updated_at: int = 1789981231,
    sha256: str = DEFAULT_SHA256,
    chunk_count: int = 1,
    factory_impl: str | None = None,
    site_impl: str | None = None,
    processor_code_hash: str | None = None,
    processor_beacon: str | None = None,
    beacon_impl: str | None = None,
    beacon_code_hash: str | None = None,
    is_cpu_word: int = 1,
    include_processor: bool = True,
    policy: str = "required",
    content_type_force_long: bool = False,
) -> SiteParts:
    """A synthetic site whose proofs, reads and gates all verify (all six proven)."""
    chain = get_chain(chain_id)
    inputs = Inputs.create(DEFAULT_CONTAINER, path, token_id, processor_number)
    processor_active = include_processor and processor_number < cpu_count
    contracts = Contracts.for_chain(chain_id, processor if processor_active else None)
    impl = lambda value, default: normalize_address(value if value is not None else default)  # noqa: E731

    file_slot = file_record_slot(inputs.container, path)
    site_slots: dict[int, int] = {
        IMPLEMENTATION_SLOT: int(impl(site_impl, chain.site_store_implementation), 16),
        file_slot: chunk_count,
        (file_slot + 1) % MODULUS: (size % (1 << 32)) | ((updated_at % (1 << 40)) << 32),
        (file_slot + 2) % MODULUS: int(sha256, 16),
    }
    base_content_slot = (file_slot + 3) % MODULUS
    content_slots = solidity_string_slots(file_slot, content_type, force_long=content_type_force_long)
    # Add the content word (short or long form) and any long-string chunk slots.
    for slot, word in content_slots.items():
        site_slots[slot] = word
    assert base_content_slot in site_slots

    factory_slots: dict[int, int] = {
        IMPLEMENTATION_SLOT: int(impl(factory_impl, chain.factory_implementation), 16),
        CPU_COUNT_SLOT: cpu_count,
    }
    for index in range(cpu_count):
        factory_slots[cpu_at_slot(index)] = int(processor, 16)
    if processor_active:
        factory_slots[is_cpu_slot(processor)] = is_cpu_word

    reads: dict[str, Any] = {
        "cpuCount": cpu_count,
        "cpuAt": processor if processor_number < cpu_count else {"revert": True},
        "isCPU": is_cpu_word == 1,
        "ownerOf": owner if owner is not None else {"revert": True},
        "fileInfo": {
            "size": size,
            "updatedAt": updated_at,
            "sha256Hash": sha256.lower(),
            "chunkCount": chunk_count,
            "contentType": content_type,
        },
        "beaconImplementation": impl(beacon_impl, chain.beacon_implementation),
    }

    slots: dict[str, dict[int, int]] = {"factory": factory_slots, "siteStore": site_slots}
    code_hashes: dict[str, bytes] = {}
    if processor_active:
        slots["processor"] = {
            owner_of_slot(token_id): int(owner, 16) if owner is not None else 0,
            BEACON_SLOT: int(impl(processor_beacon, chain.beacon), 16),
        }
        code_hashes["processor"] = bytes.fromhex(
            (processor_code_hash if processor_code_hash is not None else chain.processor_code_hash)[2:]
        )
    slots["beacon"] = {
        BEACON_IMPLEMENTATION_SLOT: int(impl(beacon_impl, chain.beacon_implementation), 16),
    }
    code_hashes["beacon"] = bytes.fromhex(
        (beacon_code_hash if beacon_code_hash is not None else chain.beacon_code_hash)[2:]
    )

    return SiteParts(
        chain=chain,
        inputs=inputs,
        contracts=contracts,
        slots=slots,
        reads=reads,
        code_hashes=code_hashes,
        policy=policy,
    )


ProofMutator = Callable[[str, dict[str, Any]], dict[str, Any]]


def build_capture(
    parts: SiteParts,
    *,
    request_slots: dict[str, Sequence[int]] | None = None,
    drop_accounts: Iterable[str] = (),
    absent_accounts: Iterable[str] = (),
    extra_entries: Sequence[tuple[str, Sequence[int]]] = (),
    proof_mutator: ProofMutator | None = None,
) -> Capture:
    """Build a ``Capture`` with valid synthetic proofs for *parts*."""
    dropped = set(drop_accounts)
    absent = set(absent_accounts)
    request_slots = request_slots or {}
    names = [name for name in ACCOUNT_NAMES if name in parts.slots]

    accounts: dict[bytes, AccountData] = {}
    prepared: list[tuple[str, str, list[int]]] = []
    for name in names:
        if name in dropped:
            continue
        address = parts.account_address(name)
        if name not in absent:
            accounts[bytes.fromhex(address[2:])] = AccountData(
                code_hash=parts.code_hashes.get(name, EMPTY_CODE_HASH),
                storage=dict(parts.slots[name]),
            )
        wanted = list(request_slots[name]) if name in request_slots else list(parts.slots[name])
        prepared.append((name, address, wanted))
    for name, slots in extra_entries:
        prepared.append((name, parts.account_address(name), list(slots)))

    builder = StateBuilder(accounts)
    entries: list[AccountEntry] = []
    for index, (name, address, wanted) in enumerate(prepared):
        answer = builder.get_proof(address, wanted)
        if proof_mutator is not None:
            answer = proof_mutator(f"{name}:{index}", answer)
        entries.append(AccountEntry(address=address, slots=tuple(wanted), answer=answer))
    reads = {key: copy.deepcopy(value) for key, value in parts.reads.items() if key in COVERED_READS}
    not_covered = tuple(sorted(key for key in parts.reads if key not in COVERED_READS))
    block = BlockRef(
        number=parts.block_number,
        hash="0x" + "ab" * 32,
        state_root=to_hex(builder.state_root),
        pin_lag=parts.pin_lag,
    )
    return Capture(
        chain_id=parts.chain.chain_id,
        block=block,
        inputs=parts.inputs,
        contracts=parts.contracts,
        policy=parts.policy,
        accounts=tuple(entries),
        reads=reads,
        not_covered=not_covered,
    )


# ---------------------------------------------------------------------------
# Injected transport and clocks
# ---------------------------------------------------------------------------


class VirtualClock:
    """Manually advanced clock for deterministic grace-window tests."""

    def __init__(self, start: float = 0.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += seconds
        return self.now


class FixedClock:
    """Clock that always returns the same instant."""

    def __init__(self, value: float = 0.0) -> None:
        self.value = value

    def __call__(self) -> float:
        return self.value


def vector_answers(record: dict[str, Any]) -> dict[str, str]:
    """``eth_call`` calldata -> ABI return for the covered reads of a legacy record."""
    reads = record["reads"]
    inputs = record["inputs"]
    answers = {
        cpu_count_call(): abi_word(reads["cpuCount"]),
        cpu_at_call(inputs["processorNumber"]): abi_address(reads["cpuAt"]),
        is_cpu_call(reads["cpuAt"]): abi_word(1 if reads["isCPU"] else 0),
        owner_of_call(inputs["tokenId"]): abi_address(reads["ownerOf"]),
        file_info_call(inputs["container"], inputs["path"]): abi_file_info(reads["fileInfo"]),
        implementation_call(): abi_address(reads["beaconImplementation"]),
    }
    return answers


class VectorTransport:
    """Fake JSON-RPC transport replaying a ``layouts-mainnet`` chain record.

    Every provider answer comes from the pinned vector (headers, ABI-encoded
    ``eth_call`` returns, proof answers filtered to the requested storage
    keys).  Tests override individual methods per URL or per calldata to
    simulate provider failures, disagreements and invalid proofs.
    """

    def __init__(self, record: dict[str, Any], *, default_rpc_urls: Sequence[str] = ("http://a.rpc", "http://b.rpc")) -> None:
        self.record = record
        self.block = int(record["block"]["number"])
        self.block_hex = encode_quantity(self.block)
        default_heads = {url: self.block + 2 + i for i, url in enumerate(default_rpc_urls)}
        self.head_overrides: dict[str, Any] = dict(default_heads)
        self.header_overrides: dict[str, Any] = {}
        self.call_overrides: dict[str, Any] = {}
        self.proof_overrides: dict[str, Any] = {}
        self.proof_missing_ok = False  # if True, absent vector slots yield a synthetic error
        self.answers = vector_answers(record)
        self.accounts = {entry["address"].lower(): entry for entry in record["accounts"]}
        self.calls: list[tuple[str, str, Any]] = []
        self.lock = threading.Lock()
        self._active = 0
        self.max_active = 0

    # -- helpers ----------------------------------------------------------

    def _record_call(self, url: str, method: str, params: Any) -> None:
        with self.lock:
            self.calls.append((url, method, copy.deepcopy(params)))

    def count(self, method: str | None = None, url: str | None = None) -> int:
        with self.lock:
            return sum(
                1 for u, m, _ in self.calls if (method is None or m == method) and (url is None or u == url)
            )

    def methods_for(self, url: str) -> list[str]:
        with self.lock:
            return [m for u, m, _ in self.calls if u == url]

    def _resolve(self, override: Any, *args: Any) -> Any:
        if isinstance(override, BaseException):
            raise override
        if callable(override):
            return override(*args)
        return copy.deepcopy(override)

    def _default_head(self, url: str) -> Any:
        return hex(self.head_overrides[url])

    def _default_header(self, block_hex: str) -> dict[str, Any]:
        return {
            "number": hex(self.block),
            "hash": self.record["block"]["hash"],
            "stateRoot": self.record["block"]["stateRoot"],
            "extraIgnored": True,
        }

    def _default_call(self, data: str) -> Any:
        if data in self.answers:
            return self.answers[data]
        raise RevertError(-32000, "execution reverted: unknown selector")

    def _default_proof(self, _url: str, address: str, slots: Sequence[str], _block_hex: str) -> dict[str, Any]:
        entry = self.accounts.get(address.lower())
        if entry is None:
            raise RpcError(-32000, "unknown account")
        wanted = {int(s, 16) for s in slots}
        present = {int(sp["key"], 16) for sp in entry["answer"]["storageProof"]}
        if not wanted <= present:
            raise RpcError(-32000, "missing storage proof for requested slot")
        answer = copy.deepcopy(entry["answer"])
        answer["storageProof"] = [sp for sp in answer["storageProof"] if int(sp["key"], 16) in wanted]
        return answer

    # -- Transport protocol ----------------------------------------------

    def call(self, url: str, method: str, params: Sequence[Any]) -> Any:
        self._record_call(url, method, list(params))
        with self.lock:
            self._active += 1
            self.max_active = max(self.max_active, self._active)
        try:
            if method == "eth_blockNumber":
                override = self.head_overrides.get(url)
                if override is None:
                    raise RpcError(-32000, f"no fake head for {url}")
                if isinstance(override, int) and not isinstance(override, bool):
                    return hex(override)
                return self._resolve(override, self._default_head, url)
            if method == "eth_getBlockByNumber":
                block_hex = params[0]
                override = self.header_overrides.get(url)
                if override is not None:
                    return self._resolve(override, self._default_header, block_hex)
                return self._default_header(block_hex)
            if method == "eth_call":
                data = params[0]["data"]
                override = self.call_overrides.get(data)
                if override is not None:
                    return self._resolve(override, url, lambda: self._default_call(data))
                return self._default_call(data)
            if method == "eth_getProof":
                address, slots, block_hex = params
                override = self.proof_overrides.get(address.lower())
                if override is not None:
                    return self._resolve(
                        override, url, lambda: self._default_proof(url, address, slots, block_hex)
                    )
                return self._default_proof(url, address, slots, block_hex)
            raise AssertionError(f"unexpected JSON-RPC method {method!r}")
        finally:
            with self.lock:
                self._active -= 1
