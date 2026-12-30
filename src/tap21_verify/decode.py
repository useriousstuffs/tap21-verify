"""Offline capture loading, proof evaluation and report construction (TAP-21 §7-§8)."""
from __future__ import annotations

import copy
import hashlib
import json
import math
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, cast

from .chains import ChainSpec, get_chain
from .errors import CaptureError, ConfigurationError, LayoutError, LayoutUnavailable, Reject
from .gates import GateResults, evaluate_gates
from .hex import is_address_string, is_hex_string, normalize_address, to_hex
from .layouts import (
    BEACON_IMPLEMENTATION_SLOT,
    CPU_COUNT_SLOT,
    MAX_CONTENT_CHUNKS,
    MODULUS,
    content_type_chunk_slots,
    cpu_at_slot,
    decode_file_info_from_mapping,
    file_record_slot,
    is_cpu_slot,
    owner_of_slot,
    slot_hex,
)
from .outcomes import (
    COVERED_READS,
    POLICIES,
    REQUIRED,
    REVERT_ANSWER,
    decide_outcome,
    exit_code_for_summary,
    is_revert_answer,
    summarize,
    validate_policy,
)
from .proof import AccountProof, verify_account
from .words import address_word_hex

DECODED_KEYS: tuple[str, ...] = (
    "cpuCount",
    "cpuAt",
    "isCPU",
    "ownerOf",
    "fileInfo",
    "beaconImplementation",
)


@dataclass(frozen=True)
class BlockRef:
    """The pinned block header a capture refers to."""

    number: int
    hash: str
    state_root: str
    pin_lag: int | None = None


@dataclass(frozen=True)
class Inputs:
    """Explicit user inputs for one site resolution."""

    container: str
    path: str
    token_id: int
    processor_number: int

    @classmethod
    def create(cls, container: object, path: object, token_id: object, processor_number: object) -> Inputs:
        """Validate and normalize untrusted user inputs (raises ConfigurationError)."""
        if not isinstance(container, str) or not is_address_string(container):
            raise ConfigurationError("container must be a 0x-prefixed 20-byte hex address")
        if not isinstance(path, str):
            raise ConfigurationError("path must be a string")
        if isinstance(token_id, bool) or not isinstance(token_id, int) or not 0 <= token_id < (1 << 256):
            raise ConfigurationError("token id must be an integer in [0, 2**256)")
        if (
            isinstance(processor_number, bool)
            or not isinstance(processor_number, int)
            or not 0 <= processor_number < (1 << 256)
        ):
            raise ConfigurationError("processor number must be an integer in [0, 2**256)")
        return cls(normalize_address(container), path, token_id, processor_number)

    def to_dict(self) -> dict[str, Any]:
        return {
            "container": self.container,
            "path": self.path,
            "tokenId": self.token_id,
            "processorNumber": self.processor_number,
        }


@dataclass(frozen=True)
class Contracts:
    """Contracts named by a capture; factory/site store/beacon must be the chain's."""

    factory: str
    site_store: str
    processor: str | None
    beacon: str

    @classmethod
    def for_chain(cls, chain_id: int, processor: object | None = None) -> Contracts:
        """Build the registry contracts for *chain_id* with an optional processor address."""
        chain = get_chain(chain_id)
        proc: str | None = None
        if processor is not None:
            if not isinstance(processor, str) or not is_address_string(processor):
                raise ConfigurationError("processor must be a 0x-prefixed 20-byte hex address")
            proc = normalize_address(processor)
        return cls(factory=chain.factory, site_store=chain.site_store, processor=proc, beacon=chain.beacon)

    def to_dict(self) -> dict[str, str | None]:
        return {
            "factory": self.factory,
            "siteStore": self.site_store,
            "processor": self.processor,
            "beacon": self.beacon,
        }


@dataclass(frozen=True)
class AccountEntry:
    """One raw ``eth_getProof`` answer in a capture."""

    address: str
    slots: tuple[int, ...]
    answer: Any


@dataclass(frozen=True)
class Capture:
    """A self-contained bundle: adopted header, TAP-10 answers and proof answers."""

    chain_id: int
    block: BlockRef
    inputs: Inputs
    contracts: Contracts
    policy: str
    accounts: tuple[AccountEntry, ...]
    reads: dict[str, Any]
    not_covered: tuple[str, ...] = ()


# ---------------------------------------------------------------------------
# Strict JSON and field validation
# ---------------------------------------------------------------------------


#: Upper bound on decimal digits in a JSON integer literal.  Keeps behaviour
#: identical on Python 3.10 (no int-string limit) and 3.11+ (4300-digit limit).
MAX_JSON_INT_DIGITS = 1000


def loads_strict(text: str | bytes | bytearray) -> Any:
    """Parse JSON rejecting duplicate keys, non-finite numbers and deep nesting.

    Beyond plain :func:`json.loads`, this rejects duplicate object keys,
    ``NaN``/``Infinity`` constants, floats that overflow to infinity, integer
    literals longer than :data:`MAX_JSON_INT_DIGITS` digits (so acceptance does
    not depend on the Python version's int-string conversion limit), and
    nesting deep enough to exhaust the recursion limit.  Every failure is a
    :class:`CaptureError`.
    """
    if not isinstance(text, (str, bytes, bytearray)):
        raise CaptureError("capture JSON must be text or UTF-8 bytes")

    def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                raise CaptureError(f"duplicate JSON key {key!r}")
            out[key] = value
        return out

    def _bad_constant(name: str) -> Any:
        raise CaptureError(f"invalid JSON constant {name}")

    def _parse_int(literal: str) -> int:
        if len(literal) > MAX_JSON_INT_DIGITS:
            raise CaptureError(f"invalid JSON: integer literal exceeds {MAX_JSON_INT_DIGITS} digits")
        return int(literal)

    def _parse_float(literal: str) -> float:
        try:
            value = float(literal)
        except ValueError as exc:
            raise CaptureError(f"invalid JSON: {exc}") from exc
        if not math.isfinite(value):
            raise CaptureError("invalid JSON: non-finite number")
        return value

    try:
        return json.loads(
            text,
            object_pairs_hook=_no_duplicates,
            parse_constant=_bad_constant,
            parse_int=_parse_int,
            parse_float=_parse_float,
        )
    except json.JSONDecodeError as exc:
        raise CaptureError(f"invalid JSON: {exc}") from exc
    except UnicodeDecodeError as exc:  # bytes input that is not UTF-8 (or a str with lone surrogates)
        raise CaptureError(f"invalid UTF-8 in capture: {exc}") from exc
    except RecursionError as exc:
        raise CaptureError("invalid JSON: nesting is too deep") from exc
    except ValueError as exc:
        raise CaptureError(f"invalid JSON: {exc}") from exc


def _mapping(value: Any, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise CaptureError(f"{what} must be a JSON object")
    if not all(isinstance(k, str) for k in value):
        raise CaptureError(f"{what} has a non-string key")
    return cast(dict[str, Any], value)


def _field(obj: dict[str, Any], key: str, what: str) -> Any:
    if key not in obj:
        raise CaptureError(f"{what}.{key} is required")
    return obj[key]


def _uint(value: Any, what: str, *, bits: int = 256) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < (1 << bits):
        raise CaptureError(f"{what} must be an integer in [0, 2**{bits})")
    return value


def _string(value: Any, what: str) -> str:
    if not isinstance(value, str):
        raise CaptureError(f"{what} must be a string")
    return value


def _address(value: Any, what: str) -> str:
    if not isinstance(value, str) or not is_address_string(value):
        raise CaptureError(f"{what} must be a 0x-prefixed 20-byte hex address")
    return normalize_address(value)


def _bytes32(value: Any, what: str) -> str:
    if not isinstance(value, str) or not is_hex_string(value, 32):
        raise CaptureError(f"{what} must be a 0x-prefixed 32-byte hex string")
    return value.lower()


def _slot(value: Any, what: str) -> int:
    if not isinstance(value, str) or not is_hex_string(value, 32):
        raise CaptureError(f"{what} must be a 0x-prefixed 32-byte (64 hex digit) slot")
    return int(value, 16)


def _address_or_revert(value: Any, what: str) -> str | dict[str, bool]:
    if is_revert_answer(value):
        return dict(REVERT_ANSWER)
    if not isinstance(value, str) or not is_address_string(value):
        raise CaptureError(f"{what} must be a 0x-prefixed 20-byte address or {{\"revert\": true}}")
    return normalize_address(value)


def canonicalize_reads(raw: Any) -> tuple[dict[str, Any], list[str]]:
    """Validate adopted TAP-10 answers; return covered reads and sorted extra names.

    Unknown keys are TAP-10 reads outside TAP-21 §8.1 (for example ``accountOf``);
    they are listed as not covered and never interpreted.
    """
    d = _mapping(raw, "reads")
    covered: dict[str, Any] = {}
    extras: list[str] = []
    for key, value in d.items():
        if key == "cpuCount":
            covered[key] = _uint(value, "reads.cpuCount")
        elif key == "cpuAt":
            covered[key] = _address_or_revert(value, "reads.cpuAt")
        elif key == "isCPU":
            if not isinstance(value, bool):
                raise CaptureError("reads.isCPU must be true or false")
            covered[key] = value
        elif key == "ownerOf":
            covered[key] = _address_or_revert(value, "reads.ownerOf")
        elif key == "fileInfo":
            fi = _mapping(value, "reads.fileInfo")
            covered[key] = {
                "size": _uint(_field(fi, "size", "reads.fileInfo"), "reads.fileInfo.size", bits=32),
                "updatedAt": _uint(_field(fi, "updatedAt", "reads.fileInfo"), "reads.fileInfo.updatedAt", bits=40),
                "sha256Hash": _bytes32(_field(fi, "sha256Hash", "reads.fileInfo"), "reads.fileInfo.sha256Hash"),
                "chunkCount": _uint(_field(fi, "chunkCount", "reads.fileInfo"), "reads.fileInfo.chunkCount"),
                "contentType": _string(_field(fi, "contentType", "reads.fileInfo"), "reads.fileInfo.contentType"),
            }
        elif key == "beaconImplementation":
            covered[key] = _address_or_revert(value, "reads.beaconImplementation")
        else:
            extras.append(key)
    return covered, sorted(extras)


def _parse_block(raw: Any, chain: ChainSpec) -> BlockRef:
    d = _mapping(raw, "block")
    number = _uint(_field(d, "number", "block"), "block.number", bits=64)
    block_hash = _bytes32(_field(d, "hash", "block"), "block.hash")
    state_root = _bytes32(_field(d, "stateRoot", "block"), "block.stateRoot")
    pin_lag_raw = d.get("pinLag")
    pin_lag: int | None = None
    if pin_lag_raw is not None:
        pin_lag = _uint(pin_lag_raw, "block.pinLag", bits=64)
        if pin_lag > chain.max_pin_lag:
            raise CaptureError(
                f"block.pinLag {pin_lag} exceeds the {chain.name} cap of {chain.max_pin_lag} (TAP-10 §5.3)"
            )
    return BlockRef(number=number, hash=block_hash, state_root=state_root, pin_lag=pin_lag)


def _parse_inputs(raw: Any) -> Inputs:
    d = _mapping(raw, "inputs")
    try:
        return Inputs.create(
            _field(d, "container", "inputs"),
            _field(d, "path", "inputs"),
            _field(d, "tokenId", "inputs"),
            _field(d, "processorNumber", "inputs"),
        )
    except ConfigurationError as exc:
        raise CaptureError(f"inputs: {exc}") from exc


def _parse_contracts(raw: Any, chain: ChainSpec) -> Contracts:
    d = _mapping(raw, "contracts")
    factory = _address(_field(d, "factory", "contracts"), "contracts.factory")
    site_store = _address(_field(d, "siteStore", "contracts"), "contracts.siteStore")
    processor_raw = _field(d, "processor", "contracts")
    processor = None if processor_raw is None else _address(processor_raw, "contracts.processor")
    beacon = _address(_field(d, "beacon", "contracts"), "contracts.beacon")
    if factory != chain.factory:
        raise CaptureError(f"contracts.factory is not the {chain.name} factory {chain.factory}")
    if site_store != chain.site_store:
        raise CaptureError(f"contracts.siteStore is not the {chain.name} site store {chain.site_store}")
    if beacon != chain.beacon:
        raise CaptureError(f"contracts.beacon is not the {chain.name} circuit beacon {chain.beacon}")
    return Contracts(factory=factory, site_store=site_store, processor=processor, beacon=beacon)


def _parse_account_entry(raw: Any, index: int) -> AccountEntry:
    what = f"accounts[{index}]"
    d = _mapping(raw, what)
    address = _address(_field(d, "address", what), f"{what}.address")
    slots_raw = _field(d, "slots", what)
    if not isinstance(slots_raw, list):
        raise CaptureError(f"{what}.slots must be a JSON array")
    slots = tuple(_slot(s, f"{what}.slots[{i}]") for i, s in enumerate(slots_raw))
    return AccountEntry(address=address, slots=slots, answer=_field(d, "answer", what))


# ---------------------------------------------------------------------------
# Loading and serializing captures
# ---------------------------------------------------------------------------


def capture_from_record(doc: Any, *, chain_id: int | None = None, policy: str | None = None) -> Capture:
    """Parse a ``capture-v1`` document or a legacy chain record (as in layouts-mainnet.json)."""
    d = _mapping(doc, "capture document")
    schema = d.get("schema")
    if schema is not None and schema != "capture-v1":
        raise CaptureError(f"unsupported capture schema {schema!r}")
    doc_chain_id = _uint(_field(d, "chainId", "capture"), "chainId")
    if chain_id is not None and doc_chain_id != chain_id:
        raise CaptureError(f"capture is for chainId {doc_chain_id}, not {chain_id}")
    chain = get_chain(doc_chain_id)
    block = _parse_block(_field(d, "block", "capture"), chain)
    inputs = _parse_inputs(_field(d, "inputs", "capture"))
    contracts = _parse_contracts(_field(d, "contracts", "capture"), chain)
    if policy is not None:
        effective_policy = validate_policy(policy)
    elif schema == "capture-v1":
        doc_policy = _field(d, "policy", "capture")
        if not isinstance(doc_policy, str) or doc_policy not in POLICIES:
            raise CaptureError(f"policy must be one of {', '.join(POLICIES)}")
        effective_policy = doc_policy
    else:
        raw_policy = d.get("policy", REQUIRED)
        if not isinstance(raw_policy, str) or raw_policy not in POLICIES:
            raise CaptureError(f"policy must be one of {', '.join(POLICIES)}")
        effective_policy = raw_policy
    accounts_raw = _field(d, "accounts", "capture")
    if not isinstance(accounts_raw, list):
        raise CaptureError("accounts must be a JSON array")
    accounts = tuple(_parse_account_entry(item, i) for i, item in enumerate(accounts_raw))
    covered, extras = canonicalize_reads(_field(d, "reads", "capture"))
    return Capture(
        chain_id=doc_chain_id,
        block=block,
        inputs=inputs,
        contracts=contracts,
        policy=effective_policy,
        accounts=accounts,
        reads=covered,
        not_covered=tuple(extras),
    )


def load_capture_document(doc: Any, *, chain_id: int, policy: str | None = None) -> Capture:
    """Load a capture-v1 document, a legacy chain record, or a ``{"chains": [...]}`` bundle."""
    d = _mapping(doc, "capture document")
    if "chains" in d:
        chains = d["chains"]
        if not isinstance(chains, list):
            raise CaptureError("'chains' must be a JSON array")
        matches = [c for c in chains if isinstance(c, dict) and c.get("chainId") == chain_id]
        if not matches:
            raise CaptureError(f"no chain record for chainId {chain_id} in bundle")
        if len(matches) > 1:
            raise CaptureError(f"more than one chain record for chainId {chain_id} in bundle")
        return capture_from_record(matches[0], chain_id=chain_id, policy=policy)
    return capture_from_record(d, chain_id=chain_id, policy=policy)


def load_capture_file(path: str | Path, *, chain_id: int, policy: str | None = None) -> Capture:
    """Read and parse a capture JSON file."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise CaptureError(f"cannot read capture {path}: {exc}") from exc
    return load_capture_document(loads_strict(text), chain_id=chain_id, policy=policy)


def capture_to_dict(capture: Capture) -> dict[str, Any]:
    """Serialize a capture as a canonical ``capture-v1`` document (deterministic JSON)."""
    block: dict[str, Any] = {
        "number": capture.block.number,
        "hash": capture.block.hash,
        "stateRoot": capture.block.state_root,
    }
    if capture.block.pin_lag is not None:
        block["pinLag"] = capture.block.pin_lag
    return {
        "schema": "capture-v1",
        "chainId": capture.chain_id,
        "block": block,
        "inputs": capture.inputs.to_dict(),
        "contracts": capture.contracts.to_dict(),
        "policy": validate_policy(capture.policy),
        "accounts": [
            {
                "address": entry.address,
                "slots": [slot_hex(slot) for slot in entry.slots],
                "answer": copy.deepcopy(entry.answer),
            }
            for entry in capture.accounts
        ],
        "reads": {name: copy.deepcopy(capture.reads[name]) for name in COVERED_READS if name in capture.reads},
    }


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------


def verify_capture_accounts(capture: Capture) -> dict[str, AccountProof]:
    """Verify every account answer in *capture*; invalid answers are skipped.

    Valid entries for the same address (for example the two processor answers
    in the mainnet vector) are merged by normalized address.
    """
    merged: dict[str, AccountProof] = {}
    for entry in capture.accounts:
        try:
            proof = verify_account(capture.block.state_root, entry.address, entry.slots, entry.answer)
        except Reject:
            continue
        key = to_hex(proof.address)
        previous = merged.get(key)
        if previous is None:
            merged[key] = proof
        else:
            values = dict(previous.values)
            values.update(proof.values)
            merged[key] = replace(previous, values=values)
    return merged


@dataclass(frozen=True)
class _ReadCheck:
    proof_ok: bool
    gate_ok: bool
    layout_ok: bool = True
    proven: Any = None
    equal: bool | None = None


def _int_equals(adopted: Any, expected: int) -> bool:
    return isinstance(adopted, int) and not isinstance(adopted, bool) and adopted == expected


def _address_equals(adopted: Any, proven_addr: str) -> bool:
    return isinstance(adopted, str) and is_address_string(adopted) and adopted.lower() == proven_addr


def _file_info_equals(adopted: Any, proven: dict[str, Any]) -> bool:
    if not isinstance(adopted, dict):
        return False
    sha = adopted.get("sha256Hash")
    return (
        _int_equals(adopted.get("size"), proven["size"])
        and _int_equals(adopted.get("updatedAt"), proven["updatedAt"])
        and _int_equals(adopted.get("chunkCount"), proven["chunkCount"])
        and isinstance(sha, str)
        and sha.lower() == str(proven["sha256Hash"]).lower()
        and adopted.get("contentType") == proven["contentType"]
    )


def _check_file_info(capture: Capture, site: AccountProof | None, gate_ok: bool) -> _ReadCheck:
    if site is None:
        return _ReadCheck(False, gate_ok)
    file_slot = file_record_slot(capture.inputs.container, capture.inputs.path)
    base_slots = [file_slot, (file_slot + 1) % MODULUS, (file_slot + 2) % MODULUS, (file_slot + 3) % MODULUS]
    if any(s not in site.values for s in base_slots):
        return _ReadCheck(False, gate_ok)
    content_word = site.values[base_slots[3]]
    if content_word & 1:
        chunk_slots = content_type_chunk_slots(file_slot, content_word, max_chunks=MAX_CONTENT_CHUNKS)
        if chunk_slots is None:
            return _ReadCheck(True, gate_ok, False, None, None)
        if any(s not in site.values for s in chunk_slots):
            return _ReadCheck(False, gate_ok)
    try:
        info = decode_file_info_from_mapping(site.values, file_slot, max_chunks=MAX_CONTENT_CHUNKS)
    except LayoutError:
        return _ReadCheck(True, gate_ok, False, None, None)
    except LayoutUnavailable:  # pragma: no cover - guarded by the slot checks above
        return _ReadCheck(False, gate_ok)
    return _ReadCheck(True, gate_ok, True, info, _file_info_equals(capture.reads.get("fileInfo"), info))


def _evaluate_reads(
    capture: Capture,
    gates: GateResults,
    accounts: Mapping[str, AccountProof],
    policy: str,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    factory = accounts.get(capture.contracts.factory)
    site = accounts.get(capture.contracts.site_store)
    beacon = accounts.get(capture.contracts.beacon)
    processor_addr = capture.contracts.processor
    processor = accounts.get(processor_addr) if processor_addr is not None else None
    reads = capture.reads
    checks: dict[str, _ReadCheck] = {}

    count_word = None if factory is None else factory.values.get(CPU_COUNT_SLOT)
    checks["cpuCount"] = _ReadCheck(
        proof_ok=count_word is not None,
        gate_ok=gates.factory_holds,
        proven=count_word,
        equal=None if count_word is None else _int_equals(reads.get("cpuCount"), count_word),
    )

    n = capture.inputs.processor_number
    if count_word is None or factory is None:
        checks["cpuAt"] = _ReadCheck(False, gates.factory_holds)
    elif n >= count_word:
        checks["cpuAt"] = _ReadCheck(
            True, gates.factory_holds, True, dict(REVERT_ANSWER), is_revert_answer(reads.get("cpuAt"))
        )
    else:
        word = factory.values.get(cpu_at_slot(n))
        addr = None if word is None else address_word_hex(word)
        if word is None:
            checks["cpuAt"] = _ReadCheck(False, gates.factory_holds)
        elif addr is None:
            checks["cpuAt"] = _ReadCheck(True, gates.factory_holds, False, None, None)
        else:
            checks["cpuAt"] = _ReadCheck(
                True, gates.factory_holds, True, addr, _address_equals(reads.get("cpuAt"), addr)
            )

    if factory is None or processor_addr is None:
        checks["isCPU"] = _ReadCheck(False, gates.factory_holds)
    else:
        word = factory.values.get(is_cpu_slot(processor_addr))
        if word is None:
            checks["isCPU"] = _ReadCheck(False, gates.factory_holds)
        elif word in (0, 1):
            proven_bool = word == 1
            adopted = reads.get("isCPU")
            checks["isCPU"] = _ReadCheck(
                True, gates.factory_holds, True, proven_bool, isinstance(adopted, bool) and adopted is proven_bool
            )
        else:
            checks["isCPU"] = _ReadCheck(True, gates.factory_holds, False, None, None)

    owner_word = None if processor is None else processor.values.get(owner_of_slot(capture.inputs.token_id))
    if processor is None or owner_word is None:
        checks["ownerOf"] = _ReadCheck(False, gates.processor_holds)
    elif owner_word == 0:
        checks["ownerOf"] = _ReadCheck(
            True, gates.processor_holds, True, dict(REVERT_ANSWER), is_revert_answer(reads.get("ownerOf"))
        )
    else:
        holder = address_word_hex(owner_word)
        if holder is None:
            checks["ownerOf"] = _ReadCheck(True, gates.processor_holds, False, None, None)
        else:
            adopted = reads.get("ownerOf")
            equal = not is_revert_answer(adopted) and _address_equals(adopted, holder)
            checks["ownerOf"] = _ReadCheck(True, gates.processor_holds, True, holder, equal)

    checks["fileInfo"] = _check_file_info(capture, site, gates.site_store_holds)

    beacon_word = None if beacon is None else beacon.values.get(BEACON_IMPLEMENTATION_SLOT)
    if beacon is None or beacon_word is None:
        checks["beaconImplementation"] = _ReadCheck(False, gates.beacon_holds)
    else:
        beacon_impl = address_word_hex(beacon_word)
        if beacon_impl is None:
            checks["beaconImplementation"] = _ReadCheck(True, gates.beacon_holds, False, None, None)
        else:
            adopted = reads.get("beaconImplementation")
            equal = not is_revert_answer(adopted) and _address_equals(adopted, beacon_impl)
            checks["beaconImplementation"] = _ReadCheck(True, gates.beacon_holds, True, beacon_impl, equal)

    entries: dict[str, dict[str, Any]] = {}
    for name in COVERED_READS:
        check = checks[name]
        entries[name] = decide_outcome(
            name,
            policy=policy,
            adopted_present=name in reads,
            adopted=reads.get(name),
            proven=check.proven,
            proof_ok=check.proof_ok,
            gate_ok=check.gate_ok,
            layout_ok=check.layout_ok,
            equal=check.equal,
        )
    decoded = {name: entries[name]["proven"] for name in DECODED_KEYS}
    return entries, decoded


def evaluate_capture(capture: Capture, *, policy: str | None = None) -> dict[str, Any]:
    """Verify a capture offline and return a ``report-v1`` dictionary."""
    chain = get_chain(capture.chain_id)
    effective_policy = validate_policy(capture.policy if policy is None else policy)
    accounts = verify_capture_accounts(capture)
    factory = accounts.get(capture.contracts.factory)
    site_store = accounts.get(capture.contracts.site_store)
    processor_addr = capture.contracts.processor
    processor = accounts.get(processor_addr) if processor_addr is not None else None
    beacon = accounts.get(capture.contracts.beacon)
    gates = evaluate_gates(chain, factory=factory, site_store=site_store, processor=processor, beacon=beacon)
    entries, decoded = _evaluate_reads(capture, gates, accounts, effective_policy)
    reads = [entries[name] for name in COVERED_READS]
    not_covered = sorted(capture.not_covered)
    block: dict[str, Any] = {
        "number": capture.block.number,
        "hash": capture.block.hash,
        "stateRoot": capture.block.state_root,
    }
    if capture.block.pin_lag is not None:
        block["pinLag"] = capture.block.pin_lag
    return {
        "schema": "report-v1",
        "chainId": capture.chain_id,
        "policy": effective_policy,
        "block": block,
        "stateRootAdopted": True,
        "stateRootReason": "adopted",
        "inputs": capture.inputs.to_dict(),
        "contracts": capture.contracts.to_dict(),
        "gates": gates.to_dict(),
        "decoded": decoded,
        "reads": reads,
        "notCovered": not_covered,
        "summary": summarize(reads, not_covered),
    }


def build_unadopted_report(
    *,
    chain_id: int,
    inputs: Inputs,
    contracts: Contracts,
    policy: str,
    reason: str,
    block_number: int | None,
    pin_lag: int | None = None,
    adopted_reads: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Report for a live session in which no state root was adopted (TAP-21 §3.4, §8.2).

    Every read is ``proof-unavailable``: opportunistic keeps any TAP-10 adopted
    answer without marking it proof-verified, required rejects it.
    """
    chain = get_chain(chain_id)
    effective_policy = validate_policy(policy)
    covered, extras = canonicalize_reads(dict(adopted_reads or {}))
    gates = evaluate_gates(chain, factory=None, site_store=None, processor=None, beacon=None)
    reads = [
        decide_outcome(
            name,
            policy=effective_policy,
            adopted_present=name in covered,
            adopted=covered.get(name),
            proven=None,
            proof_ok=False,
            gate_ok=False,
            layout_ok=True,
            equal=None,
            state_root_adopted=False,
        )
        for name in COVERED_READS
    ]
    block: dict[str, Any] = {"number": block_number, "hash": None, "stateRoot": None}
    if pin_lag is not None:
        block["pinLag"] = pin_lag
    return {
        "schema": "report-v1",
        "chainId": chain_id,
        "policy": effective_policy,
        "block": block,
        "stateRootAdopted": False,
        "stateRootReason": reason,
        "inputs": inputs.to_dict(),
        "contracts": contracts.to_dict(),
        "gates": gates.to_dict(),
        "decoded": {name: None for name in DECODED_KEYS},
        "reads": reads,
        "notCovered": extras,
        "summary": summarize(reads, extras),
    }


@dataclass(frozen=True)
class FileCheck:
    """Result of checking local file bytes against a proven ``fileInfo`` (TAP-21 §8.1)."""

    ok: bool
    exit_code: int
    reason: str
    path: str
    local_size: int
    local_sha256: str
    proven_size: int | None
    proven_sha256: str | None
    chunk_count: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "file-check-v1",
            "ok": self.ok,
            "exitCode": self.exit_code,
            "reason": self.reason,
            "path": self.path,
            "localSize": self.local_size,
            "localSha256": self.local_sha256,
            "provenSize": self.proven_size,
            "provenSha256": self.proven_sha256,
            "chunkCount": self.chunk_count,
        }


def verify_file_bytes(report: Mapping[str, Any], path: str, data: bytes) -> FileCheck:
    """Check *data* (the bytes of *path*) against the proven ``fileInfo`` in *report*.

    Matching bytes are accepted only when ``fileInfo`` is proof-verified under
    a holding gate and ``chunkCount > 0``.  A wrong path is a configuration
    error; wrong length or SHA-256, an absent file, or any ``proof-mismatch``
    read exits 3; an unproven ``fileInfo`` (or another unavailable read) exits 2.
    """
    report_path = report["inputs"]["path"]
    if path != report_path:
        raise ConfigurationError(f"capture is for path {report_path!r}, not {path!r}")
    local_sha = "0x" + hashlib.sha256(data).hexdigest()
    entries = {entry["read"]: entry for entry in report["reads"]}
    file_entry = entries["fileInfo"]
    proven = report["decoded"]["fileInfo"]
    summary = report["summary"]
    exit_code = exit_code_for_summary(summary)

    def result(ok: bool, code: int, reason: str, info: Mapping[str, Any] | None) -> FileCheck:
        return FileCheck(
            ok=ok,
            exit_code=code,
            reason=reason,
            path=path,
            local_size=len(data),
            local_sha256=local_sha,
            proven_size=None if info is None else info["size"],
            proven_sha256=None if info is None else info["sha256Hash"],
            chunk_count=None if info is None else info["chunkCount"],
        )

    if file_entry["outcome"] == "proof-mismatch":
        return result(False, 3, "fileInfo is a proof-mismatch", None)
    if file_entry["outcome"] != "proven" or not isinstance(proven, dict):
        if exit_code == 3:
            return result(False, 3, "another read is a proof-mismatch; fileInfo is not proof-verified", None)
        reason = f"fileInfo is not proof-verified ({file_entry['reason']})"
        return result(False, exit_code or 2, reason, None)
    if proven["chunkCount"] == 0:
        return result(False, 3, "file is absent (proven chunkCount is 0)", proven)
    if len(data) != proven["size"]:
        return result(False, 3, f"length mismatch: local {len(data)} bytes, proven size {proven['size']}", proven)
    if local_sha.lower() != str(proven["sha256Hash"]).lower():
        return result(False, 3, f"sha256 mismatch: local {local_sha}, proven {proven['sha256Hash']}", proven)
    if exit_code == 0:
        return result(True, 0, "length and sha256 match proven fileInfo", proven)
    if exit_code == 3:
        return result(False, 3, "bytes match proven fileInfo, but another read is a proof-mismatch", proven)
    return result(False, 2, "bytes match proven fileInfo, but another read is proof-unavailable", proven)
