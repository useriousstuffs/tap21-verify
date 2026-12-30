"""Live TAP-10 pinning/agreement and TAP-21 state-root session (opt-in, injectable transport).

The pure functions (:func:`select_pin`, :func:`adopt_read`) hold all policy
logic and are tested with synthetic observations and virtual clocks.  The
network orchestration (:func:`run_session`) takes any :class:`Transport` and
clock; it never uses the network on its own.
"""
from __future__ import annotations

import concurrent.futures
import json
import math
import time
from collections.abc import Callable, Hashable, Iterable, Sequence
from dataclasses import dataclass
from typing import Any, Final, TypeVar

from .abi import (
    AbiError,
    cpu_at_call,
    cpu_count_call,
    decode_address_word,
    decode_file_info_return,
    decode_uint256,
    file_info_call,
    implementation_call,
    is_cpu_call,
    owner_of_call,
)
from .chains import ChainSpec, get_chain
from .decode import (
    AccountEntry,
    BlockRef,
    Capture,
    Contracts,
    Inputs,
    build_unadopted_report,
    evaluate_capture,
)
from .errors import ConfigurationError, ProviderError, Reject, RevertError
from .hex import encode_quantity, is_hex_string, number_equals, parse_quantity
from .layouts import (
    BEACON_IMPLEMENTATION_SLOT,
    BEACON_SLOT,
    CPU_COUNT_SLOT,
    IMPLEMENTATION_SLOT,
    MAX_CONTENT_CHUNKS,
    MODULUS,
    content_type_chunk_slots,
    cpu_at_slot,
    file_record_slot,
    is_cpu_slot,
    owner_of_slot,
    slot_hex,
)
from .outcomes import REVERT_ANSWER, validate_policy
from .proof import AccountProof, verify_account
from .rpc import Transport, validate_url

GRACE_SECONDS = 1.5
AGREEMENT_MODES: tuple[str, str] = ("default", "strict")


# ---------------------------------------------------------------------------
# Configuration and operator endpoints
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Endpoint:
    """One JSON-RPC node with its operator label and index within that operator."""

    operator: str
    url: str
    node_index: int


def parse_rpc_endpoints(specs: Sequence[str]) -> tuple[Endpoint, ...]:
    """Parse repeated ``NAME=URL`` options into endpoints grouped by operator."""
    if not specs:
        raise ConfigurationError("at least one --rpc NAME=URL is required")
    order: list[str] = []
    counters: dict[str, int] = {}
    seen_urls: dict[str, str] = {}
    parsed: list[Endpoint] = []
    for spec in specs:
        if not isinstance(spec, str) or "=" not in spec:
            raise ConfigurationError(f"--rpc expects NAME=URL, got {spec!r}")
        name, _, url = spec.partition("=")
        name, url = name.strip(), url.strip()
        if not name:
            raise ConfigurationError(f"--rpc {spec!r} has an empty operator name")
        validate_url(url)
        if url in seen_urls:
            raise ConfigurationError(f"RPC URL {url!r} is already configured for operator {seen_urls[url]!r}")
        seen_urls[url] = name
        if name not in counters:
            order.append(name)
            counters[name] = 0
        parsed.append(Endpoint(operator=name, url=url, node_index=counters[name]))
        counters[name] += 1
    parsed.sort(key=lambda e: (order.index(e.operator), e.node_index))
    return tuple(parsed)


def parse_proof_urls(urls: Sequence[str]) -> tuple[str, ...]:
    """Validate explicit ``--proof-rpc`` URLs; duplicates are collapsed in order."""
    out: list[str] = []
    for url in urls:
        validate_url(url)
        if url not in out:
            out.append(url)
    return tuple(out)


@dataclass(frozen=True)
class SessionConfig:
    """Inputs for one live ``verify-site`` session."""

    chain_id: int
    inputs: Inputs
    endpoints: tuple[Endpoint, ...]
    proof_urls: tuple[str, ...] = ()
    policy: str = "required"
    agreement: str = "strict"
    grace_seconds: float = GRACE_SECONDS


# ---------------------------------------------------------------------------
# TAP-10 §5.3 pin (pure selector + threaded collector)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HeadObservation:
    """One node's ``eth_blockNumber`` outcome at time ``arrived_at`` (``head`` None = no answer)."""

    operator: str
    node_index: int
    head: int | None
    arrived_at: float


@dataclass(frozen=True)
class PinResult:
    """Result of the TAP-10 §5.3 pin selection."""

    block: int | None
    pin_lag: int | None
    stale: bool
    reason: str | None  # None, "stale-block" or "pin-unavailable"
    operator_heads: dict[str, int]


def _check_grace_seconds(grace_seconds: object) -> float:
    if (
        isinstance(grace_seconds, bool)
        or not isinstance(grace_seconds, (int, float))
        or not math.isfinite(grace_seconds)
        or grace_seconds < 0
    ):
        raise ConfigurationError("grace_seconds must be a finite non-negative number")
    return float(grace_seconds)


def _quorum_time(valid: Sequence[HeadObservation], q: int) -> float | None:
    """Earliest time at which heads from *q* distinct operators have arrived."""
    seen: set[str] = set()
    for obs in sorted(valid, key=lambda o: o.arrived_at):
        seen.add(obs.operator)
        if len(seen) >= q:
            return obs.arrived_at
    return None


def select_pin(
    observations: Iterable[HeadObservation],
    *,
    num_operators: int,
    max_pin_lag: int,
    grace_seconds: float = GRACE_SECONDS,
) -> PinResult:
    """Apply TAP-10 §5.3 to timestamped head observations.

    ``Q = min(2, num_operators)``.  Once heads from Q operators have arrived,
    observations up to 1.5 s later are kept.  Each operator's head is the
    lowest head its nodes reported; ``B`` is the Q-th highest operator head
    minus 2 and ``pin lag`` is the highest operator head minus ``B``.  A pin
    lag above *max_pin_lag* is ``stale-block`` (candidate B and lag are kept
    for the report); fewer than Q operators answering is ``pin-unavailable``.
    """
    if isinstance(num_operators, bool) or not isinstance(num_operators, int) or num_operators <= 0:
        raise ConfigurationError("num_operators must be a positive integer")
    if isinstance(max_pin_lag, bool) or not isinstance(max_pin_lag, int) or max_pin_lag < 0:
        raise ConfigurationError("max_pin_lag must be a non-negative integer")
    grace = _check_grace_seconds(grace_seconds)
    q = min(2, num_operators)
    valid = [o for o in observations if o.head is not None and o.head >= 0]
    t_q = _quorum_time(valid, q)
    if t_q is None:
        return PinResult(block=None, pin_lag=None, stale=False, reason="pin-unavailable", operator_heads={})
    cutoff = t_q + grace
    heads: dict[str, int] = {}
    for obs in valid:
        if obs.arrived_at > cutoff:
            continue
        assert obs.head is not None
        current = heads.get(obs.operator)
        if current is None or obs.head < current:
            heads[obs.operator] = obs.head
    if len(heads) < q:
        return PinResult(block=None, pin_lag=None, stale=False, reason="pin-unavailable", operator_heads=heads)
    ordered = sorted(heads.values(), reverse=True)
    candidate = ordered[q - 1] - 2
    if candidate < 0:
        return PinResult(block=None, pin_lag=None, stale=False, reason="pin-unavailable", operator_heads=heads)
    lag = ordered[0] - candidate
    stale = lag > max_pin_lag
    return PinResult(
        block=candidate,
        pin_lag=lag,
        stale=stale,
        reason="stale-block" if stale else None,
        operator_heads=heads,
    )


def _head_worker(transport: Transport, endpoint: Endpoint, clock: Callable[[], float]) -> tuple[int | None, float]:
    """Ask one node for its head; provider failures are no answer (ConfigurationError escapes)."""
    try:
        raw = transport.call(endpoint.url, "eth_blockNumber", [])
        try:
            head: int | None = parse_quantity(raw)
        except Reject:
            head = None
    except ProviderError:
        head = None
    return head, clock()


def collect_heads(
    endpoints: Sequence[Endpoint],
    transport: Transport,
    clock: Callable[[], float] = time.monotonic,
    *,
    grace_seconds: float = GRACE_SECONDS,
) -> tuple[HeadObservation, ...]:
    """Ask every node for ``eth_blockNumber`` with the 1.5 s post-quorum grace window."""
    operators = {ep.operator for ep in endpoints}
    q = min(2, len(operators)) if operators else 1
    grace = _check_grace_seconds(grace_seconds)
    results: list[HeadObservation] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(endpoints))) as pool:
        futures = {pool.submit(_head_worker, transport, ep, clock): ep for ep in endpoints}
        pending: set[concurrent.futures.Future[tuple[int | None, float]]] = set(futures)
        quorum_at: float | None = None
        while pending:
            if quorum_at is not None:
                remaining = quorum_at + grace - clock()
                if remaining <= 0:
                    break
                done, pending = concurrent.futures.wait(
                    pending, timeout=remaining, return_when=concurrent.futures.FIRST_COMPLETED
                )
            else:
                done, pending = concurrent.futures.wait(
                    pending, return_when=concurrent.futures.FIRST_COMPLETED
                )
            for future in done:
                endpoint = futures[future]
                head, arrived_at = future.result()
                results.append(HeadObservation(endpoint.operator, endpoint.node_index, head, arrived_at))
            if quorum_at is None:
                valid = [o for o in results if o.head is not None and o.head >= 0]
                quorum_at = _quorum_time(valid, q)
    return tuple(results)


# ---------------------------------------------------------------------------
# TAP-10 §5.2 agreement (pure adoption over observations)
# ---------------------------------------------------------------------------

#: Observation answer for an execution revert (an answer TAP-10 adopts).
REVERT_KEY: Final[tuple[str]] = ("revert",)


@dataclass(frozen=True)
class Observation:
    """One node's answer to a read; ``answer=None`` means no well-formed answer."""

    operator: str
    node_index: int
    answer: Hashable | None


@dataclass(frozen=True)
class Adoption:
    """Result of applying default or strict agreement to a read's observations."""

    adopted: bool
    value: Hashable | None
    reason: str | None  # None, "disagreement" or "unavailable"
    operators: tuple[str, ...] = ()


def adopt_read(
    observations: Sequence[Observation],
    *,
    mode: str,
    num_operators: int,
    num_nodes: int | None = None,
) -> Adoption:
    """Apply TAP-10 §5.2 to one read's per-node observations.

    Default: adopt when answers from at least two different operators agree
    exactly and no two received answers disagree; a client configured with a
    single operator may adopt that operator's single answer (TAP-10 §5.2).
    Strict: every configured node must answer, all answers must agree, and at
    least ``max(2, min(3, num_operators))`` distinct operators must agree.
    """
    if mode not in AGREEMENT_MODES:
        raise ConfigurationError(f"unknown agreement mode {mode!r}; expected 'default' or 'strict'")
    observed = [o for o in observations if o.answer is not None]
    distinct = {o.answer for o in observed}
    if len(distinct) > 1:
        return Adoption(False, None, "disagreement")
    if mode == "default":
        if not distinct:
            return Adoption(False, None, "unavailable")
        value = next(iter(distinct))
        operators = tuple(sorted({o.operator for o in observed}))
        if len(operators) >= 2 or (num_operators == 1 and len(operators) == 1):
            return Adoption(True, value, None, operators)
        return Adoption(False, None, "unavailable")
    # strict
    nodes = len(observations) if num_nodes is None else num_nodes
    if len(observed) != nodes or any(o.answer is None for o in observations):
        return Adoption(False, None, "unavailable")
    if not distinct:
        return Adoption(False, None, "unavailable")
    operators = tuple(sorted({o.operator for o in observed}))
    required = max(2, min(3, num_operators))
    if len(operators) < required:
        return Adoption(False, None, "unavailable")
    return Adoption(True, next(iter(distinct)), None, operators)


# ---------------------------------------------------------------------------
# TAP-21 §3 header adoption
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HeaderAdoption:
    """Result of adopting the pinned block's header (TAP-21 §3.2-§3.4)."""

    adopted: bool
    number: int | None
    hash: str | None
    state_root: str | None
    reason: str | None  # None, "single-operator", "header-disagreement", "header-unavailable"


@dataclass(frozen=True)
class SessionResult:
    """Outcome of one live ``verify-site`` session."""

    report: dict[str, Any]
    capture: Capture | None
    pin: PinResult


_T = TypeVar("_T")
_R = TypeVar("_R")


def _parallel_map(fn: Callable[[_T], _R], items: Sequence[_T]) -> list[_R]:
    """Run *fn* over *items* concurrently, returning results in input order."""
    if not items:
        return []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(items)) as pool:
        futures = [pool.submit(fn, item) for item in items]
        return [future.result() for future in futures]


def _header_answer(raw: Any, block: int) -> tuple[str, str, str, str] | None:
    """Normalize an ``eth_getBlockByNumber`` result, or None if it is not an answer.

    TAP-21 §3.2: the result's ``number`` must be the pinned block and its
    ``stateRoot`` (and ``hash``) 32 bytes of hex; such a header is compared as
    canonical lowercase fields ``(number, hash, stateRoot)``.
    """
    if not isinstance(raw, dict):
        return None
    if not number_equals(raw.get("number"), block):
        return None
    state_root = raw.get("stateRoot")
    block_hash = raw.get("hash")
    if not is_hex_string(state_root, 32) or not is_hex_string(block_hash, 32):
        return None
    assert isinstance(state_root, str) and isinstance(block_hash, str)
    return ("header", encode_quantity(block), block_hash.lower(), state_root.lower())


def _observe_header(transport: Transport, endpoint: Endpoint, block: int, block_hex: str) -> Observation:
    """Ask one node for the pinned block's header; provider failures are no answer."""
    try:
        raw = transport.call(endpoint.url, "eth_getBlockByNumber", [block_hex, False])
    except ProviderError:
        return Observation(endpoint.operator, endpoint.node_index, None)
    return Observation(endpoint.operator, endpoint.node_index, _header_answer(raw, block))


def _adopt_header(
    observations: Sequence[Observation],
    *,
    block: int,
    mode: str,
    num_operators: int,
    num_nodes: int,
) -> HeaderAdoption:
    """Adopt the state root under *mode* agreement (TAP-21 §3)."""
    if num_operators < 2:
        return HeaderAdoption(False, None, None, None, "single-operator")
    adoption = adopt_read(observations, mode=mode, num_operators=num_operators, num_nodes=num_nodes)
    if not adoption.adopted:
        reason = "header-disagreement" if adoption.reason == "disagreement" else "header-unavailable"
        return HeaderAdoption(False, None, None, None, reason)
    value = adoption.value
    if not (isinstance(value, tuple) and len(value) == 4 and value[0] == "header"):
        return HeaderAdoption(False, None, None, None, "header-unavailable")
    block_hash, state_root = value[2], value[3]
    assert isinstance(block_hash, str) and isinstance(state_root, str)
    return HeaderAdoption(True, block, block_hash, state_root, None)


# ---------------------------------------------------------------------------
# TAP-10 §5.2 reads at the pinned block
# ---------------------------------------------------------------------------


def _lower_strings(value: Any) -> Any:
    if isinstance(value, str):
        return value.lower()
    if isinstance(value, list):
        return [_lower_strings(item) for item in value]
    if isinstance(value, dict):
        return {key: _lower_strings(item) for key, item in value.items()}
    return value


def _canonical_json(value: Any) -> str:
    """Canonical JSON with sorted keys and lowercased strings (TAP-10 §5.2)."""
    try:
        return json.dumps(
            _lower_strings(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        )
    except (TypeError, ValueError):
        return repr(value)


def _normalize_call_answer(raw: Any) -> tuple[str, str]:
    """Normalize a non-revert ``eth_call`` answer for exact comparison.

    Hex strings are compared as returned; every other JSON value is compared
    as canonical JSON, so all nodes are still heard (and can disagree).
    """
    if isinstance(raw, str) and raw.startswith("0x"):
        return ("hex", raw)
    return ("json", _canonical_json(raw))


def _observe_call(transport: Transport, endpoint: Endpoint, to: str, data: str, block_hex: str) -> Observation:
    """Send one ``eth_call`` to a node; a revert is an answer, provider failure is not."""
    try:
        raw = transport.call(endpoint.url, "eth_call", [{"to": to, "data": data}, block_hex])
    except RevertError:
        return Observation(endpoint.operator, endpoint.node_index, REVERT_KEY)
    except ProviderError:
        return Observation(endpoint.operator, endpoint.node_index, None)
    return Observation(endpoint.operator, endpoint.node_index, _normalize_call_answer(raw))


def _decode_answer(kind: str, answer: object) -> tuple[bool, Any]:
    """Decode one adopted answer into its canonical capture value.

    Returns ``(False, None)`` when the answer cannot be decoded as the read's
    ABI type (the read is then not adopted and stays out of the capture).
    """
    if answer == REVERT_KEY:
        if kind == "address_or_revert":
            return True, dict(REVERT_ANSWER)
        return False, None
    if not (isinstance(answer, tuple) and len(answer) == 2 and answer[0] == "hex"):
        return False, None
    data = answer[1]
    try:
        if kind == "uint":
            return True, decode_uint256(data)
        if kind == "address_or_revert":
            return True, decode_address_word(data)
        if kind == "bool":
            word = decode_uint256(data)
            if word in (0, 1):
                return True, word == 1
            return False, None
        if kind == "file_info":
            return True, decode_file_info_return(data)
    except AbiError:
        return False, None
    return False, None


# ---------------------------------------------------------------------------
# Proof fan-out (TAP-21 §6)
# ---------------------------------------------------------------------------


def _unique_slots(slots: Iterable[int]) -> list[int]:
    out: list[int] = []
    for slot in slots:
        if slot not in out:
            out.append(slot)
    return out


def _proof_providers(config: SessionConfig) -> tuple[str, ...]:
    """Explicit ``--proof-rpc`` URLs, else every configured node URL, deduped."""
    urls = config.proof_urls if config.proof_urls else tuple(ep.url for ep in config.endpoints)
    out: list[str] = []
    for url in urls:
        if url not in out:
            out.append(url)
    return tuple(out)


def _fetch_proof(
    transport: Transport,
    providers: Sequence[str],
    state_root: str,
    address: str,
    slots: Sequence[int],
    block_hex: str,
) -> tuple[AccountProof, Any] | None:
    """Ask proof providers in order; return the first answer verifying at *state_root*."""
    slot_hexes = [slot_hex(slot) for slot in slots]
    for url in providers:
        try:
            answer = transport.call(url, "eth_getProof", [address, slot_hexes, block_hex])
        except ProviderError:
            continue
        try:
            proof = verify_account(state_root, address, slots, answer)
        except Reject:
            continue
        return proof, answer
    return None


def _fetch_accounts(
    chain: ChainSpec,
    config: SessionConfig,
    transport: Transport,
    *,
    state_root: str,
    processor_addr: str | None,
    block_hex: str,
) -> tuple[AccountEntry, ...]:
    """Fetch the four proof batches in fixed order: factory, site store, processor, beacon."""
    providers = _proof_providers(config)
    inputs = config.inputs
    entries: list[AccountEntry] = []

    def attempt(address: str, slots: Sequence[int]) -> tuple[list[int], AccountProof, Any] | None:
        wanted = _unique_slots(slots)
        found = _fetch_proof(transport, providers, state_root, address, wanted, block_hex)
        if found is None:
            return None
        proof, answer = found
        return wanted, proof, answer

    factory_slots = [IMPLEMENTATION_SLOT, CPU_COUNT_SLOT, cpu_at_slot(inputs.processor_number)]
    if processor_addr is not None:
        factory_slots.append(is_cpu_slot(processor_addr))
    got = attempt(chain.factory, factory_slots)
    if got is not None:
        wanted, _, answer = got
        entries.append(AccountEntry(address=chain.factory, slots=tuple(wanted), answer=answer))

    file_slot = file_record_slot(inputs.container, inputs.path)
    base_site_slots = [
        IMPLEMENTATION_SLOT,
        file_slot,
        (file_slot + 1) % MODULUS,
        (file_slot + 2) % MODULUS,
        (file_slot + 3) % MODULUS,
    ]
    got = attempt(chain.site_store, base_site_slots)
    if got is not None:
        wanted, proof, answer = got
        content_word = proof.values.get((file_slot + 3) % MODULUS)
        if content_word is not None and content_word & 1:
            chunk_slots = content_type_chunk_slots(file_slot, content_word, max_chunks=MAX_CONTENT_CHUNKS)
            if chunk_slots:
                merged = attempt(chain.site_store, [*wanted, *chunk_slots])
                if merged is not None:
                    wanted, _, answer = merged
        entries.append(AccountEntry(address=chain.site_store, slots=tuple(wanted), answer=answer))

    if processor_addr is not None:
        processor_slots = [owner_of_slot(inputs.token_id), BEACON_SLOT]
        got = attempt(processor_addr, processor_slots)
        if got is not None:
            wanted, _, answer = got
            entries.append(AccountEntry(address=processor_addr, slots=tuple(wanted), answer=answer))

    got = attempt(chain.beacon, [BEACON_IMPLEMENTATION_SLOT])
    if got is not None:
        wanted, _, answer = got
        entries.append(AccountEntry(address=chain.beacon, slots=tuple(wanted), answer=answer))

    return tuple(entries)


# ---------------------------------------------------------------------------
# Session orchestration
# ---------------------------------------------------------------------------


def run_session(
    config: SessionConfig,
    transport: Transport,
    clock: Callable[[], float] = time.monotonic,
) -> SessionResult:
    """Run one TAP-21 resolution session: pin, state root, reads, proofs, report.

    The transport is injected: tests use a fake transport and virtual clock,
    and the CLI uses :class:`tap21_verify.rpc.StdlibTransport`.  The final
    report is always produced by :func:`evaluate_capture` from the constructed
    capture, so ``--save-capture`` plus an offline ``decode`` reproduce it
    exactly.
    """
    validate_policy(config.policy)
    if config.agreement not in AGREEMENT_MODES:
        raise ConfigurationError(
            f"unknown agreement mode {config.agreement!r}; expected 'default' or 'strict'"
        )
    chain = get_chain(config.chain_id)
    if not config.endpoints:
        raise ConfigurationError("at least one --rpc NAME=URL is required")
    _check_grace_seconds(config.grace_seconds)

    inputs = config.inputs
    num_operators = len({ep.operator for ep in config.endpoints})
    num_nodes = len(config.endpoints)

    # 1. TAP-10 §5.3 pin.
    head_observations = collect_heads(config.endpoints, transport, clock, grace_seconds=config.grace_seconds)
    pin = select_pin(
        head_observations,
        num_operators=num_operators,
        max_pin_lag=chain.max_pin_lag,
        grace_seconds=config.grace_seconds,
    )
    if pin.block is None or pin.stale:
        report = build_unadopted_report(
            chain_id=config.chain_id,
            inputs=inputs,
            contracts=Contracts.for_chain(config.chain_id, None),
            policy=config.policy,
            reason=pin.reason or "pin-unavailable",
            block_number=pin.block,
            pin_lag=pin.pin_lag,
        )
        return SessionResult(report=report, capture=None, pin=pin)

    block = pin.block
    block_hex = encode_quantity(block)

    # 2. TAP-21 §3 state root from the header of B.
    header_observations: list[Observation] = []
    if num_operators >= 2:
        header_observations = _parallel_map(
            lambda ep: _observe_header(transport, ep, block, block_hex), config.endpoints
        )
    header = _adopt_header(
        header_observations,
        block=block,
        mode=config.agreement,
        num_operators=num_operators,
        num_nodes=num_nodes,
    )
    strict_header_root: str | None = None
    if num_operators >= 2:
        if config.agreement == "strict":
            strict_header_root = header.state_root if header.adopted else None
        else:
            strict_adoption = adopt_read(
                header_observations, mode="strict", num_operators=num_operators, num_nodes=num_nodes
            )
            if strict_adoption.adopted and isinstance(strict_adoption.value, tuple) and len(strict_adoption.value) == 4:
                strict_header_root = str(strict_adoption.value[3])

    # 3. TAP-10 §5.2 reads at B (never replaced by proofs).
    adopted: dict[str, Any] = {}

    def adopt_call(read: str, to: str, data: str, kind: str, *, mode: str, enabled: bool = True) -> None:
        if not enabled:
            return
        observations = _parallel_map(
            lambda ep: _observe_call(transport, ep, to, data, block_hex), config.endpoints
        )
        adoption = adopt_read(observations, mode=mode, num_operators=num_operators, num_nodes=num_nodes)
        if adoption.adopted:
            ok, value = _decode_answer(kind, adoption.value)
            if ok:
                adopted[read] = value

    adopt_call("cpuCount", chain.factory, cpu_count_call(), "uint", mode=config.agreement)
    adopt_call(
        "cpuAt", chain.factory, cpu_at_call(inputs.processor_number), "address_or_revert", mode=config.agreement
    )
    adopt_call(
        "fileInfo",
        chain.site_store,
        file_info_call(inputs.container, inputs.path),
        "file_info",
        mode=config.agreement,
    )
    # beaconImplementation is a TAP-10 §13.8 read: strict header + strict agreement.
    adopt_call(
        "beaconImplementation",
        chain.beacon,
        implementation_call(),
        "address_or_revert",
        mode="strict",
        enabled=strict_header_root is not None,
    )

    processor_value = adopted.get("cpuAt")
    processor_addr = processor_value if isinstance(processor_value, str) else None
    if processor_addr is not None:
        adopt_call("isCPU", chain.factory, is_cpu_call(processor_addr), "bool", mode=config.agreement)
        adopt_call(
            "ownerOf", processor_addr, owner_of_call(inputs.token_id), "address_or_revert", mode=config.agreement
        )

    contracts = Contracts.for_chain(config.chain_id, processor_addr)
    ordered_reads = {name: adopted[name] for name in sorted(adopted)}

    if not header.adopted:
        report = build_unadopted_report(
            chain_id=config.chain_id,
            inputs=inputs,
            contracts=contracts,
            policy=config.policy,
            reason=header.reason or "header-unavailable",
            block_number=block,
            pin_lag=pin.pin_lag,
            adopted_reads=ordered_reads,
        )
        return SessionResult(report=report, capture=None, pin=pin)

    # 4. Proofs at B, then gates/layouts/outcomes via the offline evaluator.
    state_root = header.state_root
    block_hash = header.hash
    assert state_root is not None and block_hash is not None
    accounts = _fetch_accounts(
        chain, config, transport, state_root=state_root, processor_addr=processor_addr, block_hex=block_hex
    )
    capture = Capture(
        chain_id=config.chain_id,
        block=BlockRef(number=block, hash=block_hash, state_root=state_root, pin_lag=pin.pin_lag),
        inputs=inputs,
        contracts=contracts,
        policy=config.policy,
        accounts=accounts,
        reads=ordered_reads,
    )
    report = evaluate_capture(capture)
    return SessionResult(report=report, capture=capture, pin=pin)


__all__ = [
    "AGREEMENT_MODES",
    "Adoption",
    "Endpoint",
    "GRACE_SECONDS",
    "HeadObservation",
    "HeaderAdoption",
    "Observation",
    "PinResult",
    "REVERT_KEY",
    "SessionConfig",
    "SessionResult",
    "adopt_read",
    "collect_heads",
    "parse_proof_urls",
    "parse_rpc_endpoints",
    "run_session",
    "select_pin",
]
