"""Tests for live-session policy functions, helpers and injected-transport orchestration.

Every test is offline: sessions run against :class:`helpers.VectorTransport`
(replaying the pinned mainnet vector) or :class:`LocalTransport` (backed by a
synthetic :class:`helpers.StateBuilder` trie) with virtual clocks.
"""
from __future__ import annotations

import copy
import threading
from collections.abc import Callable, Sequence
from dataclasses import replace
from typing import Any

import pytest
from helpers import (
    ACCOUNT_NAMES,
    EMPTY_CODE_HASH,
    AccountData,
    FixedClock,
    SiteParts,
    StateBuilder,
    VectorTransport,
    abi_address,
    abi_file_info,
    abi_word,
    default_site,
)

from tap21_verify.abi import (
    cpu_at_call,
    cpu_count_call,
    file_info_call,
    implementation_call,
    is_cpu_call,
    owner_of_call,
)
from tap21_verify.chains import get_chain
from tap21_verify.decode import DECODED_KEYS, Inputs, capture_from_record, capture_to_dict, evaluate_capture
from tap21_verify.errors import ConfigurationError, RevertError, RpcError
from tap21_verify.hex import encode_quantity, to_hex
from tap21_verify.layouts import CPU_COUNT_SLOT, IMPLEMENTATION_SLOT
from tap21_verify.outcomes import COVERED_READS
from tap21_verify.report import report_exit_code
from tap21_verify.session import (
    GRACE_SECONDS,
    REVERT_KEY,
    Adoption,
    Endpoint,
    HeaderAdoption,
    HeadObservation,
    Observation,
    PinResult,
    SessionConfig,
    SessionResult,
    _adopt_header,
    _canonical_json,
    _decode_answer,
    _fetch_proof,
    _head_worker,
    _header_answer,
    _normalize_call_answer,
    _observe_call,
    _observe_header,
    _parallel_map,
    _proof_providers,
    _unique_slots,
    adopt_read,
    collect_heads,
    parse_proof_urls,
    parse_rpc_endpoints,
    run_session,
    select_pin,
)

A_URL = "http://a.rpc"
B_URL = "http://b.rpc"
C_URL = "http://c.rpc"


# ---------------------------------------------------------------------------
# Test fixtures and fake transports
# ---------------------------------------------------------------------------


class StubTransport:
    """Minimal Transport that records calls and delegates answers to a handler."""

    def __init__(self, handler: Callable[[str, str, Any], Any]) -> None:
        self.handler = handler
        self.calls: list[tuple[str, str, list[Any]]] = []

    def call(self, url: str, method: str, params: Sequence[Any]) -> Any:
        self.calls.append((url, method, list(params)))
        return self.handler(url, method, params)


_REVERT = object()


class LocalTransport:
    """Fake transport backed by StateBuilder for arbitrary synthetic site states.

    Serves ``eth_blockNumber``, ``eth_getBlockByNumber``, ABI-encoded
    ``eth_call`` answers (including reverts for ``cpuAt``/``ownerOf``) and
    real EIP-1186 proofs over a synthetic state trie.
    """

    def __init__(self, parts: SiteParts, *, urls: Sequence[str] = (A_URL, B_URL)) -> None:
        self.parts = parts
        self.block = parts.block_number
        self.block_hex = encode_quantity(self.block)
        accounts: dict[bytes, AccountData] = {}
        for name in ACCOUNT_NAMES:
            if name not in parts.slots:
                continue
            address = parts.account_address(name)
            accounts[bytes.fromhex(address[2:])] = AccountData(
                code_hash=parts.code_hashes.get(name, EMPTY_CODE_HASH),
                storage=dict(parts.slots[name]),
            )
        self.builder = StateBuilder(accounts)
        self.block_hash = "0x" + "ab" * 32
        self.state_root = to_hex(self.builder.state_root)
        self.heads: dict[str, int] = {url: self.block + 2 + i for i, url in enumerate(urls)}
        self.answers = self._build_answers()
        self.proof_hook: Callable[[str, str, Sequence[int]], Any] | None = None
        self.calls: list[tuple[str, str, Any]] = []
        self.proofs_seen: list[tuple[str, str, tuple[int, ...]]] = []
        self.lock = threading.Lock()

    def _build_answers(self) -> dict[str, Any]:
        parts = self.parts
        reads = parts.reads
        answers: dict[str, Any] = {
            cpu_count_call(): abi_word(reads["cpuCount"]),
            implementation_call(): abi_address(reads["beaconImplementation"]),
            file_info_call(parts.inputs.container, parts.inputs.path): abi_file_info(reads["fileInfo"]),
        }
        cpu_at = reads["cpuAt"]
        if isinstance(cpu_at, dict):
            answers[cpu_at_call(parts.inputs.processor_number)] = _REVERT
        else:
            answers[cpu_at_call(parts.inputs.processor_number)] = abi_address(cpu_at)
            answers[is_cpu_call(cpu_at)] = abi_word(1 if reads["isCPU"] else 0)
            owner = reads["ownerOf"]
            answers[owner_of_call(parts.inputs.token_id)] = (
                _REVERT if isinstance(owner, dict) else abi_address(owner)
            )
        return answers

    def count(self, method: str | None = None, url: str | None = None) -> int:
        with self.lock:
            return sum(
                1
                for u, m, _ in self.calls
                if (method is None or m == method) and (url is None or u == url)
            )

    def call(self, url: str, method: str, params: Sequence[Any]) -> Any:
        with self.lock:
            self.calls.append((url, method, copy.deepcopy(list(params))))
        if method == "eth_blockNumber":
            return hex(self.heads[url])
        if method == "eth_getBlockByNumber":
            assert params == [self.block_hex, False]
            return {"number": hex(self.block), "hash": self.block_hash, "stateRoot": self.state_root}
        if method == "eth_call":
            tx, block = params
            assert block == self.block_hex
            assert set(tx) == {"to", "data"}
            answer = self.answers.get(tx["data"])
            if answer is None:
                raise RevertError(-32000, "execution reverted: unknown selector")
            if answer is _REVERT:
                raise RevertError(-32000, "execution reverted")
            return answer
        if method == "eth_getProof":
            address, slots, block = params
            assert block == self.block_hex
            slots_int = tuple(int(s, 16) for s in slots)
            with self.lock:
                self.proofs_seen.append((url, address.lower(), slots_int))
            if self.proof_hook is not None:
                return self.proof_hook(url, address, slots_int)
            return self.builder.get_proof(address, list(slots_int))
        raise AssertionError(f"unexpected method {method}")


def endpoints_2() -> tuple[Endpoint, ...]:
    return parse_rpc_endpoints([f"a={A_URL}", f"b={B_URL}"])


def endpoints_3() -> tuple[Endpoint, ...]:
    return parse_rpc_endpoints([f"a={A_URL}", f"b={B_URL}", f"c={C_URL}"])


def make_config(
    record: dict[str, Any],
    endpoints: tuple[Endpoint, ...] | None = None,
    **overrides: Any,
) -> SessionConfig:
    inp = record["inputs"]
    inputs = Inputs.create(inp["container"], inp["path"], inp["tokenId"], inp["processorNumber"])
    kwargs: dict[str, Any] = {
        "chain_id": int(record["chainId"]),
        "inputs": inputs,
        "endpoints": endpoints if endpoints is not None else endpoints_2(),
    }
    kwargs.update(overrides)
    return SessionConfig(**kwargs)


def synthetic_config(parts: SiteParts, **overrides: Any) -> SessionConfig:
    kwargs: dict[str, Any] = {
        "chain_id": parts.chain.chain_id,
        "inputs": parts.inputs,
        "endpoints": endpoints_2(),
    }
    kwargs.update(overrides)
    return SessionConfig(**kwargs)


def three_operator_transport(record: dict[str, Any]) -> VectorTransport:
    """Vector transport for three operators whose heads still pin the vector block."""
    transport = VectorTransport(record, default_rpc_urls=(A_URL, B_URL, C_URL))
    block = int(record["block"]["number"])
    transport.head_overrides = {A_URL: block + 3, B_URL: block + 2, C_URL: block + 1}
    return transport


def by_read(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {entry["read"]: entry for entry in report["reads"]}


def assert_capture_roundtrip(result: SessionResult) -> None:
    assert result.capture is not None
    document = capture_to_dict(result.capture)
    reloaded = capture_from_record(document, chain_id=result.capture.chain_id)
    assert evaluate_capture(reloaded) == result.report


def obs(operator: str, node: int, head: int | None, arrived_at: float) -> HeadObservation:
    return HeadObservation(operator=operator, node_index=node, head=head, arrived_at=arrived_at)


# ---------------------------------------------------------------------------
# Configuration and endpoint parsing
# ---------------------------------------------------------------------------


def test_parse_rpc_endpoints_groups_nodes_by_operator() -> None:
    eps = parse_rpc_endpoints(
        [" b = http://b1.rpc ", "a=http://a1.rpc", "b=http://b2.rpc", "c=https://c.rpc/x"]
    )
    assert eps == (
        Endpoint("b", "http://b1.rpc", 0),
        Endpoint("b", "http://b2.rpc", 1),
        Endpoint("a", "http://a1.rpc", 0),
        Endpoint("c", "https://c.rpc/x", 0),
    )


def test_parse_rpc_endpoints_rejects_bad_specs() -> None:
    with pytest.raises(ConfigurationError, match="at least one"):
        parse_rpc_endpoints([])
    with pytest.raises(ConfigurationError, match="NAME=URL"):
        parse_rpc_endpoints(["nope"])
    with pytest.raises(ConfigurationError, match="empty operator name"):
        parse_rpc_endpoints(["=http://a.rpc"])
    with pytest.raises(ConfigurationError, match="empty operator name"):
        parse_rpc_endpoints(["  =http://a.rpc"])
    with pytest.raises(ConfigurationError, match="http"):
        parse_rpc_endpoints(["a=ftp://a.rpc"])
    with pytest.raises(ConfigurationError, match="already configured"):
        parse_rpc_endpoints(["a=http://dup.rpc", "b=http://dup.rpc"])
    with pytest.raises(ConfigurationError):
        parse_rpc_endpoints([5])  # type: ignore[list-item]


def test_parse_proof_urls_validates_and_deduplicates() -> None:
    assert parse_proof_urls([]) == ()
    assert parse_proof_urls(["http://p1.rpc", "https://p2.rpc/x", "http://p1.rpc"]) == (
        "http://p1.rpc",
        "https://p2.rpc/x",
    )
    for bad in ("ftp://p.rpc", "p.rpc", "http://", 5):
        with pytest.raises(ConfigurationError):
            parse_proof_urls([bad])  # type: ignore[list-item]


def test_session_config_defaults() -> None:
    inputs = Inputs.create("0x" + "11" * 20, "index.html", 1, 0)
    config = SessionConfig(chain_id=56, inputs=inputs, endpoints=endpoints_2())
    assert config.proof_urls == ()
    assert config.policy == "required"
    assert config.agreement == "strict"
    assert config.grace_seconds == GRACE_SECONDS == 1.5
    assert _proof_providers(config) == (A_URL, B_URL)


# ---------------------------------------------------------------------------
# TAP-10 §5.3 pin selection
# ---------------------------------------------------------------------------


def test_select_pin_two_operators_basic() -> None:
    observations = [obs("a", 0, 100, 0.0), obs("b", 0, 102, 0.2)]
    result = select_pin(observations, num_operators=2, max_pin_lag=4)
    assert result == PinResult(block=98, pin_lag=4, stale=False, reason=None, operator_heads={"a": 100, "b": 102})
    stale = select_pin(observations, num_operators=2, max_pin_lag=3)
    assert stale == PinResult(
        block=98, pin_lag=4, stale=True, reason="stale-block", operator_heads={"a": 100, "b": 102}
    )


def test_select_pin_lowest_head_per_operator_and_qth_highest() -> None:
    observations = [
        obs("a", 0, 100, 0.0),
        obs("a", 1, 95, 0.1),
        obs("b", 0, 102, 0.2),
        obs("c", 0, 80, 0.2),
    ]
    result = select_pin(observations, num_operators=3, max_pin_lag=100)
    # Q = 2: operator heads a=95, b=102, c=80; Q-th highest is 95 -> block 93, lag 102-93 = 9
    assert result.block == 93
    assert result.pin_lag == 9
    assert result.operator_heads == {"a": 95, "b": 102, "c": 80}
    assert result.stale is False and result.reason is None


def test_select_pin_grace_window_is_inclusive() -> None:
    base = [obs("a", 0, 100, 0.0), obs("b", 0, 102, 0.5)]
    # quorum at t=0.5; cutoff = 0.5 + 1.5 = 2.0
    included = select_pin(
        [*base, obs("c", 0, 110, 2.0)], num_operators=3, max_pin_lag=500, grace_seconds=1.5
    )
    assert included.operator_heads == {"a": 100, "b": 102, "c": 110}
    assert included.block == 100  # second highest (Q=2) is 102 -> 100
    assert included.pin_lag == 10
    excluded = select_pin(
        [*base, obs("c", 0, 110, 2.0001)], num_operators=3, max_pin_lag=500, grace_seconds=1.5
    )
    assert excluded.operator_heads == {"a": 100, "b": 102}
    assert excluded.block == 98
    assert excluded.pin_lag == 4
    # a late lower head from an operator already heard is ignored as well
    same = select_pin(
        [*base, obs("a", 1, 10, 2.0001)], num_operators=2, max_pin_lag=100, grace_seconds=1.5
    )
    assert same.operator_heads == {"a": 100, "b": 102}
    assert same.block == 98


def test_select_pin_single_operator() -> None:
    result = select_pin([obs("solo", 0, 100, 0.0)], num_operators=1, max_pin_lag=2)
    assert result == PinResult(block=98, pin_lag=2, stale=False, reason=None, operator_heads={"solo": 100})
    multi = select_pin(
        [obs("solo", 0, 105, 0.0), obs("solo", 1, 103, 0.1)],
        num_operators=1,
        max_pin_lag=10,
        grace_seconds=0.5,
    )
    assert multi.operator_heads == {"solo": 103}
    assert multi.block == 101 and multi.pin_lag == 2


def test_select_pin_ties_and_negative_candidate() -> None:
    tie = select_pin([obs("a", 0, 100, 0.0), obs("b", 0, 100, 0.0)], num_operators=2, max_pin_lag=10)
    assert tie.block == 98 and tie.pin_lag == 2 and tie.stale is False
    zero = select_pin([obs("a", 0, 2, 0.0), obs("b", 0, 2, 0.0)], num_operators=2, max_pin_lag=10)
    assert zero.block == 0 and zero.pin_lag == 2 and zero.reason is None
    negative = select_pin([obs("a", 0, 0, 0.0), obs("b", 0, 1, 0.0)], num_operators=2, max_pin_lag=10)
    assert negative == PinResult(
        block=None, pin_lag=None, stale=False, reason="pin-unavailable", operator_heads={"a": 0, "b": 1}
    )
    negative_eq = select_pin([obs("a", 0, 1, 0.0), obs("b", 0, 1, 0.0)], num_operators=2, max_pin_lag=10)
    assert negative_eq.reason == "pin-unavailable" and negative_eq.block is None
    assert negative_eq.operator_heads == {"a": 1, "b": 1}


def test_select_pin_missing_heads_and_insufficient_operators() -> None:
    empty = select_pin([], num_operators=2, max_pin_lag=10)
    assert empty == PinResult(block=None, pin_lag=None, stale=False, reason="pin-unavailable", operator_heads={})
    one_valid = [obs("a", 0, None, 0.0), obs("a", 1, -5, 0.1), obs("b", 0, 100, 0.2)]
    result = select_pin(one_valid, num_operators=2, max_pin_lag=10)
    assert result == PinResult(block=None, pin_lag=None, stale=False, reason="pin-unavailable", operator_heads={})
    # an operator with no valid head is simply absent once Q others answered
    three = select_pin(
        [obs("a", 0, None, 0.0), obs("b", 0, 100, 0.1), obs("c", 0, 102, 0.2)],
        num_operators=3,
        max_pin_lag=10,
    )
    assert three.block == 98 and three.pin_lag == 4
    assert three.operator_heads == {"b": 100, "c": 102}


@pytest.mark.parametrize("bad", [0, -1, True, 1.5, "2", None])
def test_select_pin_rejects_bad_num_operators(bad: Any) -> None:
    with pytest.raises(ConfigurationError, match="num_operators"):
        select_pin([], num_operators=bad, max_pin_lag=10)


@pytest.mark.parametrize("bad", [-1, True, 1.5, "3", None])
def test_select_pin_rejects_bad_max_pin_lag(bad: Any) -> None:
    with pytest.raises(ConfigurationError, match="max_pin_lag"):
        select_pin([], num_operators=2, max_pin_lag=bad)


@pytest.mark.parametrize(
    "bad", [-0.1, float("nan"), float("inf"), float("-inf"), True, "1.5", None]
)
def test_select_pin_rejects_bad_grace(bad: Any) -> None:
    with pytest.raises(ConfigurationError, match="grace_seconds"):
        select_pin([], num_operators=2, max_pin_lag=10, grace_seconds=bad)


# ---------------------------------------------------------------------------
# TAP-10 §5.2 read agreement
# ---------------------------------------------------------------------------


def test_adopt_read_default_mode() -> None:
    agree = [Observation("b", 0, ("hex", "0x01")), Observation("a", 0, ("hex", "0x01"))]
    assert adopt_read(agree, mode="default", num_operators=2) == Adoption(
        True, ("hex", "0x01"), None, ("a", "b")
    )
    # two nodes of one operator are not two operators
    one_op = [Observation("a", 0, ("hex", "0x01")), Observation("a", 1, ("hex", "0x01"))]
    assert adopt_read(one_op, mode="default", num_operators=2) == Adoption(False, None, "unavailable")
    # a single-operator client may adopt one operator's answer
    assert adopt_read(one_op, mode="default", num_operators=1) == Adoption(
        True, ("hex", "0x01"), None, ("a",)
    )
    # missing answers are ignored as long as two operators agree
    with_missing = [
        Observation("a", 0, ("hex", "0x01")),
        Observation("a", 1, None),
        Observation("b", 0, ("hex", "0x01")),
    ]
    assert adopt_read(with_missing, mode="default", num_operators=2) == Adoption(
        True, ("hex", "0x01"), None, ("a", "b")
    )
    # any disagreement rejects, even alongside missing answers
    disagree = [
        Observation("a", 0, ("hex", "0x01")),
        Observation("b", 0, ("hex", "0x02")),
        Observation("c", 0, None),
    ]
    assert adopt_read(disagree, mode="default", num_operators=3) == Adoption(False, None, "disagreement")
    # no answers at all
    nobody = [Observation("a", 0, None), Observation("b", 0, None)]
    assert adopt_read(nobody, mode="default", num_operators=2) == Adoption(False, None, "unavailable")
    assert adopt_read([], mode="default", num_operators=2) == Adoption(False, None, "unavailable")


def test_adopt_read_strict_mode() -> None:
    two = [Observation("a", 0, 7), Observation("b", 0, 7)]
    assert adopt_read(two, mode="strict", num_operators=2) == Adoption(True, 7, None, ("a", "b"))
    # every configured node must answer
    assert adopt_read(two, mode="strict", num_operators=2, num_nodes=3) == Adoption(False, None, "unavailable")
    partial = [Observation("a", 0, 7), Observation("b", 0, 7), Observation("c", 0, None)]
    assert adopt_read(partial, mode="strict", num_operators=3) == Adoption(False, None, "unavailable")
    # at least max(2, min(3, num_operators)) distinct operators must agree
    assert adopt_read(two, mode="strict", num_operators=3) == Adoption(False, None, "unavailable")
    three = [Observation("a", 0, 7), Observation("b", 0, 7), Observation("c", 0, 7)]
    assert adopt_read(three, mode="strict", num_operators=3) == Adoption(True, 7, None, ("a", "b", "c"))
    two_ops_three_nodes = [Observation("a", 0, 7), Observation("a", 1, 7), Observation("b", 0, 7)]
    assert adopt_read(two_ops_three_nodes, mode="strict", num_operators=3) == Adoption(False, None, "unavailable")
    # with four operators, three agreeing operators suffice
    four = [Observation(o, 0, 7) for o in ("a", "b", "c")]
    assert adopt_read(four, mode="strict", num_operators=4) == Adoption(True, 7, None, ("a", "b", "c"))
    # disagreement takes precedence over missing answers
    mixed = [Observation("a", 0, 7), Observation("b", 0, 8), Observation("c", 0, None)]
    assert adopt_read(mixed, mode="strict", num_operators=3) == Adoption(False, None, "disagreement")
    # a single operator can never satisfy strict agreement
    assert adopt_read([Observation("a", 0, 7)], mode="strict", num_operators=1) == Adoption(
        False, None, "unavailable"
    )
    assert adopt_read([], mode="strict", num_operators=2) == Adoption(False, None, "unavailable")


def test_adopt_read_rejects_unknown_mode() -> None:
    with pytest.raises(ConfigurationError, match="unknown agreement mode"):
        adopt_read([], mode="lenient", num_operators=2)


# ---------------------------------------------------------------------------
# TAP-21 §3 header adoption and answer normalization
# ---------------------------------------------------------------------------

_HASH = "0x" + "aa" * 32
_ROOT = "0x" + "bb" * 32


def test_adopt_header_requires_two_operators() -> None:
    same = [Observation("solo", 0, ("header", "0x64", _HASH, _ROOT))]
    result = _adopt_header(same, block=100, mode="default", num_operators=1, num_nodes=1)
    assert result == HeaderAdoption(False, None, None, None, "single-operator")


def test_adopt_header_modes_and_failures() -> None:
    good = ("header", "0x64", _HASH, _ROOT)
    observations = [Observation("a", 0, good), Observation("b", 0, good)]
    assert _adopt_header(observations, block=100, mode="strict", num_operators=2, num_nodes=2) == HeaderAdoption(
        True, 100, _HASH, _ROOT, None
    )
    assert _adopt_header(observations, block=100, mode="default", num_operators=2, num_nodes=2).adopted is True
    disagree = [Observation("a", 0, good), Observation("b", 0, ("header", "0x64", _HASH, "0x" + "cc" * 32))]
    assert _adopt_header(disagree, block=100, mode="default", num_operators=2, num_nodes=2) == HeaderAdoption(
        False, None, None, None, "header-disagreement"
    )
    missing = [Observation("a", 0, good), Observation("b", 0, None)]
    assert _adopt_header(missing, block=100, mode="strict", num_operators=2, num_nodes=2) == HeaderAdoption(
        False, None, None, None, "header-unavailable"
    )
    # default mode adopts with two agreeing operators even when a third is missing
    relaxed = [
        Observation("a", 0, good),
        Observation("b", 0, good),
        Observation("c", 0, None),
    ]
    assert _adopt_header(relaxed, block=100, mode="default", num_operators=3, num_nodes=3).adopted is True
    assert _adopt_header(relaxed, block=100, mode="strict", num_operators=3, num_nodes=3).reason == (
        "header-unavailable"
    )
    # a tuple that is not a normalized header is never adopted
    for bad in (("hex", "0x01"), ("header", "0x64", _HASH), ("other", "0x64", _HASH, _ROOT)):
        pair = [Observation("a", 0, bad), Observation("b", 0, bad)]
        assert _adopt_header(pair, block=100, mode="strict", num_operators=2, num_nodes=2) == HeaderAdoption(
            False, None, None, None, "header-unavailable"
        )
    with pytest.raises(ConfigurationError, match="unknown agreement mode"):
        _adopt_header(observations, block=100, mode="bogus", num_operators=2, num_nodes=2)


def test_header_answer_normalizes_and_validates() -> None:
    block = 100
    header: dict[str, Any] = {
        "number": "0x64",
        "hash": "0x" + "AB" * 32,
        "stateRoot": "0x" + "CD" * 32,
        "extra": 1,
    }
    assert _header_answer(header, block) == ("header", "0x64", "0x" + "ab" * 32, "0x" + "cd" * 32)
    assert _header_answer({**header, "number": "0x064"}, block) is not None
    assert _header_answer({**header, "number": "0x65"}, block) is None
    assert _header_answer({**header, "number": 100}, block) is None
    assert _header_answer({**header, "number": "0x"}, block) is None
    assert _header_answer({**header, "number": None}, block) is None
    assert _header_answer({**header, "stateRoot": "0x" + "CD" * 31}, block) is None
    assert _header_answer({**header, "stateRoot": "0X" + "cd" * 32}, block) is None
    assert _header_answer({**header, "stateRoot": None}, block) is None
    assert _header_answer({**header, "hash": None}, block) is None
    assert _header_answer({**header, "hash": "0x" + "zz" * 32}, block) is None
    for bad in (None, [], "header", 5):
        assert _header_answer(bad, block) is None


def test_head_worker_returns_no_answer_on_provider_failure_or_bad_quantity() -> None:
    ep = Endpoint("a", A_URL, 0)
    clock = FixedClock(4.25)

    def ok(url: str, method: str, params: Any) -> Any:
        assert (url, method, params) == (A_URL, "eth_blockNumber", [])
        return "0x10"

    assert _head_worker(StubTransport(ok), ep, clock) == (16, 4.25)

    def bad_quantity(url: str, method: str, params: Any) -> Any:
        return "16"

    assert _head_worker(StubTransport(bad_quantity), ep, clock) == (None, 4.25)

    def fail(url: str, method: str, params: Any) -> Any:
        raise RpcError(-32000, "boom")

    assert _head_worker(StubTransport(fail), ep, clock) == (None, 4.25)

    def fatal(url: str, method: str, params: Any) -> Any:
        raise ConfigurationError("not allowlisted")

    with pytest.raises(ConfigurationError, match="not allowlisted"):
        _head_worker(StubTransport(fatal), ep, clock)


def test_observe_header_and_call_error_handling() -> None:
    ep = Endpoint("a", A_URL, 0)
    block = 100
    good_header = {"number": "0x64", "hash": _HASH, "stateRoot": _ROOT}

    def header_handler(url: str, method: str, params: Any) -> Any:
        assert method == "eth_getBlockByNumber"
        assert params == ["0x64", False]
        return good_header

    observed = _observe_header(StubTransport(header_handler), ep, block, "0x64")
    assert observed == Observation("a", 0, ("header", "0x64", _HASH, _ROOT))

    def fail_provider(url: str, method: str, params: Any) -> Any:
        raise RpcError(-32000, "no header")

    assert _observe_header(StubTransport(fail_provider), ep, block, "0x64") == Observation("a", 0, None)
    assert _observe_header(StubTransport(lambda u, m, p: {"number": "0x64"}), ep, block, "0x64") == (
        Observation("a", 0, None)
    )

    def fatal(url: str, method: str, params: Any) -> Any:
        raise ConfigurationError("bad endpoint")

    with pytest.raises(ConfigurationError, match="bad endpoint"):
        _observe_header(StubTransport(fatal), ep, block, "0x64")

    # eth_call: params shape, revert answers and provider failures
    to, data = "0x" + "11" * 20, "0xdeadbeef"

    def call_handler(url: str, method: str, params: Any) -> Any:
        assert method == "eth_call"
        assert params == [{"to": to, "data": data}, "0x64"]
        return "0xABCD"

    assert _observe_call(StubTransport(call_handler), ep, to, data, "0x64") == Observation(
        "a", 0, ("hex", "0xABCD")
    )

    def revert_handler(url: str, method: str, params: Any) -> Any:
        raise RevertError(-32000, "execution reverted")

    assert _observe_call(StubTransport(revert_handler), ep, to, data, "0x64") == Observation("a", 0, REVERT_KEY)
    assert _observe_call(StubTransport(fail_provider), ep, to, data, "0x64") == Observation("a", 0, None)
    with pytest.raises(ConfigurationError, match="bad endpoint"):
        _observe_call(StubTransport(fatal), ep, to, data, "0x64")


def test_normalize_call_answer_and_canonical_json() -> None:
    assert _normalize_call_answer("0xAbC") == ("hex", "0xAbC")
    assert _normalize_call_answer("0x") == ("hex", "0x")
    assert _normalize_call_answer({"b": 1, "a": "XY"}) == ("json", '{"a":"xy","b":1}')
    assert _normalize_call_answer([True, None, "0xAB"]) == ("json", '[true,null,"0xab"]')
    assert _normalize_call_answer("caf\u00e9") == ("json", '"caf\u00e9"')
    assert _normalize_call_answer(5) == ("json", "5")
    assert _canonical_json({"b": [1, {"D": "ABC"}]}) == '{"b":[1,{"D":"abc"}]}'
    # non-finite floats and non-serializable values fall back to repr instead of crashing
    assert _canonical_json({"a": float("nan")}) == repr({"a": float("nan")})
    assert _canonical_json({"a": {1, 2}}) == repr({"a": {1, 2}})


def test_decode_answer_all_kinds() -> None:
    addr = "0x" + "12" * 20
    assert _decode_answer("address_or_revert", REVERT_KEY) == (True, {"revert": True})
    for kind in ("uint", "bool", "file_info", "other"):
        assert _decode_answer(kind, REVERT_KEY) == (False, None)
    for kind in ("uint", "address_or_revert", "bool", "file_info"):
        assert _decode_answer(kind, ("json", "x")) == (False, None)
    # tuples must carry the ("hex", data) discriminator
    assert _decode_answer("uint", ("revert",)) == (False, None)
    assert _decode_answer("uint", ("hex", "0x01", "extra")) == (False, None)
    assert _decode_answer("uint", abi_word(5)) == (False, None)
    # uint
    assert _decode_answer("uint", ("hex", abi_word(3))) == (True, 3)
    max_word = (1 << 256) - 1
    assert _decode_answer("uint", ("hex", abi_word(max_word))) == (True, max_word)
    assert _decode_answer("uint", ("hex", "0x" + "00" * 31)) == (False, None)
    assert _decode_answer("uint", ("hex", "0xzz")) == (False, None)
    assert _decode_answer("uint", ("hex", 5)) == (False, None)
    # address_or_revert
    assert _decode_answer("address_or_revert", ("hex", abi_address(addr))) == (True, addr)
    high_bits = abi_word((1 << 255) | int(addr, 16))
    assert _decode_answer("address_or_revert", ("hex", high_bits)) == (False, None)
    # bool
    assert _decode_answer("bool", ("hex", abi_word(0))) == (True, False)
    assert _decode_answer("bool", ("hex", abi_word(1))) == (True, True)
    assert _decode_answer("bool", ("hex", abi_word(2))) == (False, None)
    assert _decode_answer("bool", ("hex", "0x01")) == (False, None)
    # file_info
    info = {
        "size": 123,
        "updatedAt": 456,
        "sha256Hash": "0x" + "ab" * 32,
        "chunkCount": 2,
        "contentType": "text/plain",
    }
    assert _decode_answer("file_info", ("hex", abi_file_info(info))) == (True, info)
    assert _decode_answer("file_info", ("hex", abi_word(0))) == (False, None)
    # unknown kinds with valid hex are never decoded
    assert _decode_answer("other", ("hex", abi_word(1))) == (False, None)
    ok, revert = _decode_answer("address_or_revert", REVERT_KEY)
    assert ok is True and revert == {"revert": True} and revert is not REVERT_KEY


# ---------------------------------------------------------------------------
# Small helpers and proof fetching
# ---------------------------------------------------------------------------


def test_unique_slots_parallel_map_and_proof_providers() -> None:
    assert _unique_slots([]) == []
    assert _unique_slots([3, 1, 3, 2, 1]) == [3, 1, 2]
    assert _unique_slots(s for s in (5, 5, 7)) == [5, 7]
    assert _parallel_map(lambda x: x * 2, []) == []
    assert _parallel_map(lambda x: x * 2, [1, 2, 3, 4]) == [2, 4, 6, 8]

    def boom(x: int) -> int:
        if x == 3:
            raise ValueError("boom")
        return x

    with pytest.raises(ValueError, match="boom"):
        _parallel_map(boom, [1, 2, 3])

    inputs = Inputs.create("0x" + "11" * 20, "index.html", 1, 0)
    base = SessionConfig(
        chain_id=56,
        inputs=inputs,
        endpoints=parse_rpc_endpoints([f"a={A_URL}", f"b={B_URL}"]),
    )
    assert _proof_providers(base) == (A_URL, B_URL)
    explicit = replace(base, proof_urls=("http://p1.rpc", "http://p1.rpc", "http://p2.rpc"))
    assert _proof_providers(explicit) == ("http://p1.rpc", "http://p2.rpc")
    duplicates = replace(base, endpoints=(Endpoint("a", A_URL, 0), Endpoint("b", A_URL, 1)))
    assert _proof_providers(duplicates) == (A_URL,)


def test_fetch_proof_tries_providers_in_order(bsc_record: dict[str, Any]) -> None:
    chain = get_chain(56)
    state_root = bsc_record["block"]["stateRoot"]
    block_hex = hex(bsc_record["block"]["number"])
    slots = [IMPLEMENTATION_SLOT, CPU_COUNT_SLOT]
    transport = VectorTransport(bsc_record)

    def junk_on_first(url: str, default: Callable[[], Any]) -> Any:
        return {} if url == A_URL else default()

    transport.proof_overrides[chain.factory] = junk_on_first
    found = _fetch_proof(transport, (A_URL, B_URL), state_root, chain.factory, slots, block_hex)
    assert found is not None
    proof, answer = found
    assert proof.exists is True
    assert set(proof.values) == set(slots)
    assert isinstance(answer, dict)
    assert [url for url, _, _ in transport.calls] == [A_URL, B_URL]

    def all_bad(url: str, default: Callable[[], Any]) -> Any:
        if url == A_URL:
            return {}
        raise RpcError(-32000, "down")

    transport2 = VectorTransport(bsc_record)
    transport2.proof_overrides[chain.factory] = all_bad
    assert _fetch_proof(transport2, (A_URL, B_URL), state_root, chain.factory, slots, block_hex) is None
    assert transport2.count("eth_getProof") == 2
    # a wrong state root makes even a well-formed answer unusable
    transport3 = VectorTransport(bsc_record)
    assert _fetch_proof(transport3, (A_URL,), "0x" + "00" * 32, chain.factory, slots, block_hex) is None


# ---------------------------------------------------------------------------
# Threaded head collection
# ---------------------------------------------------------------------------


def test_collect_heads_collects_answers_and_failures() -> None:
    eps = parse_rpc_endpoints([f"a={A_URL}", f"a={B_URL}", f"b={C_URL}"])

    def handler(url: str, method: str, params: Any) -> Any:
        assert method == "eth_blockNumber" and params == []
        if url == A_URL:
            return "0x64"
        if url == B_URL:
            return "not-a-quantity"
        raise RpcError(-32000, "down")

    observations = collect_heads(eps, StubTransport(handler), FixedClock(2.5))
    assert len(observations) == 3
    assert set(observations) == {
        HeadObservation("a", 0, 100, 2.5),
        HeadObservation("a", 1, None, 2.5),
        HeadObservation("b", 0, None, 2.5),
    }


def test_collect_heads_runs_nodes_concurrently() -> None:
    eps = parse_rpc_endpoints([f"a={A_URL}", f"b={B_URL}"])
    barrier = threading.Barrier(2, timeout=5.0)

    def handler(url: str, method: str, params: Any) -> Any:
        barrier.wait()
        return "0x10"

    observations = collect_heads(eps, StubTransport(handler), FixedClock(0.0))
    assert {o.operator for o in observations} == {"a", "b"}
    assert all(o.head == 16 for o in observations)


def test_collect_heads_empty_validation_and_fatal_errors() -> None:
    assert collect_heads([], StubTransport(lambda u, m, p: "0x1"), FixedClock(0.0)) == ()
    ep = Endpoint("a", A_URL, 0)
    stub = StubTransport(lambda u, m, p: "0x1")
    for bad in (-1.0, float("nan"), float("inf"), True, "1.5"):
        with pytest.raises(ConfigurationError, match="grace_seconds"):
            collect_heads([ep], stub, FixedClock(0.0), grace_seconds=bad)  # type: ignore[arg-type]
    assert stub.calls == []

    def fatal(url: str, method: str, params: Any) -> Any:
        raise ConfigurationError("not allowlisted")

    with pytest.raises(ConfigurationError, match="not allowlisted"):
        collect_heads([ep], StubTransport(fatal), FixedClock(0.0))


# ---------------------------------------------------------------------------
# run_session against the pinned vector replay transport
# ---------------------------------------------------------------------------


def test_session_two_operator_strict_happy_path(bsc_record: dict[str, Any]) -> None:
    chain = get_chain(56)
    block = bsc_record["block"]["number"]
    transport = VectorTransport(bsc_record)
    result = run_session(make_config(bsc_record), transport, FixedClock(0.0))
    report = result.report

    assert report["schema"] == "report-v1"
    assert report["stateRootAdopted"] is True
    assert report["stateRootReason"] == "adopted"
    assert report["block"] == {
        "number": block,
        "hash": bsc_record["block"]["hash"],
        "stateRoot": bsc_record["block"]["stateRoot"],
        "pinLag": 3,
    }
    assert report["inputs"] == {
        "container": bsc_record["inputs"]["container"],
        "path": bsc_record["inputs"]["path"],
        "tokenId": bsc_record["inputs"]["tokenId"],
        "processorNumber": bsc_record["inputs"]["processorNumber"],
    }
    assert report["contracts"] == {k: v.lower() for k, v in bsc_record["contracts"].items()}
    assert report["gates"] == bsc_record["gates"]
    assert report["decoded"] == bsc_record["decoded"]
    assert report["notCovered"] == []
    assert report["summary"] == {"proven": 6, "proofUnavailable": 0, "proofMismatch": 0, "notCovered": 0}
    assert [entry["read"] for entry in report["reads"]] == sorted(COVERED_READS)
    for entry in report["reads"]:
        assert entry["outcome"] == "proven"
        assert entry["proofVerified"] is True
        assert entry["accepted"] is True
        assert entry["reason"] is None
    assert report_exit_code(report) == 0

    pin = result.pin
    assert pin.block == block and pin.pin_lag == 3 and pin.stale is False and pin.reason is None
    assert pin.operator_heads == {"a": block + 2, "b": block + 3}

    # call accounting: 2 heads, 2 headers, 6 reads x 2 operators, 4 proof batches (all from a)
    assert transport.count("eth_blockNumber") == 2
    assert transport.count("eth_getBlockByNumber") == 2
    assert transport.count("eth_call") == 12
    assert transport.count("eth_getProof") == 4
    assert transport.count() == 20
    assert transport.count(url=A_URL) == 12
    assert transport.count(url=B_URL) == 8

    header_calls = [params for _, method, params in transport.calls if method == "eth_getBlockByNumber"]
    assert header_calls == [[hex(block), False], [hex(block), False]]

    call_params = [params for _, method, params in transport.calls if method == "eth_call"]
    assert all(set(params[0]) == {"to", "data"} and params[1] == hex(block) for params in call_params)
    call_data = [params[0]["data"] for params in call_params]
    inputs = bsc_record["inputs"]
    cpu_at_value = bsc_record["reads"]["cpuAt"]
    expected_rounds = [
        cpu_count_call(),
        cpu_at_call(inputs["processorNumber"]),
        file_info_call(inputs["container"], inputs["path"]),
        implementation_call(),
        is_cpu_call(cpu_at_value),
        owner_of_call(inputs["tokenId"]),
    ]
    assert [data for data in dict.fromkeys(call_data)] == expected_rounds
    for data in expected_rounds:
        assert call_data.count(data) == 2

    processor = bsc_record["contracts"]["processor"].lower()
    proof_calls = [params for _, method, params in transport.calls if method == "eth_getProof"]
    assert [params[0] for params in proof_calls] == [
        chain.factory,
        chain.site_store,
        processor,
        chain.beacon,
    ]
    assert [len(params[1]) for params in proof_calls] == [4, 5, 2, 1]
    assert all(params[2] == hex(block) for params in proof_calls)
    assert all(all(len(s) == 66 and s.startswith("0x") for s in params[1]) for params in proof_calls)

    capture = result.capture
    assert capture is not None
    assert [entry.address for entry in capture.accounts] == [
        chain.factory,
        chain.site_store,
        processor,
        chain.beacon,
    ]
    assert capture.block.pin_lag == 3
    assert capture.not_covered == ()
    assert_capture_roundtrip(result)


def test_session_three_operator_default_relaxed_header_skips_beacon(bsc_record: dict[str, Any]) -> None:
    transport = three_operator_transport(bsc_record)
    transport.header_overrides[C_URL] = RpcError(-32000, "header unavailable")
    config = make_config(bsc_record, endpoints=endpoints_3(), agreement="default")
    result = run_session(config, transport, FixedClock(0.0))
    report = result.report
    assert report["stateRootAdopted"] is True
    assert report["stateRootReason"] == "adopted"
    reads = by_read(report)
    assert report["summary"] == {"proven": 5, "proofUnavailable": 1, "proofMismatch": 0, "notCovered": 0}
    beacon = reads["beaconImplementation"]
    assert beacon["outcome"] == "proof-unavailable"
    assert beacon["reason"] == "tap10-unavailable"
    assert beacon["adopted"] is None
    assert beacon["proven"] == bsc_record["reads"]["beaconImplementation"].lower()
    assert beacon["proofVerified"] is False and beacon["accepted"] is False
    for name in ("cpuCount", "cpuAt", "isCPU", "ownerOf", "fileInfo"):
        assert reads[name]["outcome"] == "proven"
    call_data = [params[0]["data"] for _, method, params in transport.calls if method == "eth_call"]
    assert implementation_call() not in call_data
    assert len(call_data) == 15
    assert transport.count("eth_getBlockByNumber") == 3
    assert transport.count("eth_getProof") == 4
    assert transport.count() == 25
    assert_capture_roundtrip(result)


def test_session_three_operator_missing_implementation_call_is_not_adopted(bsc_record: dict[str, Any]) -> None:
    transport = three_operator_transport(bsc_record)
    impl = implementation_call()

    def override(url: str, default: Callable[[], Any]) -> Any:
        if url == C_URL:
            raise RpcError(-32000, "unsupported call")
        return default()

    transport.call_overrides[impl] = override
    config = make_config(bsc_record, endpoints=endpoints_3(), agreement="default")
    result = run_session(config, transport, FixedClock(0.0))
    report = result.report
    reads = by_read(report)
    assert report["stateRootAdopted"] is True
    assert report["summary"] == {"proven": 5, "proofUnavailable": 1, "proofMismatch": 0, "notCovered": 0}
    beacon = reads["beaconImplementation"]
    assert beacon["outcome"] == "proof-unavailable"
    assert beacon["reason"] == "tap10-unavailable"
    assert beacon["adopted"] is None
    assert beacon["proven"] == bsc_record["reads"]["beaconImplementation"].lower()
    for name in ("cpuCount", "cpuAt", "isCPU", "ownerOf", "fileInfo"):
        assert reads[name]["outcome"] == "proven"
    call_data = [params[0]["data"] for _, method, params in transport.calls if method == "eth_call"]
    assert call_data.count(impl) == 3
    assert len(call_data) == 18
    assert transport.count() == 3 + 3 + 18 + 4
    assert_capture_roundtrip(result)


def test_session_three_operator_strict_all_agree(bsc_record: dict[str, Any]) -> None:
    transport = three_operator_transport(bsc_record)
    config = make_config(bsc_record, endpoints=endpoints_3(), agreement="strict")
    result = run_session(config, transport, FixedClock(0.0))
    assert result.report["summary"] == {"proven": 6, "proofUnavailable": 0, "proofMismatch": 0, "notCovered": 0}
    assert all(entry["outcome"] == "proven" for entry in result.report["reads"])
    assert transport.count("eth_blockNumber") == 3
    assert transport.count("eth_getBlockByNumber") == 3
    assert transport.count("eth_call") == 18
    assert transport.count("eth_getProof") == 4
    assert transport.count() == 28
    assert_capture_roundtrip(result)


def test_session_three_operator_strict_one_call_failure_blocks_that_read(bsc_record: dict[str, Any]) -> None:
    transport = three_operator_transport(bsc_record)
    count_data = cpu_count_call()

    def override(url: str, default: Callable[[], Any]) -> Any:
        if url == C_URL:
            raise RpcError(-32000, "call failed")
        return default()

    transport.call_overrides[count_data] = override
    config = make_config(bsc_record, endpoints=endpoints_3(), agreement="strict")
    result = run_session(config, transport, FixedClock(0.0))
    report = result.report
    reads = by_read(report)
    assert report["summary"] == {"proven": 5, "proofUnavailable": 1, "proofMismatch": 0, "notCovered": 0}
    entry = reads["cpuCount"]
    assert entry["outcome"] == "proof-unavailable"
    assert entry["reason"] == "tap10-unavailable"
    assert entry["adopted"] is None
    assert entry["proven"] == bsc_record["decoded"]["cpuCount"]
    assert entry["proofVerified"] is False and entry["accepted"] is False
    for name in ("cpuAt", "isCPU", "ownerOf", "fileInfo", "beaconImplementation"):
        assert reads[name]["outcome"] == "proven"
    assert report["decoded"] == bsc_record["decoded"]
    assert transport.count("eth_call") == 18
    assert transport.count() == 28
    assert_capture_roundtrip(result)


def test_session_header_disagreement_unadopted(bsc_record: dict[str, Any]) -> None:
    block = bsc_record["block"]["number"]
    transport = VectorTransport(bsc_record)

    def bad_header(default_fn: Callable[[str], dict[str, Any]], block_hex: str) -> dict[str, Any]:
        header = default_fn(block_hex)
        header["stateRoot"] = "0x" + "11" * 32
        return header

    transport.header_overrides[B_URL] = bad_header
    config = make_config(bsc_record, agreement="default")
    result = run_session(config, transport, FixedClock(0.0))
    report = result.report
    assert report["stateRootAdopted"] is False
    assert report["stateRootReason"] == "header-disagreement"
    assert report["block"] == {"number": block, "hash": None, "stateRoot": None, "pinLag": 3}
    assert result.capture is None
    assert report["summary"] == {"proven": 0, "proofUnavailable": 6, "proofMismatch": 0, "notCovered": 0}
    assert report["decoded"] == {key: None for key in DECODED_KEYS}
    assert report["contracts"]["processor"] == bsc_record["contracts"]["processor"].lower()
    reads = by_read(report)
    for name in ("cpuCount", "cpuAt", "isCPU", "ownerOf", "fileInfo"):
        entry = reads[name]
        assert entry["outcome"] == "proof-unavailable"
        assert entry["reason"] == "state-root-not-adopted"
        assert entry["adopted"] is not None
        assert entry["proven"] is None
        assert entry["proofVerified"] is False and entry["accepted"] is False
    beacon = reads["beaconImplementation"]
    assert beacon["outcome"] == "proof-unavailable"
    assert beacon["reason"] == "tap10-unavailable"
    assert beacon["adopted"] is None and beacon["proven"] is None
    assert transport.count("eth_getBlockByNumber") == 2
    assert transport.count("eth_getProof") == 0
    assert transport.count("eth_call") == 10
    assert transport.count() == 14

    # opportunistic keeps adopted answers usable, but they are never proof-verified
    transport_opp = VectorTransport(bsc_record)
    transport_opp.header_overrides[B_URL] = bad_header
    result_opp = run_session(
        make_config(bsc_record, agreement="default", policy="opportunistic"),
        transport_opp,
        FixedClock(0.0),
    )
    report_opp = result_opp.report
    assert report_opp["policy"] == "opportunistic"
    assert report_opp["summary"] == {"proven": 0, "proofUnavailable": 6, "proofMismatch": 0, "notCovered": 0}
    reads_opp = by_read(report_opp)
    for name in ("cpuCount", "cpuAt", "isCPU", "ownerOf", "fileInfo"):
        assert reads_opp[name]["accepted"] is True
        assert reads_opp[name]["proofVerified"] is False
        assert reads_opp[name]["proven"] is None
        assert reads_opp[name]["adopted"] is not None
    assert reads_opp["beaconImplementation"]["adopted"] is None
    assert reads_opp["beaconImplementation"]["accepted"] is True
    assert reads_opp["beaconImplementation"]["proofVerified"] is False
    assert report_opp["decoded"] == {key: None for key in DECODED_KEYS}


def test_session_header_unavailable_unadopted(bsc_record: dict[str, Any]) -> None:
    block = bsc_record["block"]["number"]
    transport = VectorTransport(bsc_record)

    def wrong_number(default_fn: Callable[[str], dict[str, Any]], block_hex: str) -> dict[str, Any]:
        header = default_fn(block_hex)
        header["number"] = hex(block + 1)
        return header

    transport.header_overrides[B_URL] = wrong_number
    config = make_config(bsc_record, agreement="strict")
    result = run_session(config, transport, FixedClock(0.0))
    report = result.report
    assert report["stateRootAdopted"] is False
    assert report["stateRootReason"] == "header-unavailable"
    assert report["block"] == {"number": block, "hash": None, "stateRoot": None, "pinLag": 3}
    assert result.capture is None
    reads = by_read(report)
    assert report["summary"] == {"proven": 0, "proofUnavailable": 6, "proofMismatch": 0, "notCovered": 0}
    for name in ("cpuCount", "cpuAt", "isCPU", "ownerOf", "fileInfo"):
        assert reads[name]["reason"] == "state-root-not-adopted"
        assert reads[name]["adopted"] is not None
        assert reads[name]["accepted"] is False
    assert reads["beaconImplementation"]["reason"] == "tap10-unavailable"
    assert reads["beaconImplementation"]["adopted"] is None
    assert transport.count("eth_getBlockByNumber") == 2
    assert transport.count("eth_getProof") == 0
    assert transport.count("eth_call") == 10
    assert report["decoded"] == {key: None for key in DECODED_KEYS}


def test_session_single_operator_never_adopts_state_root(bsc_record: dict[str, Any]) -> None:
    block = bsc_record["block"]["number"]
    solo_endpoints = parse_rpc_endpoints([f"solo={A_URL}"])

    # Default agreement: a single-operator client adopts TAP-10 answers but not the header state root
    transport = VectorTransport(bsc_record, default_rpc_urls=(A_URL,))
    result = run_session(
        make_config(bsc_record, endpoints=solo_endpoints, agreement="default"),
        transport,
        FixedClock(0.0),
    )
    report = result.report
    assert result.pin.block == block and result.pin.pin_lag == 2
    assert report["stateRootAdopted"] is False
    assert report["stateRootReason"] == "single-operator"
    assert report["block"] == {"number": block, "hash": None, "stateRoot": None, "pinLag": 2}
    assert result.capture is None
    assert transport.count("eth_getBlockByNumber") == 0
    assert transport.count("eth_getProof") == 0
    assert transport.count("eth_call") == 5
    assert transport.count() == 6
    reads = by_read(report)
    for name in ("cpuCount", "cpuAt", "isCPU", "ownerOf", "fileInfo"):
        assert reads[name]["adopted"] is not None
        assert reads[name]["reason"] == "state-root-not-adopted"
        assert reads[name]["accepted"] is False and reads[name]["proven"] is None
    assert reads["beaconImplementation"]["adopted"] is None
    assert reads["beaconImplementation"]["reason"] == "tap10-unavailable"
    call_data = [params[0]["data"] for _, method, params in transport.calls if method == "eth_call"]
    assert implementation_call() not in call_data
    assert report["decoded"] == {key: None for key in DECODED_KEYS}

    # Opportunistic keeps the TAP-10 answers usable without proof verification
    transport_opp = VectorTransport(bsc_record, default_rpc_urls=(A_URL,))
    result_opp = run_session(
        make_config(bsc_record, endpoints=solo_endpoints, agreement="default", policy="opportunistic"),
        transport_opp,
        FixedClock(0.0),
    )
    reads_opp = by_read(result_opp.report)
    assert reads_opp["cpuCount"]["accepted"] is True
    assert reads_opp["cpuCount"]["adopted"] == bsc_record["reads"]["cpuCount"]
    assert reads_opp["cpuCount"]["proofVerified"] is False
    assert reads_opp["cpuCount"]["proven"] is None
    assert reads_opp["beaconImplementation"]["adopted"] is None
    assert reads_opp["beaconImplementation"]["accepted"] is True
    assert reads_opp["beaconImplementation"]["proofVerified"] is False
    assert result_opp.report["decoded"] == {key: None for key in DECODED_KEYS}

    # Strict agreement cannot adopt anything from a single operator
    transport_strict = VectorTransport(bsc_record, default_rpc_urls=(A_URL,))
    result_strict = run_session(
        make_config(bsc_record, endpoints=solo_endpoints, agreement="strict"),
        transport_strict,
        FixedClock(0.0),
    )
    report_strict = result_strict.report
    assert report_strict["stateRootAdopted"] is False
    assert report_strict["stateRootReason"] == "single-operator"
    assert transport_strict.count("eth_getBlockByNumber") == 0
    assert transport_strict.count("eth_call") == 3  # round 1 only; cpuAt is not adopted
    assert transport_strict.count() == 4
    for entry in report_strict["reads"]:
        assert entry["outcome"] == "proof-unavailable"
        assert entry["reason"] == "tap10-unavailable"
        assert entry["adopted"] is None and entry["proven"] is None and entry["accepted"] is False
    assert report_strict["decoded"] == {key: None for key in DECODED_KEYS}


def test_session_stale_block_short_circuits(bsc_record: dict[str, Any]) -> None:
    block = bsc_record["block"]["number"]
    transport = VectorTransport(bsc_record)
    transport.head_overrides[B_URL] = block + 500
    result = run_session(make_config(bsc_record), transport, FixedClock(0.0))
    pin = result.pin
    assert pin.block == block and pin.pin_lag == 500 and pin.stale is True and pin.reason == "stale-block"
    assert pin.operator_heads == {"a": block + 2, "b": block + 500}
    report = result.report
    assert report["stateRootAdopted"] is False
    assert report["stateRootReason"] == "stale-block"
    assert report["block"] == {"number": block, "hash": None, "stateRoot": None, "pinLag": 500}
    assert report["contracts"]["processor"] is None
    assert result.capture is None
    assert report["summary"] == {"proven": 0, "proofUnavailable": 6, "proofMismatch": 0, "notCovered": 0}
    for entry in report["reads"]:
        assert entry["outcome"] == "proof-unavailable"
        assert entry["reason"] == "tap10-unavailable"
        assert entry["adopted"] is None and entry["proven"] is None
    assert transport.count("eth_blockNumber") == 2
    assert transport.count() == 2


def test_session_pin_lag_equal_to_cap_is_allowed(bsc_record: dict[str, Any]) -> None:
    block = bsc_record["block"]["number"]
    transport = VectorTransport(bsc_record)
    transport.head_overrides[B_URL] = block + 400
    result = run_session(make_config(bsc_record), transport, FixedClock(0.0))
    assert result.pin.block == block and result.pin.pin_lag == 400 and result.pin.stale is False
    assert result.report["summary"]["proven"] == 6


def test_session_pin_unavailable_cases(bsc_record: dict[str, Any]) -> None:
    # one operator failing leaves fewer than Q=2 answering operators
    transport = VectorTransport(bsc_record)
    transport.head_overrides[B_URL] = RpcError(-32000, "down")
    result = run_session(make_config(bsc_record), transport, FixedClock(0.0))
    pin = result.pin
    assert pin.block is None and pin.pin_lag is None and pin.stale is False
    assert pin.reason == "pin-unavailable"
    assert pin.operator_heads == {}
    report = result.report
    assert report["stateRootAdopted"] is False
    assert report["stateRootReason"] == "pin-unavailable"
    assert report["block"] == {"number": None, "hash": None, "stateRoot": None}
    assert "pinLag" not in report["block"]
    assert result.capture is None
    assert report["summary"] == {"proven": 0, "proofUnavailable": 6, "proofMismatch": 0, "notCovered": 0}
    assert transport.count() == 2

    # heads too low to subtract the 2-block safety margin
    transport_low = VectorTransport(bsc_record)
    transport_low.head_overrides[A_URL] = 0
    transport_low.head_overrides[B_URL] = 1
    result_low = run_session(make_config(bsc_record), transport_low, FixedClock(0.0))
    assert result_low.pin.reason == "pin-unavailable"
    assert result_low.pin.block is None and result_low.pin.pin_lag is None
    assert result_low.pin.operator_heads == {"a": 0, "b": 1}
    assert result_low.report["stateRootReason"] == "pin-unavailable"
    assert transport_low.count() == 2


def test_session_proof_mismatch_summary_and_exit_code(bsc_record: dict[str, Any]) -> None:
    actual_count = bsc_record["decoded"]["cpuCount"]
    transport = VectorTransport(bsc_record)
    transport.call_overrides[cpu_count_call()] = abi_word(actual_count + 1)
    result = run_session(make_config(bsc_record), transport, FixedClock(0.0))
    report = result.report
    entry = by_read(report)["cpuCount"]
    assert entry["outcome"] == "proof-mismatch"
    assert entry["reason"] == "value-differs"
    assert entry["adopted"] == actual_count + 1 and entry["proven"] == actual_count
    assert entry["proofVerified"] is False and entry["accepted"] is False
    assert report["decoded"]["cpuCount"] == actual_count
    assert report["summary"] == {"proven": 5, "proofUnavailable": 0, "proofMismatch": 1, "notCovered": 0}
    assert report_exit_code(report) == 3
    assert_capture_roundtrip(result)


def test_session_all_proof_providers_failing(bsc_record: dict[str, Any]) -> None:
    chain = get_chain(56)
    proof_urls = ("http://proof.rpc",)

    def build_transport() -> VectorTransport:
        transport = VectorTransport(bsc_record)
        for account in bsc_record["accounts"]:
            transport.proof_overrides[account["address"].lower()] = RpcError(-32000, "proof unavailable")
        return transport

    transport = build_transport()
    result = run_session(make_config(bsc_record, proof_urls=proof_urls), transport, FixedClock(0.0))
    report = result.report
    assert result.capture is not None and result.capture.accounts == ()
    assert report["stateRootAdopted"] is True
    assert report["summary"] == {"proven": 0, "proofUnavailable": 6, "proofMismatch": 0, "notCovered": 0}
    for entry in report["reads"]:
        assert entry["outcome"] == "proof-unavailable"
        assert entry["reason"] == "proof-unavailable"
        assert entry["adopted"] is not None
        assert entry["proven"] is None and entry["proofVerified"] is False and entry["accepted"] is False
    assert all(gate["holds"] is False for gate in report["gates"].values())
    assert report["decoded"] == {key: None for key in DECODED_KEYS}
    processor = bsc_record["contracts"]["processor"].lower()
    proof_calls = [(url, params[0]) for url, method, params in transport.calls if method == "eth_getProof"]
    assert [address for _, address in proof_calls] == [
        chain.factory,
        chain.site_store,
        processor,
        chain.beacon,
    ]
    assert all(url == "http://proof.rpc" for url, _ in proof_calls)
    assert transport.count(url="http://proof.rpc") == 4
    assert transport.count(url=A_URL) == 8
    assert transport.count(url=B_URL) == 8
    assert transport.count() == 20
    assert_capture_roundtrip(result)

    # opportunistic accepts the unverified answers without marking them proof-verified
    transport_opp = build_transport()
    result_opp = run_session(
        make_config(bsc_record, proof_urls=proof_urls, policy="opportunistic"),
        transport_opp,
        FixedClock(0.0),
    )
    report_opp = result_opp.report
    assert report_opp["summary"] == {"proven": 0, "proofUnavailable": 6, "proofMismatch": 0, "notCovered": 0}
    for entry in report_opp["reads"]:
        assert entry["outcome"] == "proof-unavailable"
        assert entry["accepted"] is True
        assert entry["proofVerified"] is False and entry["proven"] is None
        assert entry["adopted"] is not None
    assert report_opp["decoded"] == {key: None for key in DECODED_KEYS}
    assert_capture_roundtrip(result_opp)


def test_session_proof_provider_fallback(bsc_record: dict[str, Any]) -> None:
    chain = get_chain(56)
    p1, p2 = "http://p1.rpc", "http://p2.rpc"
    transport = VectorTransport(bsc_record)

    def fail_on_p1(url: str, default: Callable[[], Any]) -> Any:
        if url == p1:
            raise RpcError(-32000, "proof refused")
        return default()

    def junk_on_p1(url: str, default: Callable[[], Any]) -> Any:
        if url == p1:
            return {"address": chain.site_store}
        return default()

    transport.proof_overrides[chain.factory] = fail_on_p1
    transport.proof_overrides[chain.site_store] = junk_on_p1
    result = run_session(
        make_config(bsc_record, proof_urls=(p1, p2)), transport, FixedClock(0.0)
    )
    report = result.report
    assert report["summary"] == {"proven": 6, "proofUnavailable": 0, "proofMismatch": 0, "notCovered": 0}
    processor = bsc_record["contracts"]["processor"].lower()
    proof_calls = [(url, params[0]) for url, method, params in transport.calls if method == "eth_getProof"]
    assert proof_calls == [
        (p1, chain.factory),
        (p2, chain.factory),
        (p1, chain.site_store),
        (p2, chain.site_store),
        (p1, processor),
        (p1, chain.beacon),
    ]
    assert result.capture is not None and len(result.capture.accounts) == 4
    assert_capture_roundtrip(result)


def test_session_configuration_validation(bsc_record: dict[str, Any]) -> None:
    transport = VectorTransport(bsc_record)
    base = make_config(bsc_record)
    assert base.policy == "required" and base.agreement == "strict"
    assert base.grace_seconds == GRACE_SECONDS
    bad_configs = [
        replace(base, chain_id=1),
        replace(base, chain_id=True),
        replace(base, policy="bogus"),
        replace(base, agreement="bogus"),
        replace(base, endpoints=()),
        replace(base, grace_seconds=-0.1),
        replace(base, grace_seconds=float("nan")),
        replace(base, grace_seconds=float("inf")),
        replace(base, grace_seconds=True),
    ]
    for config in bad_configs:
        with pytest.raises(ConfigurationError):
            run_session(config, transport, FixedClock(0.0))
    assert transport.calls == []


# ---------------------------------------------------------------------------
# run_session against synthetic state (arbitrary layouts, reverts, merges)
# ---------------------------------------------------------------------------


def test_session_synthetic_owner_of_revert_is_proven() -> None:
    parts = default_site(owner=None)
    transport = LocalTransport(parts)
    result = run_session(synthetic_config(parts), transport, FixedClock(0.0))
    report = result.report
    assert report["summary"] == {"proven": 6, "proofUnavailable": 0, "proofMismatch": 0, "notCovered": 0}
    entry = by_read(report)["ownerOf"]
    assert entry["outcome"] == "proven"
    assert entry["proven"] == {"revert": True} and entry["adopted"] == {"revert": True}
    assert report["decoded"]["ownerOf"] == {"revert": True}
    assert report["decoded"]["cpuCount"] == 3
    assert report["decoded"]["cpuAt"] == parts.reads["cpuAt"]
    assert report["decoded"]["isCPU"] is True
    assert report["decoded"]["fileInfo"] == parts.reads["fileInfo"]
    assert report["decoded"]["beaconImplementation"] == parts.reads["beaconImplementation"]
    assert report["block"] == {
        "number": parts.block_number,
        "hash": transport.block_hash,
        "stateRoot": transport.state_root,
        "pinLag": 3,
    }
    assert_capture_roundtrip(result)


def test_session_synthetic_revert_cpu_at_skips_processor_round() -> None:
    parts = default_site(processor_number=5, cpu_count=3)
    assert parts.contracts.processor is None
    transport = LocalTransport(parts)
    result = run_session(synthetic_config(parts), transport, FixedClock(0.0))
    report = result.report
    reads = by_read(report)
    assert report["summary"] == {"proven": 4, "proofUnavailable": 2, "proofMismatch": 0, "notCovered": 0}
    assert reads["cpuCount"]["outcome"] == "proven"
    assert reads["cpuCount"]["proven"] == 3
    assert reads["cpuAt"]["outcome"] == "proven"
    assert reads["cpuAt"]["proven"] == {"revert": True}
    assert reads["cpuAt"]["adopted"] == {"revert": True}
    for name in ("isCPU", "ownerOf"):
        entry = reads[name]
        assert entry["outcome"] == "proof-unavailable"
        assert entry["reason"] == "tap10-unavailable"
        assert entry["adopted"] is None and entry["proven"] is None
    assert report["contracts"]["processor"] is None
    assert report["decoded"]["cpuAt"] == {"revert": True}
    assert report["decoded"]["isCPU"] is None and report["decoded"]["ownerOf"] is None
    call_data = [params[0]["data"] for _, method, params in transport.calls if method == "eth_call"]
    assert len(call_data) == 8
    assert set(call_data) == {
        cpu_count_call(),
        cpu_at_call(5),
        file_info_call(parts.inputs.container, parts.inputs.path),
        implementation_call(),
    }
    proof_addresses = [address for _, address, _ in transport.proofs_seen]
    assert set(proof_addresses) == {parts.chain.factory, parts.chain.site_store, parts.chain.beacon}
    assert len(proof_addresses) == 3
    assert transport.count() == 2 + 2 + 8 + 3
    assert_capture_roundtrip(result)


def test_session_synthetic_long_content_type_merges_chunk_slots() -> None:
    long_type = "text/html; charset=utf-8; variant=" + "x" * 40
    assert len(long_type.encode("utf-8")) > 31
    parts = default_site(content_type=long_type)
    transport = LocalTransport(parts)
    result = run_session(synthetic_config(parts), transport, FixedClock(0.0))
    report = result.report
    assert report["summary"] == {"proven": 6, "proofUnavailable": 0, "proofMismatch": 0, "notCovered": 0}
    assert report["decoded"]["fileInfo"] == parts.reads["fileInfo"]
    assert report["decoded"]["fileInfo"]["contentType"] == long_type
    assert report["stateRootAdopted"] is True and report["block"]["pinLag"] == 3
    site_proofs = [slots for _, address, slots in transport.proofs_seen if address == parts.chain.site_store]
    assert len(site_proofs) == 2
    assert len(site_proofs[0]) == 5
    assert len(site_proofs[1]) == 5 + 3  # 74-byte contentType spans three 32-byte chunk slots
    assert transport.count("eth_getProof") == 5
    assert transport.count("eth_call") == 12
    assert transport.count() == 2 + 2 + 12 + 5
    assert result.capture is not None
    site_entry = result.capture.accounts[1]
    assert site_entry.address == parts.chain.site_store
    assert len(site_entry.slots) == len(site_proofs[1])
    assert_capture_roundtrip(result)


def test_session_synthetic_long_content_type_merged_proof_failure_keeps_base() -> None:
    long_type = "text/html; charset=utf-8; variant=" + "x" * 40
    parts = default_site(content_type=long_type)
    transport = LocalTransport(parts)

    def limited(url: str, address: str, slots: Sequence[int]) -> dict[str, Any]:
        if len(slots) > 5:
            raise RpcError(-32000, "too many storage keys")
        return transport.builder.get_proof(address, list(slots))

    transport.proof_hook = limited
    result = run_session(synthetic_config(parts), transport, FixedClock(0.0))
    report = result.report
    reads = by_read(report)
    assert report["summary"] == {"proven": 5, "proofUnavailable": 1, "proofMismatch": 0, "notCovered": 0}
    entry = reads["fileInfo"]
    assert entry["outcome"] == "proof-unavailable"
    assert entry["reason"] == "proof-unavailable"
    assert entry["adopted"] == parts.reads["fileInfo"]
    assert entry["proven"] is None and entry["proofVerified"] is False and entry["accepted"] is False
    assert report["decoded"]["fileInfo"] is None
    for name in ("cpuCount", "cpuAt", "isCPU", "ownerOf", "beaconImplementation"):
        assert reads[name]["outcome"] == "proven"
    site_proofs = [slots for _, address, slots in transport.proofs_seen if address == parts.chain.site_store]
    # the 5-slot base request succeeds on a; the merged request is rejected by both providers
    assert len(site_proofs) == 3
    assert len(site_proofs[0]) == 5
    assert all(len(slots) > 5 for slots in site_proofs[1:])
    assert transport.count("eth_getProof") == 1 + 2 + 1 + 1 + 1
    assert result.capture is not None
    assert result.capture.accounts[1].slots == tuple(site_proofs[0])
    assert_capture_roundtrip(result)
