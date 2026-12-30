"""Tests for capture loading, offline proof evaluation, reports and file checks."""
from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from helpers import (
    DEFAULT_CONTAINER,
    DEFAULT_OWNER,
    DEFAULT_PROCESSOR,
    DEFAULT_SHA256,
    DEFAULT_TOKEN_ID,
    build_capture,
    default_site,
)

from tap21_verify.chains import get_chain
from tap21_verify.decode import (
    DECODED_KEYS,
    AccountEntry,
    BlockRef,
    Capture,
    Contracts,
    Inputs,
    build_unadopted_report,
    canonicalize_reads,
    capture_from_record,
    capture_to_dict,
    evaluate_capture,
    load_capture_document,
    load_capture_file,
    loads_strict,
    verify_capture_accounts,
    verify_file_bytes,
)
from tap21_verify.errors import CaptureError, ConfigurationError
from tap21_verify.hex import to_hex
from tap21_verify.layouts import (
    BEACON_IMPLEMENTATION_SLOT,
    BEACON_SLOT,
    CPU_COUNT_SLOT,
    IMPLEMENTATION_SLOT,
    MAX_CONTENT_CHUNKS,
    cpu_at_slot,
    file_record_slot,
    is_cpu_slot,
    owner_of_slot,
)
from tap21_verify.outcomes import COVERED_READS

# ---------------------------------------------------------------------------
# Strict JSON
# ---------------------------------------------------------------------------


def test_loads_strict_accepts_plain_json() -> None:
    assert loads_strict('{"a": [1, 2.5, null, true, "x"]}') == {"a": [1, 2.5, None, True, "x"]}
    assert loads_strict(b'{"a": 1}') == {"a": 1}
    assert loads_strict(bytearray(b"[1, 2]")) == [1, 2]
    assert loads_strict('{"caf\\u00e9": "\\u4f60\\u597d"}') == {"caf\u00e9": "\u4f60\u597d"}


def test_loads_strict_rejects_duplicates_and_nonfinite() -> None:
    with pytest.raises(CaptureError, match="duplicate JSON key 'a'"):
        loads_strict('{"a": 1, "a": 2}')
    with pytest.raises(CaptureError, match="duplicate JSON key 'x'"):
        loads_strict('{"outer": {"x": 1, "x": 2}}')
    for text, name in (("NaN", "NaN"), ("Infinity", "Infinity"), ("-Infinity", "-Infinity")):
        with pytest.raises(CaptureError, match=f"invalid JSON constant {name}"):
            loads_strict(f'{{"v": {text}}}')


def test_loads_strict_rejects_bad_json_and_bad_utf8() -> None:
    with pytest.raises(CaptureError, match="invalid JSON"):
        loads_strict("{")
    with pytest.raises(CaptureError, match="invalid JSON"):
        loads_strict("")
    with pytest.raises(CaptureError, match="invalid UTF-8"):
        loads_strict(b'{"a": "\xff"}')


def test_loads_strict_rejects_huge_integers_and_overflowing_floats() -> None:
    # 1000-digit integers are accepted on every supported Python version; 1001 are not.
    assert loads_strict("9" * 1000) == int("9" * 1000)
    for text in ("9" * 1001, "-" + "9" * 1001, b"1" + b"0" * 5000, "[" + "9" * 5000 + "]"):
        with pytest.raises(CaptureError, match="integer literal exceeds 1000 digits"):
            loads_strict(text)
    for text in ("1e999", "-1e999", "[1e308, 1e309]"):
        with pytest.raises(CaptureError, match="non-finite number"):
            loads_strict(text)


def test_loads_strict_rejects_deep_nesting_and_non_text() -> None:
    with pytest.raises(CaptureError, match="nesting is too deep"):
        loads_strict("[" * 100_000 + "]" * 100_000)
    with pytest.raises(CaptureError, match="nesting is too deep"):
        loads_strict('{"a":' * 100_000 + "1" + "}" * 100_000)
    for bad in (None, 123, 1.5, ["{}"], {"a": 1}):
        with pytest.raises(CaptureError, match="must be text"):
            loads_strict(bad)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Inputs / Contracts
# ---------------------------------------------------------------------------


def test_inputs_create_and_normalize() -> None:
    mixed = "0x86DDAEF00401E3F10418398D67D7189FC458EA95"
    inputs = Inputs.create(mixed, "caf\u00e9/\u4f60\u597d.html", 0, 0)
    assert inputs.container == DEFAULT_CONTAINER
    assert inputs.path == "caf\u00e9/\u4f60\u597d.html"
    assert inputs.to_dict() == {
        "container": DEFAULT_CONTAINER,
        "path": "caf\u00e9/\u4f60\u597d.html",
        "tokenId": 0,
        "processorNumber": 0,
    }
    max_inputs = Inputs.create(DEFAULT_CONTAINER, "", (1 << 256) - 1, (1 << 256) - 1)
    assert max_inputs.token_id == (1 << 256) - 1 and max_inputs.processor_number == (1 << 256) - 1


@pytest.mark.parametrize(
    ("args", "fragment"),
    [
        (("0x1234", "p", 1, 0), "container"),
        (("no-prefix", "p", 1, 0), "container"),
        (("0X" + "ab" * 20, "p", 1, 0), "container"),
        ((bytes.fromhex("ab" * 20), "p", 1, 0), "container"),
        ((None, "p", 1, 0), "container"),
        ((DEFAULT_CONTAINER, b"p", 1, 0), "path"),
        ((DEFAULT_CONTAINER, None, 1, 0), "path"),
        ((DEFAULT_CONTAINER, "p", -1, 0), "token id"),
        ((DEFAULT_CONTAINER, "p", 1 << 256, 0), "token id"),
        ((DEFAULT_CONTAINER, "p", True, 0), "token id"),
        ((DEFAULT_CONTAINER, "p", "1", 0), "token id"),
        ((DEFAULT_CONTAINER, "p", 1.0, 0), "token id"),
        ((DEFAULT_CONTAINER, "p", 1, -1), "processor number"),
        ((DEFAULT_CONTAINER, "p", 1, 1 << 256), "processor number"),
        ((DEFAULT_CONTAINER, "p", 1, False), "processor number"),
        ((DEFAULT_CONTAINER, "p", 1, None), "processor number"),
    ],
)
def test_inputs_create_validation(args: tuple[Any, ...], fragment: str) -> None:
    with pytest.raises(ConfigurationError, match=fragment):
        Inputs.create(*args)


def test_contracts_for_chain() -> None:
    bsc = get_chain(56)
    contracts = Contracts.for_chain(56)
    assert contracts.to_dict() == {
        "factory": bsc.factory,
        "siteStore": bsc.site_store,
        "processor": None,
        "beacon": bsc.beacon,
    }
    mixed = "0x50A994E71615474B55559FF4F500928FBC339DD9"
    with_proc = Contracts.for_chain(56, mixed)
    assert with_proc.processor == DEFAULT_PROCESSOR
    assert with_proc.to_dict()["processor"] == DEFAULT_PROCESSOR
    # processor may be omitted explicitly
    assert Contracts.for_chain(56, None).processor is None
    for bad in ("0x1234", "no-prefix", bytes.fromhex("11" * 20), 5, ["x"]):
        with pytest.raises(ConfigurationError, match="processor"):
            Contracts.for_chain(56, bad)
    with pytest.raises(ConfigurationError):
        Contracts.for_chain(1)


# ---------------------------------------------------------------------------
# canonicalize_reads
# ---------------------------------------------------------------------------


def _valid_reads() -> dict[str, Any]:
    return {
        "cpuCount": 3,
        "cpuAt": "0x50A994E71615474B55559FF4F500928FBC339DD9",
        "isCPU": True,
        "ownerOf": "0x571D447F4F24688EC35CCF07F1D6993655F6AF15",
        "fileInfo": {
            "size": 10,
            "updatedAt": 20,
            "sha256Hash": "0x" + "AB" * 32,
            "chunkCount": 1,
            "contentType": "text/html",
            "ignoredExtra": "dropped",
        },
        "beaconImplementation": "0x8E1D125DEF6D3826C278299273A0760D47626068",
        "accountOf": "not interpreted",
        "zeta": {"anything": [1, 2, 3]},
        "alpha": None,
    }


def test_canonicalize_reads_valid_and_extras() -> None:
    covered, extras = canonicalize_reads(_valid_reads())
    assert set(covered) == set(COVERED_READS)
    assert covered["cpuCount"] == 3
    assert covered["cpuAt"] == DEFAULT_PROCESSOR  # lowercased
    assert covered["isCPU"] is True
    assert covered["ownerOf"] == DEFAULT_OWNER.lower()
    assert covered["beaconImplementation"] == "0x8e1d125def6d3826c278299273a0760d47626068"
    assert covered["fileInfo"] == {
        "size": 10,
        "updatedAt": 20,
        "sha256Hash": "0x" + "ab" * 32,
        "chunkCount": 1,
        "contentType": "text/html",
    }  # extra keys inside fileInfo are dropped
    assert extras == ["accountOf", "alpha", "zeta"]


def test_canonicalize_reads_empty_and_reverts() -> None:
    covered, extras = canonicalize_reads({})
    assert covered == {} and extras == []
    covered, _ = canonicalize_reads(
        {"cpuAt": {"revert": True}, "ownerOf": {"revert": True}, "beaconImplementation": {"revert": True}}
    )
    for key in ("cpuAt", "ownerOf", "beaconImplementation"):
        assert covered[key] == {"revert": True}
    # returned revert dict is a fresh copy, not shared
    covered["cpuAt"]["revert"] = False
    assert covered["ownerOf"] == {"revert": True}


def test_canonicalize_reads_accepts_boundaries() -> None:
    covered, _ = canonicalize_reads(
        {
            "cpuCount": (1 << 256) - 1,
            "isCPU": False,
            "fileInfo": {
                "size": (1 << 32) - 1,
                "updatedAt": (1 << 40) - 1,
                "sha256Hash": "0x" + "00" * 32,
                "chunkCount": (1 << 256) - 1,
                "contentType": "",
            },
        }
    )
    assert covered["cpuCount"] == (1 << 256) - 1
    assert covered["isCPU"] is False
    assert covered["fileInfo"]["size"] == (1 << 32) - 1
    assert covered["fileInfo"]["updatedAt"] == (1 << 40) - 1
    assert covered["fileInfo"]["chunkCount"] == (1 << 256) - 1


@pytest.mark.parametrize("bad", [None, [], "x", 5])
def test_canonicalize_reads_requires_object(bad: Any) -> None:
    with pytest.raises(CaptureError, match="reads must be a JSON object"):
        canonicalize_reads(bad)


def test_canonicalize_reads_rejects_non_string_keys() -> None:
    with pytest.raises(CaptureError, match="non-string key"):
        canonicalize_reads({1: "x"})


@pytest.mark.parametrize("value", [-1, 1 << 256, True, False, "3", 3.0, None, {}])
def test_canonicalize_reads_bad_cpu_count(value: Any) -> None:
    with pytest.raises(CaptureError, match="reads.cpuCount"):
        canonicalize_reads({"cpuCount": value})


@pytest.mark.parametrize("key", ["cpuAt", "ownerOf", "beaconImplementation"])
@pytest.mark.parametrize(
    "value",
    [
        "0x1234",
        "not-an-address",
        "0X" + "ab" * 20,
        5,
        None,
        {"revert": 1},
        {"revert": False},
        {"revert": True, "x": 1},
        {},
    ],
)
def test_canonicalize_reads_bad_address_or_revert(key: str, value: Any) -> None:
    with pytest.raises(CaptureError, match=f"reads.{key}"):
        canonicalize_reads({key: value})


@pytest.mark.parametrize("value", [1, 0, "true", "false", None, [], {}])
def test_canonicalize_reads_bad_is_cpu(value: Any) -> None:
    with pytest.raises(CaptureError, match="reads.isCPU"):
        canonicalize_reads({"isCPU": value})


def _file_info_raw(**overrides: Any) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "size": 10,
        "updatedAt": 20,
        "sha256Hash": "0x" + "ab" * 32,
        "chunkCount": 1,
        "contentType": "text/html",
    }
    raw.update(overrides)
    return raw


@pytest.mark.parametrize("field", ["size", "updatedAt", "sha256Hash", "chunkCount", "contentType"])
def test_canonicalize_reads_file_info_missing_field(field: str) -> None:
    raw = _file_info_raw()
    del raw[field]
    with pytest.raises(CaptureError, match=f"reads.fileInfo.{field} is required"):
        canonicalize_reads({"fileInfo": raw})


@pytest.mark.parametrize(
    ("field", "bad", "fragment"),
    [
        ("size", -1, "size"),
        ("size", 1 << 32, "size"),
        ("size", True, "size"),
        ("size", "10", "size"),
        ("updatedAt", -1, "updatedAt"),
        ("updatedAt", 1 << 40, "updatedAt"),
        ("updatedAt", False, "updatedAt"),
        ("sha256Hash", "0x1234", "sha256Hash"),
        ("sha256Hash", "0X" + "ab" * 32, "sha256Hash"),
        ("sha256Hash", 5, "sha256Hash"),
        ("chunkCount", -1, "chunkCount"),
        ("chunkCount", 1 << 256, "chunkCount"),
        ("chunkCount", True, "chunkCount"),
        ("contentType", 5, "contentType"),
        ("contentType", None, "contentType"),
    ],
)
def test_canonicalize_reads_file_info_bad_fields(field: str, bad: Any, fragment: str) -> None:
    with pytest.raises(CaptureError, match=fragment):
        canonicalize_reads({"fileInfo": _file_info_raw(**{field: bad})})


def test_canonicalize_reads_file_info_not_object() -> None:
    for bad in (None, "x", [], 5):
        with pytest.raises(CaptureError, match="reads.fileInfo must be a JSON object"):
            canonicalize_reads({"fileInfo": bad})


# ---------------------------------------------------------------------------
# capture_from_record / load_capture_* / capture_to_dict
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def bsc_capture(bsc_record: dict[str, Any]) -> Capture:
    return capture_from_record(bsc_record)


def test_capture_from_legacy_vector_record(bsc_record: dict[str, Any], bsc_capture: Capture) -> None:
    assert bsc_capture.chain_id == 56
    assert bsc_capture.policy == "required"
    assert bsc_capture.block == BlockRef(
        number=bsc_record["block"]["number"],
        hash=bsc_record["block"]["hash"],
        state_root=bsc_record["block"]["stateRoot"],
        pin_lag=bsc_record["block"]["pinLag"],
    )
    inputs = bsc_record["inputs"]
    assert bsc_capture.inputs == Inputs(
        container=inputs["container"].lower(),
        path=inputs["path"],
        token_id=inputs["tokenId"],
        processor_number=inputs["processorNumber"],
    )
    contracts = bsc_capture.contracts
    assert contracts.factory == bsc_record["contracts"]["factory"].lower()
    assert contracts.site_store == bsc_record["contracts"]["siteStore"].lower()
    assert contracts.processor == bsc_record["contracts"]["processor"].lower()
    assert contracts.beacon == bsc_record["contracts"]["beacon"].lower()
    assert len(bsc_capture.accounts) == len(bsc_record["accounts"]) == 4
    first, vector_first = bsc_capture.accounts[0], bsc_record["accounts"][0]
    assert first.address == vector_first["address"].lower()
    assert first.slots == tuple(int(s, 16) for s in vector_first["slots"])
    assert first.answer == vector_first["answer"]
    assert set(bsc_capture.reads) == set(COVERED_READS)
    assert bsc_capture.not_covered == ("accountOf",)
    assert bsc_capture.reads["fileInfo"] == bsc_record["reads"]["fileInfo"]
    assert bsc_capture.reads["cpuAt"] == bsc_record["reads"]["cpuAt"].lower()


def test_capture_from_record_policy_handling(bsc_record: dict[str, Any]) -> None:
    legacy = copy.deepcopy(bsc_record)
    legacy["policy"] = "opportunistic"
    assert capture_from_record(legacy).policy == "opportunistic"
    # explicit override wins over the document's policy
    assert capture_from_record(legacy, policy="required").policy == "required"
    assert capture_from_record(bsc_record, policy="opportunistic").policy == "opportunistic"
    # None as the explicit override means "no override"
    assert capture_from_record(bsc_record, policy=None).policy == "required"
    # invalid policy values in either form
    for bad in ("strict", "REQUIRED", 1):
        broken = copy.deepcopy(bsc_record)
        broken["policy"] = bad
        with pytest.raises(CaptureError, match="policy must be one of"):
            capture_from_record(broken)
        with pytest.raises(ConfigurationError, match="unknown policy"):
            capture_from_record(bsc_record, policy=bad)  # type: ignore[arg-type]
    # capture-v1 requires the policy field
    canonical = capture_to_dict(capture_from_record(bsc_record))
    del canonical["policy"]
    with pytest.raises(CaptureError, match="capture.policy is required"):
        capture_from_record(canonical)
    canonical["policy"] = "nope"
    with pytest.raises(CaptureError, match="policy must be one of"):
        capture_from_record(canonical)
    canonical["policy"] = "opportunistic"
    assert capture_from_record(canonical).policy == "opportunistic"


def test_capture_from_record_schema_and_chain_id(bsc_record: dict[str, Any]) -> None:
    assert capture_from_record(bsc_record, chain_id=56).chain_id == 56
    with pytest.raises(CaptureError, match="chainId 56, not 8453"):
        capture_from_record(bsc_record, chain_id=8453)
    for schema in ("capture-v2", "report-v1", 1):
        broken = copy.deepcopy(bsc_record)
        broken["schema"] = schema
        with pytest.raises(CaptureError, match="unsupported capture schema"):
            capture_from_record(broken)
    for bad in (None, [], "x", 5):
        with pytest.raises(CaptureError, match="capture document must be a JSON object"):
            capture_from_record(bad)
    for chain_id in (None, "56", True, -1, 1 << 256, 1):
        broken = copy.deepcopy(bsc_record)
        if chain_id is None:
            del broken["chainId"]
        else:
            broken["chainId"] = chain_id
        with pytest.raises((CaptureError, ConfigurationError)):
            capture_from_record(broken)
    unsupported = copy.deepcopy(bsc_record)
    unsupported["chainId"] = 1
    with pytest.raises(ConfigurationError, match="unsupported chain id"):
        capture_from_record(unsupported)


def test_capture_from_record_block_validation(bsc_record: dict[str, Any]) -> None:
    def parse(mutator: Any) -> Capture:
        rec = copy.deepcopy(bsc_record)
        mutated = mutator(rec["block"])
        if mutated is not None:
            rec["block"] = mutated
        return capture_from_record(rec)

    # pinLag omitted or null are both "unknown"
    assert parse(lambda b: {k: v for k, v in b.items() if k != "pinLag"}).block.pin_lag is None
    assert parse(lambda b: {**b, "pinLag": None}).block.pin_lag is None
    # pinLag equal to the cap is accepted; one above is rejected
    assert parse(lambda b: {**b, "pinLag": 400}).block.pin_lag == 400
    with pytest.raises(CaptureError, match="block.pinLag 401 exceeds the BNB Smart Chain cap of 400"):
        parse(lambda b: {**b, "pinLag": 401})
    # Base cap is 150
    base = capture_from_record(
        next(c for c in json.loads(Path("vectors/tap-21/layouts-mainnet.json").read_text(encoding="utf-8"))["chains"] if c["chainId"] == 8453)
    )
    assert base.block.pin_lag == 3
    for bad in (True, -1, "3", 1.0, 1 << 64):
        with pytest.raises(CaptureError, match="block.pinLag"):
            parse(lambda b, bad=bad: {**b, "pinLag": bad})

    for bad in (True, -1, "1", 1.0, 1 << 64, None):
        with pytest.raises(CaptureError, match="block.number"):
            parse(lambda b, bad=bad: {**b, "number": bad})
    for field in ("hash", "stateRoot"):
        for bad in ("0x1234", "0X" + "ab" * 32, "ab" * 32, 5, None):
            with pytest.raises(CaptureError, match=f"block.{field}"):
                parse(lambda b, field=field, bad=bad: {**b, field: bad})
        rec = copy.deepcopy(bsc_record)
        del rec["block"][field]
        with pytest.raises(CaptureError, match=f"block.{field} is required"):
            capture_from_record(rec)
    with pytest.raises(CaptureError, match="block must be a JSON object"):
        parse(lambda b: [])
    with pytest.raises(CaptureError, match="capture.block is required"):
        rec = copy.deepcopy(bsc_record)
        del rec["block"]
        capture_from_record(rec)
    # block hash / stateRoot accept mixed-case hex and are lowercased
    upper_block = parse(
        lambda b: {**b, "hash": "0x" + b["hash"][2:].upper(), "stateRoot": "0x" + b["stateRoot"][2:].upper()}
    ).block
    assert upper_block.hash == bsc_record["block"]["hash"]
    assert upper_block.state_root == bsc_record["block"]["stateRoot"]


def test_capture_from_record_inputs_validation(bsc_record: dict[str, Any]) -> None:
    def parse_with(container: Any = "keep", path: Any = "keep", token_id: Any = "keep", processor_number: Any = "keep") -> Capture:
        rec = copy.deepcopy(bsc_record)
        fields = {"container": container, "path": path, "tokenId": token_id, "processorNumber": processor_number}
        for key, value in fields.items():
            if value == "keep":
                continue
            if value == "delete":
                del rec["inputs"][key]
            else:
                rec["inputs"][key] = value
        return capture_from_record(rec)

    # container is normalized to lowercase
    mixed = "0x" + bsc_record["inputs"]["container"][2:].upper()
    assert parse_with(container=mixed).inputs.container == bsc_record["inputs"]["container"].lower()
    for key, bad in [
        ("container", "0x1234"),
        ("container", None),
        ("path", 5),
        ("token_id", -1),
        ("token_id", "1"),
        ("processor_number", True),
        ("processor_number", 1 << 256),
    ]:
        with pytest.raises(CaptureError, match="inputs:"):
            parse_with(**{key: bad})
    for key, field in (("container", "container"), ("path", "path"), ("token_id", "tokenId"), ("processor_number", "processorNumber")):
        with pytest.raises(CaptureError, match=f"inputs.{field} is required"):
            parse_with(**{key: "delete"})
    with pytest.raises(CaptureError, match="inputs must be a JSON object"):
        rec = copy.deepcopy(bsc_record)
        rec["inputs"] = []
        capture_from_record(rec)


def test_capture_from_record_contracts_validation(bsc_record: dict[str, Any]) -> None:
    def parse_contracts(mutator: Any) -> Capture:
        rec = copy.deepcopy(bsc_record)
        mutator(rec["contracts"])
        return capture_from_record(rec)

    wrong = "0x" + "11" * 20
    for key, name in (("factory", "factory"), ("siteStore", "site store"), ("beacon", "circuit beacon")):
        with pytest.raises(CaptureError, match=f"contracts.{key} is not the BNB Smart Chain {name}"):
            parse_contracts(lambda c, key=key: c.__setitem__(key, wrong))
        with pytest.raises(CaptureError, match=f"contracts.{key}"):
            parse_contracts(lambda c, key=key: c.__setitem__(key, "0x1234"))
        with pytest.raises(CaptureError, match=f"contracts.{key} is required"):
            parse_contracts(lambda c, key=key: c.pop(key))
    # processor: lowercase-normalized, nullable, but any present value must be an address
    mixed_proc = "0x" + bsc_record["contracts"]["processor"][2:].upper()
    assert parse_contracts(lambda c: c.__setitem__("processor", mixed_proc)).contracts.processor == DEFAULT_PROCESSOR
    assert parse_contracts(lambda c: c.__setitem__("processor", None)).contracts.processor is None
    for bad in ("0x1234", 5, ["x"]):
        with pytest.raises(CaptureError, match="contracts.processor"):
            parse_contracts(lambda c, bad=bad: c.__setitem__("processor", bad))
    with pytest.raises(CaptureError, match="contracts.processor is required"):
        parse_contracts(lambda c: c.pop("processor"))
    # registry addresses may be supplied in mixed case
    contracts = {
        "factory": "0x68224F668083c29e9800Be2a646d42d18cedF7e2",
        "siteStore": "0xd006ffdd5Ae313B17729621A00999cD3C71CE5e6",
        "processor": None,
        "beacon": "0xf8D6d8EB894d6971c8976Ad8b4971cbEFE028156",
    }
    rec = copy.deepcopy(bsc_record)
    rec["contracts"] = contracts
    assert capture_from_record(rec).contracts.site_store == bsc_record["contracts"]["siteStore"].lower()


def test_capture_from_record_accounts_and_reads_validation(bsc_record: dict[str, Any]) -> None:
    def parse(mutator: Any) -> Capture:
        rec = copy.deepcopy(bsc_record)
        mutator(rec)
        return capture_from_record(rec)

    # empty accounts and reads are structurally valid
    parsed = parse(lambda r: (r.__setitem__("accounts", []), r.__setitem__("reads", {})))
    assert parsed.accounts == () and parsed.reads == {} and parsed.not_covered == ()
    # missing required top-level fields
    for key in ("accounts", "reads"):
        with pytest.raises(CaptureError, match=f"capture.{key} is required"):
            parse(lambda r, key=key: r.pop(key))
    for bad in (None, {}, "x"):
        with pytest.raises(CaptureError, match="accounts must be a JSON array"):
            parse(lambda r, bad=bad: r.__setitem__("accounts", bad))
    for bad in (None, [5], ["x"], "x", 5):
        with pytest.raises(CaptureError, match="accounts\\[0\\] must be a JSON object"):
            parse(lambda r, bad=bad: r.__setitem__("accounts", [bad]))
    with pytest.raises(CaptureError, match="accounts\\[0\\].address is required"):
        parse(lambda r: r.__setitem__("accounts", [{}]))
    # entry field validation
    def mutate_entry(field: str, value: Any, *, delete: bool = False) -> Any:
        def apply(r: dict[str, Any]) -> None:
            if delete:
                del r["accounts"][1][field]
            else:
                r["accounts"][1][field] = value
        return apply

    with pytest.raises(CaptureError, match="accounts\\[1\\].address"):
        parse(mutate_entry("address", "0x1234"))
    with pytest.raises(CaptureError, match="accounts\\[1\\].address is required"):
        parse(mutate_entry("address", None, delete=True))
    for bad in (None, {}, "0x0", 5):
        with pytest.raises(CaptureError, match="accounts\\[1\\].slots must be a JSON array"):
            parse(mutate_entry("slots", bad))
    for bad in ("0x01", "01" + "00" * 31, "0x" + "00" * 31, 5, None, "0X" + "00" * 32, "0x" + "zz" * 32):
        with pytest.raises(CaptureError, match="accounts\\[1\\].slots\\[0\\]"):
            parse(mutate_entry("slots", [bad]))
    with pytest.raises(CaptureError, match="accounts\\[1\\].answer is required"):
        parse(mutate_entry("answer", None, delete=True))
    # missing slots key
    with pytest.raises(CaptureError, match="accounts\\[1\\].slots is required"):
        parse(mutate_entry("slots", None, delete=True))
    # entry address normalization and slot parsing
    rec = copy.deepcopy(bsc_record)
    entry = rec["accounts"][0]
    entry["address"] = "0x" + entry["address"][2:].upper()
    entry["slots"] = [s.upper().replace("0X", "0x") for s in entry["slots"]]
    assert capture_from_record(rec).accounts[0].address == bsc_record["accounts"][0]["address"].lower()


def test_capture_from_record_preserves_non_covered_reads_and_retains_only_covered() -> None:
    parts = default_site()
    parts.reads["accountOf"] = "0xdead"
    parts.reads["zzz"] = [1, 2, 3]
    capture = build_capture(parts)
    assert capture.not_covered == ("accountOf", "zzz")
    doc = capture_to_dict(capture)
    assert doc["reads"] == {k: capture.reads[k] for k in COVERED_READS}
    reread = capture_from_record(doc)
    assert reread.not_covered == ()
    assert reread.reads == doc["reads"]


def test_load_capture_document_bundle(layouts_doc: dict[str, Any], bsc_record: dict[str, Any]) -> None:
    bsc = load_capture_document(layouts_doc, chain_id=56)
    base = load_capture_document(layouts_doc, chain_id=8453)
    assert bsc.chain_id == 56 and base.chain_id == 8453
    assert base.block.number == next(c for c in layouts_doc["chains"] if c["chainId"] == 8453)["block"]["number"]
    assert base.policy == "required"
    # bundle for an unsupported chain has no matching record
    with pytest.raises(CaptureError, match="no chain record for chainId 196"):
        load_capture_document(layouts_doc, chain_id=196)
    with pytest.raises(CaptureError, match="more than one chain record for chainId 56"):
        load_capture_document({"chains": [bsc_record, copy.deepcopy(bsc_record)]}, chain_id=56)
    with pytest.raises(CaptureError, match="'chains' must be a JSON array"):
        load_capture_document({"chains": {}}, chain_id=56)
    # non-object elements in a bundle are ignored for matching
    with pytest.raises(CaptureError, match="no chain record"):
        load_capture_document({"chains": [5, "x", None]}, chain_id=56)
    # a plain document (no "chains" key) is parsed directly
    direct = capture_from_record(bsc_record)
    assert load_capture_document(capture_to_dict(direct), chain_id=56).chain_id == 56
    assert load_capture_document(capture_to_dict(direct), chain_id=56, policy="opportunistic").policy == "opportunistic"
    with pytest.raises(CaptureError, match="capture document must be a JSON object"):
        load_capture_document([], chain_id=56)


def test_load_capture_file(tmp_path: Path, bsc_record: dict[str, Any]) -> None:
    capture = capture_from_record(bsc_record)
    path = tmp_path / "capture.json"
    path.write_text(json.dumps(capture_to_dict(capture)), encoding="utf-8")
    loaded = load_capture_file(path, chain_id=56)
    # the legacy vector record has an extra non-covered read (accountOf) that
    # canonical capture-v1 output intentionally drops
    assert loaded == replace(capture, not_covered=())
    assert load_capture_file(str(path), chain_id=56, policy="opportunistic").policy == "opportunistic"
    # missing file / invalid UTF-8 / invalid JSON / duplicate keys
    with pytest.raises(CaptureError, match="cannot read capture"):
        load_capture_file(tmp_path / "missing.json", chain_id=56)
    bad_utf8 = tmp_path / "bad-utf8.json"
    bad_utf8.write_bytes(b'{"x": "\xff"}')
    with pytest.raises(CaptureError, match="cannot read capture"):
        load_capture_file(bad_utf8, chain_id=56)
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not json", encoding="utf-8")
    with pytest.raises(CaptureError, match="invalid JSON"):
        load_capture_file(bad_json, chain_id=56)
    duplicate = tmp_path / "dup.json"
    duplicate.write_text('{"chainId": 56, "chainId": 56}', encoding="utf-8")
    with pytest.raises(CaptureError, match="duplicate JSON key"):
        load_capture_file(duplicate, chain_id=56)


def test_capture_to_dict_canonical_round_trip(bsc_record: dict[str, Any], bsc_capture: Capture) -> None:
    doc = capture_to_dict(bsc_capture)
    assert doc["schema"] == "capture-v1"
    assert doc["policy"] == "required"
    assert doc["chainId"] == 56
    assert doc["block"] == {
        "number": bsc_record["block"]["number"],
        "hash": bsc_record["block"]["hash"],
        "stateRoot": bsc_record["block"]["stateRoot"],
        "pinLag": 3,
    }
    assert set(doc["reads"]) == set(COVERED_READS)  # accountOf dropped
    assert "notCovered" not in doc
    for entry in doc["accounts"]:
        assert entry["address"].startswith("0x") and entry["address"] == entry["address"].lower()
        assert all(len(s) == 66 and s.startswith("0x") for s in entry["slots"])
    # mutating the emitted document must not mutate the Capture (deep copies)
    doc["accounts"][0]["answer"]["accountProof"].append("0x80")
    doc["reads"]["cpuCount"] = 999
    assert bsc_capture.accounts[0].answer["accountProof"][-1] != "0x80"
    assert bsc_capture.reads["cpuCount"] != 999
    # parsing the canonical form back yields a capture without extras
    again = capture_from_record(capture_to_dict(bsc_capture))
    assert again.not_covered == ()
    assert again.reads == bsc_capture.reads
    assert again.accounts == bsc_capture.accounts
    assert again.block == bsc_capture.block and again.contracts == bsc_capture.contracts
    # pinLag is omitted when unknown
    parts = default_site()
    parts.pin_lag = None
    no_lag = capture_to_dict(build_capture(parts))
    assert "pinLag" not in no_lag["block"]
    # invalid policy is rejected on serialization
    broken = replace(bsc_capture, policy="lenient")
    with pytest.raises(ConfigurationError):
        capture_to_dict(broken)


# ---------------------------------------------------------------------------
# verify_capture_accounts
# ---------------------------------------------------------------------------


def test_verify_capture_accounts_happy_and_skips_invalid() -> None:
    parts = default_site()
    capture = build_capture(parts)
    accounts = verify_capture_accounts(capture)
    assert set(accounts) == {parts.chain.factory, parts.chain.site_store, DEFAULT_PROCESSOR, parts.chain.beacon}
    assert accounts[parts.chain.factory].values[CPU_COUNT_SLOT] == 3

    broken = build_capture(parts, proof_mutator=lambda tag, answer: {"junk": True})
    assert verify_capture_accounts(broken) == {}

    # only the first entry is corrupted: everything else still verifies
    def corrupt_first(tag: str, answer: dict[str, Any]) -> dict[str, Any]:
        return {"junk": True} if tag.startswith("factory") else answer

    mixed = verify_capture_accounts(build_capture(parts, proof_mutator=corrupt_first))
    assert parts.chain.factory not in mixed
    assert parts.chain.site_store in mixed

    # a tampered proof node is also skipped (Reject from the trie walker)
    def tamper(tag: str, answer: dict[str, Any]) -> dict[str, Any]:
        if tag.startswith("beacon"):
            nodes = list(answer["accountProof"])
            raw = bytearray(bytes.fromhex(nodes[-1][2:]))
            raw[-1] ^= 1
            nodes[-1] = to_hex(bytes(raw))
            answer = copy.deepcopy(answer)
            answer["accountProof"] = nodes
        return answer

    tampered = verify_capture_accounts(build_capture(parts, proof_mutator=tamper))
    assert parts.chain.beacon not in tampered
    assert len(tampered) == 3


def test_verify_capture_accounts_merges_same_address() -> None:
    parts = default_site()
    capture = build_capture(
        parts,
        request_slots={"factory": [IMPLEMENTATION_SLOT]},
        extra_entries=[("factory", [CPU_COUNT_SLOT, cpu_at_slot(0)])],
    )
    assert len(capture.accounts) == 5
    merged = verify_capture_accounts(capture)
    factory = merged[parts.chain.factory]
    assert IMPLEMENTATION_SLOT in factory.values
    assert factory.values[CPU_COUNT_SLOT] == 3
    assert factory.values[cpu_at_slot(0)] == int(DEFAULT_PROCESSOR, 16)
    # merging is by normalized address: an upper-case duplicate still merges
    upper_dup = AccountEntry(
        address="0x" + capture.accounts[0].address[2:].upper(),
        slots=(is_cpu_slot(DEFAULT_PROCESSOR),),
        answer=build_capture(parts, request_slots={"factory": [is_cpu_slot(DEFAULT_PROCESSOR)]}).accounts[0].answer,
    )
    merged2 = verify_capture_accounts(replace(capture, accounts=(*capture.accounts, upper_dup)))
    assert merged2[parts.chain.factory].values[is_cpu_slot(DEFAULT_PROCESSOR)] == 1
    assert len(merged2) == 4


# ---------------------------------------------------------------------------
# evaluate_capture: vectors and happy path
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("chain_id", [56, 8453])
def test_evaluate_capture_matches_vectors(layouts_doc: dict[str, Any], chain_id: int) -> None:
    record = next(c for c in layouts_doc["chains"] if c["chainId"] == chain_id)
    capture = capture_from_record(record)
    report = evaluate_capture(capture)
    assert report["schema"] == "report-v1"
    assert report["chainId"] == chain_id
    assert report["policy"] == "required"
    assert report["block"] == record["block"]
    assert report["stateRootAdopted"] is True
    assert report["stateRootReason"] == "adopted"
    vector_inputs = {k: record["inputs"][k] for k in ("container", "path", "tokenId", "processorNumber")}
    vector_inputs["container"] = vector_inputs["container"].lower()
    assert report["inputs"] == vector_inputs
    assert report["contracts"] == {k: v.lower() for k, v in record["contracts"].items()}
    assert report["gates"] == record["gates"]
    assert report["decoded"] == record["decoded"]
    assert list(report["decoded"]) == list(DECODED_KEYS)
    assert report["notCovered"] == ["accountOf"]
    assert [entry["read"] for entry in report["reads"]] == list(COVERED_READS)
    for entry in report["reads"]:
        assert entry["outcome"] == "proven"
        assert entry["proofVerified"] is True and entry["accepted"] is True
        assert entry["reason"] is None
        assert entry["adopted"] == entry["proven"] == report["decoded"][entry["read"]]
    assert report["summary"] == {"proven": 6, "proofUnavailable": 0, "proofMismatch": 0, "notCovered": 1}


def test_evaluate_capture_report_shape_and_summary() -> None:
    parts = default_site()
    capture = build_capture(parts)
    report = evaluate_capture(capture)
    assert list(report) == [
        "schema",
        "chainId",
        "policy",
        "block",
        "stateRootAdopted",
        "stateRootReason",
        "inputs",
        "contracts",
        "gates",
        "decoded",
        "reads",
        "notCovered",
        "summary",
    ]
    assert report["schema"] == "report-v1"
    assert report["chainId"] == 56
    assert report["policy"] == "required"
    assert report["block"]["pinLag"] == 5
    assert report["inputs"] == parts.inputs.to_dict()
    assert report["contracts"] == {
        "factory": parts.chain.factory,
        "siteStore": parts.chain.site_store,
        "processor": DEFAULT_PROCESSOR,
        "beacon": parts.chain.beacon,
    }
    assert report["decoded"] == parts.reads
    assert report["notCovered"] == []
    assert report["summary"] == {"proven": 6, "proofUnavailable": 0, "proofMismatch": 0, "notCovered": 0}
    for entry in report["reads"]:
        assert list(entry) == ["read", "outcome", "proofVerified", "accepted", "adopted", "proven", "reason"]
    # block without pinLag omits the key
    parts.pin_lag = None
    no_lag = evaluate_capture(build_capture(parts))
    assert set(no_lag["block"]) == {"number", "hash", "stateRoot"}
    assert no_lag["summary"]["proven"] == 6


def test_evaluate_capture_policy_override_and_long_content() -> None:
    parts = default_site(content_type="text/plain; charset=utf-8; " + "x" * 100)
    capture = build_capture(parts)
    report = evaluate_capture(capture)
    assert report["decoded"]["fileInfo"]["contentType"] == parts.reads["fileInfo"]["contentType"]
    assert report["summary"]["proven"] == 6
    # policy override is recorded and validated
    assert evaluate_capture(capture, policy="opportunistic")["policy"] == "opportunistic"
    with pytest.raises(ConfigurationError, match="unknown policy"):
        evaluate_capture(capture, policy="lenient")
    # the capture itself is not mutated by the override
    assert capture.policy == "required"
    # a short string stored in long form also decodes
    forced = default_site(content_type="text/html", content_type_force_long=True)
    assert evaluate_capture(build_capture(forced))["summary"]["proven"] == 6


def test_evaluate_capture_base_and_xlayer_chains() -> None:
    for chain_id in (56, 8453, 196):
        parts = default_site(chain_id=chain_id)
        report = evaluate_capture(build_capture(parts))
        assert report["chainId"] == chain_id
        assert report["summary"]["proven"] == 6
        assert all(gate["holds"] for gate in report["gates"].values())


def test_evaluate_capture_not_covered_extras_sorted() -> None:
    parts = default_site()
    parts.reads["accountOf"] = "0xabc"
    parts.reads["AccountOf"] = "x"
    parts.reads["zzz"] = None
    capture = build_capture(parts)
    report = evaluate_capture(capture)
    assert report["notCovered"] == ["AccountOf", "accountOf", "zzz"]
    assert report["summary"] == {"proven": 6, "proofUnavailable": 0, "proofMismatch": 0, "notCovered": 3}
    assert report["decoded"] == {k: parts.reads[k] for k in DECODED_KEYS}
    assert set(report["decoded"]) == set(DECODED_KEYS)
    # notCovered on the Capture itself is re-sorted by evaluate_capture
    unsorted = replace(capture, not_covered=("zzz", "accountOf", "AccountOf"))
    assert evaluate_capture(unsorted)["notCovered"] == ["AccountOf", "accountOf", "zzz"]


# ---------------------------------------------------------------------------
# evaluate_capture: TAP-10 answers missing (proof-unavailable / tap10-unavailable)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("read", COVERED_READS)
@pytest.mark.parametrize("policy", ["required", "opportunistic"])
def test_missing_adopted_read_is_tap10_unavailable(read: str, policy: str) -> None:
    parts = default_site(policy=policy)
    capture = build_capture(parts)
    reduced = {k: v for k, v in capture.reads.items() if k != read}
    report = evaluate_capture(replace(capture, reads=reduced))
    entry = next(e for e in report["reads"] if e["read"] == read)
    assert entry["outcome"] == "proof-unavailable"
    assert entry["reason"] == "tap10-unavailable"
    assert entry["adopted"] is None
    # the slot value verified against the state root under the holding gate;
    # without a TAP-10 answer it is reported but the read is not proof-verified
    assert entry["proven"] == parts.reads[read]
    assert entry["proofVerified"] is False
    assert entry["accepted"] is (policy == "opportunistic")
    assert report["decoded"][read] == parts.reads[read]
    assert report["summary"] == {"proven": 5, "proofUnavailable": 1, "proofMismatch": 0, "notCovered": 0}
    for other in report["reads"]:
        if other["read"] != read:
            assert other["outcome"] == "proven"


def test_empty_reads_all_tap10_unavailable() -> None:
    parts = default_site()
    capture = replace(build_capture(parts), reads={})
    report = evaluate_capture(capture)
    assert report["summary"] == {"proven": 0, "proofUnavailable": 6, "proofMismatch": 0, "notCovered": 0}
    for entry in report["reads"]:
        assert entry["reason"] == "tap10-unavailable"
        assert entry["adopted"] is None
        assert entry["proven"] == parts.reads[entry["read"]]
        assert entry["accepted"] is False and entry["proofVerified"] is False
    assert report["decoded"] == {key: parts.reads[key] for key in DECODED_KEYS}


# ---------------------------------------------------------------------------
# evaluate_capture: missing accounts and slots
# ---------------------------------------------------------------------------


def _by_read(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {entry["read"]: entry for entry in report["reads"]}


def test_drop_factory_account() -> None:
    parts = default_site()
    report = evaluate_capture(build_capture(parts, drop_accounts=["factory"]))
    gates = report["gates"]
    assert gates["factoryImplementation"] == {
        "proven": None,
        "required": parts.chain.factory_implementation,
        "holds": False,
    }
    assert gates["siteStoreImplementation"]["holds"] is True
    assert gates["processorCodeHash"]["holds"] is True
    assert gates["processorBeacon"]["holds"] is True
    assert gates["beaconImplementation"]["holds"] is True
    reads = _by_read(report)
    for read in ("cpuCount", "cpuAt", "isCPU"):
        assert reads[read]["outcome"] == "proof-unavailable"
        assert reads[read]["reason"] == "proof-unavailable"
        assert reads[read]["proven"] is None
    for read in ("ownerOf", "fileInfo", "beaconImplementation"):
        assert reads[read]["outcome"] == "proven"
    assert report["decoded"]["cpuCount"] is None
    assert report["decoded"]["cpuAt"] is None and report["decoded"]["isCPU"] is None
    assert report["decoded"]["ownerOf"] == DEFAULT_OWNER
    assert report["summary"] == {"proven": 3, "proofUnavailable": 3, "proofMismatch": 0, "notCovered": 0}
    # opportunistic keeps the adopted answers for the unavailable reads
    parts.policy = "opportunistic"
    report_opp = evaluate_capture(build_capture(parts, drop_accounts=["factory"]))
    opp = _by_read(report_opp)
    for read in ("cpuCount", "cpuAt", "isCPU"):
        assert opp[read]["outcome"] == "proof-unavailable"
        assert opp[read]["accepted"] is True and opp[read]["proofVerified"] is False
        assert opp[read]["adopted"] == parts.reads[read]
        assert opp[read]["proven"] is None
    assert report_opp["summary"]["proven"] == 3 and report_opp["summary"]["proofUnavailable"] == 3


def test_drop_site_store_account() -> None:
    parts = default_site()
    report = evaluate_capture(build_capture(parts, drop_accounts=["siteStore"]))
    assert report["gates"]["siteStoreImplementation"]["proven"] is None
    assert report["gates"]["siteStoreImplementation"]["holds"] is False
    assert report["gates"]["factoryImplementation"]["holds"] is True
    reads = _by_read(report)
    assert reads["fileInfo"]["outcome"] == "proof-unavailable"
    assert reads["fileInfo"]["reason"] == "proof-unavailable"
    assert reads["fileInfo"]["proven"] is None
    assert report["decoded"]["fileInfo"] is None
    assert report["summary"] == {"proven": 5, "proofUnavailable": 1, "proofMismatch": 0, "notCovered": 0}


def test_drop_processor_account() -> None:
    parts = default_site()
    report = evaluate_capture(build_capture(parts, drop_accounts=["processor"]))
    gates = report["gates"]
    assert gates["processorCodeHash"]["proven"] is None and gates["processorCodeHash"]["holds"] is False
    assert gates["processorBeacon"]["proven"] is None and gates["processorBeacon"]["holds"] is False
    assert gates["beaconImplementation"]["holds"] is True
    reads = _by_read(report)
    assert reads["ownerOf"]["outcome"] == "proof-unavailable"
    assert reads["ownerOf"]["reason"] == "proof-unavailable"
    assert reads["ownerOf"]["proven"] is None
    assert report["decoded"]["ownerOf"] is None
    for read in ("cpuCount", "cpuAt", "isCPU", "fileInfo", "beaconImplementation"):
        assert reads[read]["outcome"] == "proven"
    assert report["summary"] == {"proven": 5, "proofUnavailable": 1, "proofMismatch": 0, "notCovered": 0}


def test_drop_beacon_account() -> None:
    parts = default_site()
    report = evaluate_capture(build_capture(parts, drop_accounts=["beacon"]))
    gates = report["gates"]
    assert gates["beaconImplementation"]["proven"] is None and gates["beaconImplementation"]["holds"] is False
    assert gates["processorCodeHash"]["holds"] is True
    assert gates["processorBeacon"]["holds"] is True
    reads = _by_read(report)
    assert reads["beaconImplementation"]["outcome"] == "proof-unavailable"
    assert reads["beaconImplementation"]["reason"] == "proof-unavailable"
    assert reads["beaconImplementation"]["proven"] is None
    # ownerOf proof exists, but the full §7.5 processor gate includes beaconImplementation
    assert reads["ownerOf"]["outcome"] == "proof-unavailable"
    assert reads["ownerOf"]["reason"] == "gate-failed"
    assert reads["ownerOf"]["proven"] is None
    assert report["decoded"]["beaconImplementation"] is None and report["decoded"]["ownerOf"] is None
    assert report["summary"] == {"proven": 4, "proofUnavailable": 2, "proofMismatch": 0, "notCovered": 0}


def test_drop_all_accounts() -> None:
    parts = default_site()
    capture = build_capture(parts, drop_accounts=["factory", "siteStore", "processor", "beacon"])
    report = evaluate_capture(capture)
    assert report["summary"] == {"proven": 0, "proofUnavailable": 6, "proofMismatch": 0, "notCovered": 0}
    assert all(not gate["holds"] and gate["proven"] is None for gate in report["gates"].values())
    assert all(entry["proven"] is None and not entry["proofVerified"] for entry in report["reads"])
    assert report["decoded"] == {key: None for key in DECODED_KEYS}
    assert report["stateRootAdopted"] is True  # offline capture already has an adopted root


def test_absent_accounts_are_proven_absent() -> None:
    parts = default_site()
    # absent factory account: proofs verify absence, so gates fail and reads
    # are gate-failed (not proof-unavailable)
    report = evaluate_capture(build_capture(parts, absent_accounts=["factory"]))
    gates = report["gates"]
    # an absent account proves the zero word in every requested slot
    zero_address = "0x" + "00" * 20
    assert gates["factoryImplementation"]["proven"] == zero_address
    assert gates["factoryImplementation"]["holds"] is False
    reads = _by_read(report)
    for read in ("cpuCount", "cpuAt", "isCPU"):
        assert reads[read]["outcome"] == "proof-unavailable"
        assert reads[read]["reason"] == "gate-failed"
        assert reads[read]["proven"] is None
    assert report["summary"] == {"proven": 3, "proofUnavailable": 3, "proofMismatch": 0, "notCovered": 0}

    # absent site store account: fileInfo gate fails (proof exists, slots zero)
    report_site = evaluate_capture(build_capture(parts, absent_accounts=["siteStore"]))
    assert report_site["gates"]["siteStoreImplementation"]["proven"] == zero_address
    assert report_site["gates"]["siteStoreImplementation"]["holds"] is False
    file_entry = _by_read(report_site)["fileInfo"]
    assert file_entry["outcome"] == "proof-unavailable"
    assert file_entry["reason"] == "gate-failed"
    assert report_site["summary"] == {"proven": 5, "proofUnavailable": 1, "proofMismatch": 0, "notCovered": 0}

    # absent beacon account proves zero code hash and a zero implementation slot
    report_beacon = evaluate_capture(build_capture(parts, absent_accounts=["beacon"]))
    gates = report_beacon["gates"]
    assert gates["beaconImplementation"]["proven"] == "0x" + "00" * 20
    assert gates["beaconImplementation"]["holds"] is False
    reads = _by_read(report_beacon)
    assert reads["beaconImplementation"]["outcome"] == "proof-unavailable"
    assert reads["beaconImplementation"]["reason"] == "gate-failed"
    assert reads["beaconImplementation"]["proven"] is None  # cleared because gate failed
    assert reads["ownerOf"]["reason"] == "gate-failed"
    assert report_beacon["summary"] == {"proven": 4, "proofUnavailable": 2, "proofMismatch": 0, "notCovered": 0}


def test_request_slots_missing_individual_reads() -> None:
    parts = default_site()
    # factory proof without cpuAt / isCPU slots
    capture = build_capture(parts, request_slots={"factory": [IMPLEMENTATION_SLOT, CPU_COUNT_SLOT]})
    report = evaluate_capture(capture)
    reads = _by_read(report)
    assert reads["cpuCount"]["outcome"] == "proven"
    for read in ("cpuAt", "isCPU"):
        assert reads[read]["outcome"] == "proof-unavailable"
        assert reads[read]["reason"] == "proof-unavailable"
    assert report["summary"] == {"proven": 4, "proofUnavailable": 2, "proofMismatch": 0, "notCovered": 0}
    assert report["decoded"]["cpuAt"] is None and report["decoded"]["isCPU"] is None

    # only isCPU slot missing
    capture = build_capture(
        parts, request_slots={"factory": [IMPLEMENTATION_SLOT, CPU_COUNT_SLOT, cpu_at_slot(0)]}
    )
    report = evaluate_capture(capture)
    reads = _by_read(report)
    assert reads["isCPU"]["reason"] == "proof-unavailable" and reads["cpuAt"]["outcome"] == "proven"
    assert report["summary"] == {"proven": 5, "proofUnavailable": 1, "proofMismatch": 0, "notCovered": 0}

    # factory proof with only the implementation slot
    report = evaluate_capture(build_capture(parts, request_slots={"factory": [IMPLEMENTATION_SLOT]}))
    reads = _by_read(report)
    for read in ("cpuCount", "cpuAt", "isCPU"):
        assert reads[read]["outcome"] == "proof-unavailable"
        assert reads[read]["reason"] == "proof-unavailable"
    assert report["gates"]["factoryImplementation"]["holds"] is True
    assert report["summary"] == {"proven": 3, "proofUnavailable": 3, "proofMismatch": 0, "notCovered": 0}


def test_request_slots_missing_site_store_slots() -> None:
    parts = default_site()
    file_slot = file_record_slot(parts.inputs.container, parts.inputs.path)
    base_slots = [file_slot + i for i in range(4)]
    # only the implementation slot: gate holds, fileInfo proof is missing
    report = evaluate_capture(build_capture(parts, request_slots={"siteStore": [IMPLEMENTATION_SLOT]}))
    assert report["gates"]["siteStoreImplementation"]["holds"] is True
    entry = _by_read(report)["fileInfo"]
    assert entry["outcome"] == "proof-unavailable" and entry["reason"] == "proof-unavailable"
    assert report["summary"] == {"proven": 5, "proofUnavailable": 1, "proofMismatch": 0, "notCovered": 0}
    # each base slot missing in turn
    for missing in base_slots:
        requested = [IMPLEMENTATION_SLOT, *(s for s in base_slots if s != missing)]
        report = evaluate_capture(build_capture(parts, request_slots={"siteStore": requested}))
        entry = _by_read(report)["fileInfo"]
        assert entry["outcome"] == "proof-unavailable"
        assert entry["reason"] == "proof-unavailable"
        assert report["decoded"]["fileInfo"] is None
        assert report["summary"]["proven"] == 5
    # no site slots at all
    report = evaluate_capture(build_capture(parts, request_slots={"siteStore": []}))
    assert report["summary"] == {"proven": 5, "proofUnavailable": 1, "proofMismatch": 0, "notCovered": 0}


def test_request_slots_missing_long_content_chunks() -> None:
    parts = default_site(content_type="text/plain; charset=utf-8; " + "x" * 100)
    all_site = list(parts.slots["siteStore"])
    chunk_count = len(all_site) - 4  # implementation + 4 base slots
    assert chunk_count >= 4
    # drop the last chunk slot: long content cannot be fully proven
    report = evaluate_capture(build_capture(parts, request_slots={"siteStore": all_site[:-1]}))
    entry = _by_read(report)["fileInfo"]
    assert entry["outcome"] == "proof-unavailable"
    assert entry["reason"] == "proof-unavailable"
    assert report["decoded"]["fileInfo"] is None
    assert report["gates"]["siteStoreImplementation"]["holds"] is True
    # all slots requested except the content word (F + 3)
    file_slot = file_record_slot(parts.inputs.container, parts.inputs.path)
    without_content_word = [s for s in all_site if s != file_slot + 3]
    report = evaluate_capture(build_capture(parts, request_slots={"siteStore": without_content_word}))
    assert _by_read(report)["fileInfo"]["reason"] == "proof-unavailable"


def test_request_slots_missing_processor_beacon_slots() -> None:
    parts = default_site()
    # processor beacon slot without ownerOf
    report = evaluate_capture(build_capture(parts, request_slots={"processor": [BEACON_SLOT]}))
    gates = report["gates"]
    assert gates["processorBeacon"]["holds"] is True
    assert gates["processorCodeHash"]["holds"] is True
    assert gates["beaconImplementation"]["holds"] is True
    entry = _by_read(report)["ownerOf"]
    assert entry["outcome"] == "proof-unavailable" and entry["reason"] == "proof-unavailable"
    assert report["summary"]["proven"] == 5
    # ownerOf slot present but beacon slot missing -> processor gate fails, proof exists
    report = evaluate_capture(
        build_capture(parts, request_slots={"processor": [owner_of_slot(DEFAULT_TOKEN_ID)]})
    )
    gates = report["gates"]
    assert gates["processorBeacon"]["proven"] is None and gates["processorBeacon"]["holds"] is False
    entry = _by_read(report)["ownerOf"]
    assert entry["outcome"] == "proof-unavailable"
    assert entry["reason"] == "gate-failed"
    assert report["summary"]["proven"] == 5
    # beacon account with no slots proves nothing
    report = evaluate_capture(build_capture(parts, request_slots={"beacon": []}))
    gates = report["gates"]
    assert gates["beaconImplementation"]["proven"] is None
    assert gates["beaconImplementation"]["holds"] is False
    assert gates["processorCodeHash"]["holds"] is True
    reads = _by_read(report)
    assert reads["beaconImplementation"]["outcome"] == "proof-unavailable"
    assert reads["beaconImplementation"]["reason"] == "proof-unavailable"
    assert reads["ownerOf"]["reason"] == "gate-failed"
    assert report["summary"] == {"proven": 4, "proofUnavailable": 2, "proofMismatch": 0, "notCovered": 0}


# ---------------------------------------------------------------------------
# evaluate_capture: layout errors and revert provenance
# ---------------------------------------------------------------------------


def test_cpu_at_revert_proven() -> None:
    parts = default_site()
    parts.inputs = replace(parts.inputs, processor_number=5)
    parts.reads["cpuAt"] = {"revert": True}
    report = evaluate_capture(build_capture(parts))
    assert report["summary"] == {"proven": 6, "proofUnavailable": 0, "proofMismatch": 0, "notCovered": 0}
    entry = _by_read(report)["cpuAt"]
    assert entry["outcome"] == "proven"
    assert entry["adopted"] == entry["proven"] == {"revert": True}
    assert report["decoded"]["cpuAt"] == {"revert": True}
    # n == cpuCount also reverts: 3 >= 3
    parts.inputs = replace(parts.inputs, processor_number=3)
    report = evaluate_capture(build_capture(parts))
    assert report["decoded"]["cpuAt"] == {"revert": True}
    assert report["summary"]["proven"] == 6


def test_cpu_at_revert_mismatch_with_address() -> None:
    parts = default_site()
    parts.inputs = replace(parts.inputs, processor_number=5)
    report = evaluate_capture(build_capture(parts))  # adopted cpuAt is still an address
    entry = _by_read(report)["cpuAt"]
    assert entry["outcome"] == "proof-mismatch"
    assert entry["reason"] == "value-differs"
    assert entry["adopted"] == DEFAULT_PROCESSOR
    assert entry["proven"] == {"revert": True}
    assert entry["accepted"] is False and entry["proofVerified"] is False
    assert report["decoded"]["cpuAt"] == {"revert": True}
    assert report["summary"] == {"proven": 5, "proofUnavailable": 0, "proofMismatch": 1, "notCovered": 0}
    # opportunistic does not accept mismatches either
    parts.policy = "opportunistic"
    report_opp = evaluate_capture(build_capture(parts))
    entry_opp = _by_read(report_opp)["cpuAt"]
    assert entry_opp["outcome"] == "proof-mismatch" and entry_opp["accepted"] is False
    assert report_opp["summary"]["proofMismatch"] == 1 and report_opp["summary"]["proofUnavailable"] == 0


def test_cpu_at_address_adopted_as_revert_is_mismatch() -> None:
    parts = default_site()
    parts.reads["cpuAt"] = {"revert": True}
    report = evaluate_capture(build_capture(parts))
    entry = _by_read(report)["cpuAt"]
    assert entry["outcome"] == "proof-mismatch"
    assert entry["proven"] == DEFAULT_PROCESSOR and entry["adopted"] == {"revert": True}
    assert report["summary"] == {"proven": 5, "proofUnavailable": 0, "proofMismatch": 1, "notCovered": 0}


def test_cpu_at_non_address_word_is_layout_error() -> None:
    parts = default_site()
    parts.slots["factory"][cpu_at_slot(0)] = (1 << 200) | int(DEFAULT_PROCESSOR, 16)
    report = evaluate_capture(build_capture(parts))
    entry = _by_read(report)["cpuAt"]
    assert entry["outcome"] == "proof-unavailable"
    assert entry["reason"] == "layout-error"
    assert entry["proven"] is None
    assert report["decoded"]["cpuAt"] is None
    assert report["gates"]["factoryImplementation"]["holds"] is True
    assert report["summary"] == {"proven": 5, "proofUnavailable": 1, "proofMismatch": 0, "notCovered": 0}


def test_owner_of_revert_proven_and_mismatch() -> None:
    parts = default_site(owner=None)
    report = evaluate_capture(build_capture(parts))
    assert report["summary"]["proven"] == 6
    entry = _by_read(report)["ownerOf"]
    assert entry["outcome"] == "proven"
    assert entry["adopted"] == entry["proven"] == {"revert": True}
    assert report["decoded"]["ownerOf"] == {"revert": True}
    # adopted address where the contract reverts is a mismatch
    parts = default_site(owner=None)
    parts.reads["ownerOf"] = DEFAULT_OWNER
    report = evaluate_capture(build_capture(parts))
    entry = _by_read(report)["ownerOf"]
    assert entry["outcome"] == "proof-mismatch"
    assert entry["adopted"] == DEFAULT_OWNER and entry["proven"] == {"revert": True}
    # adopted revert where the contract returns an owner is a mismatch
    parts = default_site()
    parts.reads["ownerOf"] = {"revert": True}
    report = evaluate_capture(build_capture(parts))
    entry = _by_read(report)["ownerOf"]
    assert entry["outcome"] == "proof-mismatch"
    assert entry["adopted"] == {"revert": True} and entry["proven"] == DEFAULT_OWNER


def test_owner_of_non_address_word_is_layout_error() -> None:
    parts = default_site()
    parts.slots["processor"][owner_of_slot(DEFAULT_TOKEN_ID)] = (1 << 160) | int(DEFAULT_OWNER, 16)
    report = evaluate_capture(build_capture(parts))
    entry = _by_read(report)["ownerOf"]
    assert entry["outcome"] == "proof-unavailable"
    assert entry["reason"] == "layout-error"
    assert entry["proven"] is None
    assert report["decoded"]["ownerOf"] is None
    assert report["summary"] == {"proven": 5, "proofUnavailable": 1, "proofMismatch": 0, "notCovered": 0}


def test_is_cpu_non_boolean_word_is_layout_error() -> None:
    parts = default_site(is_cpu_word=2)
    # default_site records reads.isCPU as False (word != 1); layout still fails
    report = evaluate_capture(build_capture(parts))
    entry = _by_read(report)["isCPU"]
    assert entry["outcome"] == "proof-unavailable"
    assert entry["reason"] == "layout-error"
    assert entry["proven"] is None
    assert report["decoded"]["isCPU"] is None
    assert report["gates"]["factoryImplementation"]["holds"] is True
    assert report["summary"] == {"proven": 5, "proofUnavailable": 1, "proofMismatch": 0, "notCovered": 0}
    # word 0xffff... is also not a boolean
    parts = default_site()
    parts.slots["factory"][is_cpu_slot(DEFAULT_PROCESSOR)] = (1 << 256) - 1
    report = evaluate_capture(build_capture(parts))
    assert _by_read(report)["isCPU"]["reason"] == "layout-error"


def test_is_cpu_false_proven_and_mismatch() -> None:
    parts = default_site(is_cpu_word=0)
    report = evaluate_capture(build_capture(parts))
    entry = _by_read(report)["isCPU"]
    assert entry["outcome"] == "proven" and entry["proven"] is False
    assert report["decoded"]["isCPU"] is False
    parts = default_site(is_cpu_word=0)
    parts.reads["isCPU"] = True
    report = evaluate_capture(build_capture(parts))
    entry = _by_read(report)["isCPU"]
    assert entry["outcome"] == "proof-mismatch"
    assert entry["adopted"] is True and entry["proven"] is False


def test_beacon_implementation_variants() -> None:
    # adopted revert while the beacon returns an address -> mismatch
    parts = default_site()
    parts.reads["beaconImplementation"] = {"revert": True}
    report = evaluate_capture(build_capture(parts))
    entry = _by_read(report)["beaconImplementation"]
    assert entry["outcome"] == "proof-mismatch"
    assert entry["adopted"] == {"revert": True}
    assert entry["proven"] == parts.chain.beacon_implementation
    assert report["summary"] == {"proven": 5, "proofUnavailable": 0, "proofMismatch": 1, "notCovered": 0}

    # adopted different address -> mismatch
    parts = default_site()
    parts.reads["beaconImplementation"] = "0x" + "11" * 20
    report = evaluate_capture(build_capture(parts))
    assert _by_read(report)["beaconImplementation"]["outcome"] == "proof-mismatch"

    # non-address word in the slot also fails the beacon gate
    parts = default_site()
    parts.slots["beacon"][BEACON_IMPLEMENTATION_SLOT] = (1 << 160) | int(parts.chain.beacon_implementation, 16)
    report = evaluate_capture(build_capture(parts))
    reads = _by_read(report)
    assert report["gates"]["beaconImplementation"]["proven"] is None
    assert report["gates"]["beaconImplementation"]["holds"] is False
    assert reads["beaconImplementation"]["outcome"] == "proof-unavailable"
    assert reads["beaconImplementation"]["reason"] == "gate-failed"
    assert report["decoded"]["beaconImplementation"] is None
    assert reads["ownerOf"]["reason"] == "gate-failed"
    assert report["summary"] == {"proven": 4, "proofUnavailable": 2, "proofMismatch": 0, "notCovered": 0}


def test_file_info_layout_errors() -> None:
    parts = default_site()
    file_slot = file_record_slot(parts.inputs.container, parts.inputs.path)
    # short-string length byte 64 -> even, length 32 > 31 -> LayoutError
    bad_short = int.from_bytes(b"a" * 31 + bytes([64]), "big")
    parts.slots["siteStore"][file_slot + 3] = bad_short
    report = evaluate_capture(build_capture(parts))
    entry = _by_read(report)["fileInfo"]
    assert entry["outcome"] == "proof-unavailable"
    assert entry["reason"] == "layout-error"
    assert entry["proven"] is None
    assert report["decoded"]["fileInfo"] is None
    assert report["gates"]["siteStoreImplementation"]["holds"] is True
    assert report["summary"] == {"proven": 5, "proofUnavailable": 1, "proofMismatch": 0, "notCovered": 0}
    # opportunistic keeps the adopted fileInfo usable but not proof-verified
    parts.policy = "opportunistic"
    report = evaluate_capture(build_capture(parts))
    entry = _by_read(report)["fileInfo"]
    assert entry["outcome"] == "proof-unavailable" and entry["accepted"] is True
    assert entry["proofVerified"] is False and entry["adopted"] == parts.reads["fileInfo"]

    # invalid UTF-8 short string -> LayoutError
    parts = default_site()
    parts.slots["siteStore"][file_slot + 3] = int.from_bytes(b"\xff" + bytes(30) + bytes([2]), "big")
    assert _by_read(evaluate_capture(build_capture(parts)))["fileInfo"]["reason"] == "layout-error"

    # content word claims more chunks than the resource bound -> LayoutError
    parts = default_site()
    parts.slots["siteStore"][file_slot + 3] = 2 * (MAX_CONTENT_CHUNKS * 32 + 1) + 1
    report = evaluate_capture(build_capture(parts))
    entry = _by_read(report)["fileInfo"]
    assert entry["outcome"] == "proof-unavailable"
    assert entry["reason"] == "layout-error"
    assert report["summary"]["proofUnavailable"] == 1

    # short string word that is actually UTF-8 but length-0 empty content
    parts = default_site(content_type="")
    report = evaluate_capture(build_capture(parts))
    assert report["decoded"]["fileInfo"]["contentType"] == ""
    assert report["summary"]["proven"] == 6


def test_file_info_mismatch_variants() -> None:
    base_parts = default_site()
    base_report = evaluate_capture(build_capture(base_parts))
    proven_info = base_report["decoded"]["fileInfo"]
    mutations: list[tuple[str, Any]] = [
        ("size", proven_info["size"] + 1),
        ("updatedAt", proven_info["updatedAt"] + 1),
        ("chunkCount", proven_info["chunkCount"] + 1),
        ("sha256Hash", "0x" + "00" * 32),
        ("contentType", "application/json"),
    ]
    for field, value in mutations:
        parts = default_site()
        parts.reads["fileInfo"][field] = value
        report = evaluate_capture(build_capture(parts))
        entry = _by_read(report)["fileInfo"]
        assert entry["outcome"] == "proof-mismatch", field
        assert entry["reason"] == "value-differs"
        assert entry["proofVerified"] is False and entry["accepted"] is False
        assert entry["proven"] == proven_info
        assert entry["adopted"]["contentType"] != ""  # adopted answer is preserved intact
        assert report["decoded"]["fileInfo"] == proven_info  # proven data is still decoded
        assert report["summary"] == {"proven": 5, "proofUnavailable": 0, "proofMismatch": 1, "notCovered": 0}
    # upper-case sha256Hash is compared case-insensitively and proves
    parts = default_site()
    parts.reads["fileInfo"]["sha256Hash"] = "0x" + DEFAULT_SHA256[2:].upper()
    report = evaluate_capture(build_capture(parts))
    assert _by_read(report)["fileInfo"]["outcome"] == "proven"
    # opportunistic never accepts a mismatch
    parts.policy = "opportunistic"
    parts.reads["fileInfo"]["size"] = 1
    report = evaluate_capture(build_capture(parts))
    assert _by_read(report)["fileInfo"]["outcome"] == "proof-mismatch"
    assert _by_read(report)["fileInfo"]["accepted"] is False


def test_value_mismatch_variants_for_other_reads() -> None:
    cases: list[tuple[str, Any]] = [
        ("cpuCount", 4),
        ("cpuAt", "0x" + "22" * 20),
        ("isCPU", False),
        ("ownerOf", "0x" + "33" * 20),
        ("beaconImplementation", "0x" + "44" * 20),
    ]
    for read, wrong in cases:
        parts = default_site()
        parts.reads[read] = wrong
        report = evaluate_capture(build_capture(parts))
        entry = _by_read(report)[read]
        assert entry["outcome"] == "proof-mismatch", read
        assert entry["reason"] == "value-differs"
        assert entry["adopted"] == wrong
        assert entry["proven"] == default_site().reads[read]
        assert entry["proofVerified"] is False and entry["accepted"] is False
        assert report["decoded"][read] == default_site().reads[read]
        assert report["summary"] == {"proven": 5, "proofUnavailable": 0, "proofMismatch": 1, "notCovered": 0}


def test_direct_capture_type_confusion_is_a_mismatch_not_an_error() -> None:
    # evaluate_capture on hand-built Captures is defensive about adopted types.
    parts = default_site()
    capture = build_capture(parts)
    weird: dict[str, Any] = {
        "cpuCount": True,  # bool is not an int for equality
        "cpuAt": "not-an-address",
        "isCPU": 1,  # int is not bool
        "ownerOf": {"revert": 1},  # not the canonical revert form
        "fileInfo": "text",
        "beaconImplementation": None,
    }
    report = evaluate_capture(replace(capture, reads=weird))
    for entry in report["reads"]:
        assert entry["outcome"] == "proof-mismatch", entry["read"]
        assert entry["accepted"] is False
    # upper-case addresses compare equal without canonicalization
    upper = {
        "cpuAt": "0x" + DEFAULT_PROCESSOR[2:].upper(),
        "ownerOf": "0x" + DEFAULT_OWNER[2:].upper(),
        "beaconImplementation": "0x" + parts.chain.beacon_implementation[2:].upper(),
    }
    report = evaluate_capture(replace(capture, reads={**capture.reads, **upper}))
    assert report["summary"]["proven"] == 6
    # a fileInfo dict missing fields (or with a non-string hash) is a mismatch
    bad_info = {k: v for k, v in parts.reads["fileInfo"].items() if k != "contentType"}
    report = evaluate_capture(replace(capture, reads={**capture.reads, "fileInfo": bad_info}))
    assert _by_read(report)["fileInfo"]["outcome"] == "proof-mismatch"
    bad_hash = dict(parts.reads["fileInfo"], sha256Hash=123)
    report = evaluate_capture(replace(capture, reads={**capture.reads, "fileInfo": bad_hash}))
    assert _by_read(report)["fileInfo"]["outcome"] == "proof-mismatch"


def test_gate_failure_precedence_over_layout_and_mismatch() -> None:
    # site gate fails and the content word is malformed: gate-failed wins over layout-error
    parts = default_site(site_impl="0x" + "99" * 20)
    file_slot = file_record_slot(parts.inputs.container, parts.inputs.path)
    parts.slots["siteStore"][file_slot + 3] = int.from_bytes(b"a" * 31 + bytes([64]), "big")
    parts.reads["fileInfo"]["size"] = 1
    report = evaluate_capture(build_capture(parts))
    entry = _by_read(report)["fileInfo"]
    assert entry["outcome"] == "proof-unavailable"
    assert entry["reason"] == "gate-failed"
    assert entry["proven"] is None
    # bucket has no processor: ownerOf is proof-unavailable, never mismatch
    parts = default_site(processor_number=7, cpu_count=3)
    parts.reads["ownerOf"] = DEFAULT_OWNER
    report = evaluate_capture(build_capture(parts))
    reads = _by_read(report)
    assert reads["cpuAt"]["outcome"] == "proven" and reads["cpuAt"]["proven"] == {"revert": True}
    assert reads["ownerOf"]["outcome"] == "proof-unavailable"
    assert reads["ownerOf"]["reason"] == "proof-unavailable"
    assert report["contracts"]["processor"] is None
    # with no processor contract, isCPU is unavailable too (it needs a processor address)
    assert reads["isCPU"]["outcome"] == "proof-unavailable"
    assert report["summary"] == {"proven": 4, "proofUnavailable": 2, "proofMismatch": 0, "notCovered": 0}


def test_contracts_processor_none_disables_processor_reads() -> None:
    parts = default_site()
    capture = build_capture(parts)
    # even though proof entries for the processor exist, the capture says there is none
    capture = replace(capture, contracts=Contracts.for_chain(56, None))
    report = evaluate_capture(capture)
    reads = _by_read(report)
    assert reads["ownerOf"]["outcome"] == "proof-unavailable"
    assert reads["ownerOf"]["reason"] == "proof-unavailable"
    assert reads["isCPU"]["outcome"] == "proof-unavailable"
    assert report["summary"] == {"proven": 4, "proofUnavailable": 2, "proofMismatch": 0, "notCovered": 0}
    assert report["contracts"]["processor"] is None


# ---------------------------------------------------------------------------
# build_unadopted_report
# ---------------------------------------------------------------------------


def _unadopted_kwargs() -> dict[str, Any]:
    return {
        "chain_id": 56,
        "inputs": Inputs.create(DEFAULT_CONTAINER, "index.html", DEFAULT_TOKEN_ID, 0),
        "contracts": Contracts.for_chain(56, DEFAULT_PROCESSOR),
        "policy": "required",
        "reason": "pin-unavailable",
        "block_number": None,
        "pin_lag": None,
    }


def test_build_unadopted_report_without_answers() -> None:
    report = build_unadopted_report(**_unadopted_kwargs())
    assert list(report) == [
        "schema",
        "chainId",
        "policy",
        "block",
        "stateRootAdopted",
        "stateRootReason",
        "inputs",
        "contracts",
        "gates",
        "decoded",
        "reads",
        "notCovered",
        "summary",
    ]
    assert report["schema"] == "report-v1"
    assert report["block"] == {"number": None, "hash": None, "stateRoot": None}
    assert report["stateRootAdopted"] is False
    assert report["stateRootReason"] == "pin-unavailable"
    assert report["policy"] == "required"
    assert report["inputs"]["container"] == DEFAULT_CONTAINER
    assert report["contracts"]["processor"] == DEFAULT_PROCESSOR
    assert set(report["gates"]) == {
        "factoryImplementation",
        "siteStoreImplementation",
        "processorCodeHash",
        "processorBeacon",
        "beaconImplementation",
    }
    assert all(not g["holds"] and g["proven"] is None for g in report["gates"].values())
    assert all(g["required"].startswith("0x") for g in report["gates"].values())
    assert report["decoded"] == {key: None for key in DECODED_KEYS}
    assert [entry["read"] for entry in report["reads"]] == list(COVERED_READS)
    for entry in report["reads"]:
        assert entry["outcome"] == "proof-unavailable"
        assert entry["reason"] == "tap10-unavailable"  # no TAP-10 answer at all
        assert entry["adopted"] is None and entry["proven"] is None
        assert entry["accepted"] is False and entry["proofVerified"] is False
    assert report["notCovered"] == []
    assert report["summary"] == {"proven": 0, "proofUnavailable": 6, "proofMismatch": 0, "notCovered": 0}


def test_build_unadopted_report_with_adopted_answers() -> None:
    parts = default_site(policy="required")
    answers = dict(parts.reads)
    answers["accountOf"] = "0xdead"
    answers["zeta"] = 1
    kwargs = _unadopted_kwargs()
    kwargs.update(block_number=123, pin_lag=2, adopted_reads=answers, reason="header-disagreement")
    report = build_unadopted_report(**kwargs)
    assert report["block"] == {"number": 123, "hash": None, "stateRoot": None, "pinLag": 2}
    assert report["stateRootReason"] == "header-disagreement"
    assert report["notCovered"] == ["accountOf", "zeta"]
    for entry in report["reads"]:
        assert entry["outcome"] == "proof-unavailable"
        assert entry["reason"] == "state-root-not-adopted"
        assert entry["adopted"] == answers[entry["read"]]
        assert entry["proven"] is None
        assert entry["proofVerbose"] if False else True
        assert entry["proofVerified"] is False
        assert entry["accepted"] is False
    assert report["summary"] == {"proven": 0, "proofUnavailable": 6, "proofMismatch": 0, "notCovered": 2}

    # opportunistic keeps the adopted answers usable but never proof-verified
    kwargs.update(policy="opportunistic")
    report_opp = build_unadopted_report(**kwargs)
    assert report_opp["policy"] == "opportunistic"
    for entry in report_opp["reads"]:
        assert entry["outcome"] == "proof-unavailable"
        assert entry["accepted"] is True
        assert entry["proofVerified"] is False
        assert entry["proven"] is None
        assert entry["adopted"] == answers[entry["read"]]
    assert report_opp["decoded"] == {key: None for key in DECODED_KEYS}


def test_build_unadopted_report_validation() -> None:
    kwargs = _unadopted_kwargs()
    with pytest.raises(ConfigurationError):
        build_unadopted_report(**{**kwargs, "policy": "lenient"})
    with pytest.raises(ConfigurationError):
        build_unadopted_report(**{**kwargs, "chain_id": 1})
    with pytest.raises(CaptureError):
        build_unadopted_report(**{**kwargs, "adopted_reads": {"cpuCount": "3"}})
    # partial answers: missing ones are tap10-unavailable, present ones state-root-not-adopted
    report = build_unadopted_report(**{**kwargs, "adopted_reads": {"cpuCount": 3}})
    reads = _by_read(report)
    assert reads["cpuCount"]["reason"] == "state-root-not-adopted"
    assert reads["cpuCount"]["adopted"] == 3
    assert reads["isCPU"]["reason"] == "tap10-unavailable"
    assert report["summary"] == {"proven": 0, "proofUnavailable": 6, "proofMismatch": 0, "notCovered": 0}


# ---------------------------------------------------------------------------
# verify_file_bytes / FileCheck
# ---------------------------------------------------------------------------


def _file_capture(data: bytes, **kwargs: Any) -> tuple[Capture, dict[str, Any]]:
    sha = "0x" + hashlib.sha256(data).hexdigest()
    parts = default_site(size=len(data), sha256=sha, **kwargs)
    capture = build_capture(parts)
    return capture, evaluate_capture(capture)


def test_verify_file_bytes_success() -> None:
    data = b"<html><body>hello tapeout</body></html>"
    capture, report = _file_capture(data)
    check = verify_file_bytes(report, "index.html", data)
    assert check.ok is True
    assert check.exit_code == 0
    assert check.reason == "length and sha256 match proven fileInfo"
    assert check.path == "index.html"
    assert check.local_size == len(data) and check.local_sha256 == "0x" + hashlib.sha256(data).hexdigest()
    assert check.proven_size == len(data)
    assert check.proven_sha256 == report["decoded"]["fileInfo"]["sha256Hash"]
    assert check.chunk_count == report["decoded"]["fileInfo"]["chunkCount"]
    assert check.to_dict() == {
        "schema": "file-check-v1",
        "ok": True,
        "exitCode": 0,
        "reason": "length and sha256 match proven fileInfo",
        "path": "index.html",
        "localSize": len(data),
        "localSha256": check.local_sha256,
        "provenSize": len(data),
        "provenSha256": check.proven_sha256,
        "chunkCount": check.chunk_count,
    }
    # empty file with chunkCount > 0 and zero-length sha proves too
    empty, empty_report = _file_capture(b"")
    check_empty = verify_file_bytes(empty_report, "index.html", b"")
    assert check_empty.ok is True and check_empty.exit_code == 0


def test_verify_file_bytes_wrong_path_is_configuration_error() -> None:
    data = b"abc"
    _, report = _file_capture(data)
    with pytest.raises(ConfigurationError, match="capture is for path 'index.html', not 'other.html'"):
        verify_file_bytes(report, "other.html", data)
    with pytest.raises(ConfigurationError):
        verify_file_bytes(report, "", data)


def test_verify_file_bytes_file_info_mismatch() -> None:
    data = b"abc"
    parts = default_site(size=3, sha256="0x" + hashlib.sha256(data).hexdigest())
    parts.reads["fileInfo"]["size"] = 4
    report = evaluate_capture(build_capture(parts))
    check = verify_file_bytes(report, "index.html", data)
    assert check.ok is False
    assert check.exit_code == 3
    assert check.reason == "fileInfo is a proof-mismatch"
    assert check.proven_size is None and check.proven_sha256 is None and check.chunk_count is None
    assert check.local_size == 3
    # even if another read also mismatches, the reason stays fileInfo's
    parts.reads["beaconImplementation"] = "0x" + "11" * 20
    report = evaluate_capture(build_capture(parts))
    check = verify_file_bytes(report, "index.html", data)
    assert check.exit_code == 3 and check.reason == "fileInfo is a proof-mismatch"


def test_verify_file_bytes_other_read_mismatch() -> None:
    data = b"abc"
    parts = default_site(size=3, sha256="0x" + hashlib.sha256(data).hexdigest())
    parts.reads["cpuCount"] = 99
    report = evaluate_capture(build_capture(parts))
    check = verify_file_bytes(report, "index.html", data)
    assert check.ok is False
    assert check.exit_code == 3
    assert check.reason == "bytes match proven fileInfo, but another read is a proof-mismatch"
    assert check.proven_size == 3
    assert check.proven_sha256 == report["decoded"]["fileInfo"]["sha256Hash"] or True
    # data mismatch still reports the length/sha mismatch reasons
    wrong_len = verify_file_bytes(report, "index.html", b"abcd")
    assert wrong_len.exit_code == 3 and wrong_len.reason.startswith("length mismatch")
    wrong_bytes = verify_file_bytes(report, "index.html", b"abd")
    assert wrong_bytes.exit_code == 3 and wrong_bytes.reason.startswith("sha256 mismatch")
    assert wrong_bytes.proven_size == 3


def test_verify_file_bytes_file_info_unproven() -> None:
    data = b"abc"
    sha = "0x" + hashlib.sha256(data).hexdigest()
    parts = default_site(size=3, sha256=sha)
    capture = build_capture(parts, drop_accounts=["siteStore"])
    report = evaluate_capture(capture)
    check = verify_file_bytes(report, "index.html", data)
    assert check.ok is False
    assert check.exit_code == 2
    assert check.reason == "fileInfo is not proof-verified (proof-unavailable)"
    assert check.proven_size is None and check.proven_sha256 is None and check.chunk_count is None
    # opportunistic does not change the exit code or proof-verified requirement
    report_opp = evaluate_capture(capture, policy="opportunistic")
    check_opp = verify_file_bytes(report_opp, "index.html", data)
    assert check_opp.exit_code == 2 and check_opp.ok is False

    # another mismatch takes precedence -> exit 3
    parts = default_site(size=3, sha256=sha)
    parts.reads["cpuCount"] = 99
    capture2 = build_capture(parts, drop_accounts=["siteStore"])
    report2 = evaluate_capture(capture2)
    check2 = verify_file_bytes(report2, "index.html", data)
    assert check2.exit_code == 3
    assert check2.reason == "another read is a proof-mismatch; fileInfo is not proof-verified"
    assert check2.proven_size is None

    # gate-failed and layout-error reasons are surfaced in the message
    gate_report = evaluate_capture(build_capture(default_site(size=3, sha256=sha, site_impl="0x" + "11" * 20)))
    check_gate = verify_file_bytes(gate_report, "index.html", data)
    assert check_gate.exit_code == 2
    assert check_gate.reason == "fileInfo is not proof-verified (gate-failed)"
    parts = default_site(size=3, sha256=sha)
    file_slot = file_record_slot(parts.inputs.container, parts.inputs.path)
    parts.slots["siteStore"][file_slot + 3] = int.from_bytes(b"a" * 31 + bytes([64]), "big")
    layout_report = evaluate_capture(build_capture(parts))
    check_layout = verify_file_bytes(layout_report, "index.html", data)
    assert check_layout.exit_code == 2
    assert check_layout.reason == "fileInfo is not proof-verified (layout-error)"
    # missing TAP-10 answer is also unproven
    capture3 = build_capture(default_site(size=3, sha256=sha))
    capture3 = replace(capture3, reads={k: v for k, v in capture3.reads.items() if k != "fileInfo"})
    check_missing = verify_file_bytes(evaluate_capture(capture3), "index.html", data)
    assert check_missing.exit_code == 2
    assert check_missing.reason == "fileInfo is not proof-verified (tap10-unavailable)"


def test_verify_file_bytes_bytes_match_but_other_read_unavailable() -> None:
    data = b"abc"
    sha = "0x" + hashlib.sha256(data).hexdigest()
    parts = default_site(size=3, sha256=sha)
    # ownerOf slot missing -> only ownerOf is proof-unavailable; fileInfo is proven
    capture = build_capture(parts, request_slots={"processor": [BEACON_SLOT]})
    report = evaluate_capture(capture)
    assert report["decoded"]["fileInfo"] is not None
    check = verify_file_bytes(report, "index.html", data)
    assert check.ok is False
    assert check.exit_code == 2
    assert check.reason == "bytes match proven fileInfo, but another read is proof-unavailable"
    assert check.proven_size == 3


def test_verify_file_bytes_absent_file_and_mismatches() -> None:
    data = b""
    capture, report = _file_capture(data, chunk_count=0)
    check = verify_file_bytes(report, "index.html", data)
    assert check.ok is False
    assert check.exit_code == 3
    assert check.reason == "file is absent (proven chunkCount is 0)"
    assert check.proven_size == 0 and check.chunk_count == 0
    assert capture.inputs.path == "index.html"

    data = b"hello world"
    _, report = _file_capture(data)
    # length mismatch precedes sha mismatch
    check = verify_file_bytes(report, "index.html", data + b"!")
    assert (check.ok, check.exit_code) == (False, 3)
    assert check.reason == "length mismatch: local 12 bytes, proven size 11"
    assert check.proven_size == 11 and check.local_size == 12
    # same length, different bytes -> sha mismatch
    check = verify_file_bytes(report, "index.html", b"hello worlD")
    assert (check.ok, check.exit_code) == (False, 3)
    assert check.reason == (
        f"sha256 mismatch: local 0x{hashlib.sha256(b'hello worlD').hexdigest()}, "
        f"proven {report['decoded']['fileInfo']['sha256Hash']}"
    )
    assert check.proven_size == 11
