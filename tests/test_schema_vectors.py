"""Schema validation for captures, reports and the vector report (``report-v1``/``capture-v1``).

The pinned vector suite (428 checks) is run once per session by the
``vector_report`` fixture; these tests check its constants, strict vector
file handling, tampered-proof negative controls and the JSON schemas that
the CLI emits.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from helpers import build_capture, default_site
from jsonschema import Draft202012Validator, ValidationError

from tap21_verify.decode import (
    build_unadopted_report,
    capture_to_dict,
    evaluate_capture,
    load_capture_document,
)
from tap21_verify.errors import ConfigurationError
from tap21_verify.vectors import (
    ROW_NAMES,
    CaseResult,
    RowResult,
    VectorReport,
    default_vectors_dir,
    format_vector_report,
    run_vectors,
)

SCHEMA_DIR = Path(__file__).resolve().parents[1] / "schema"
VECTORS_DIR = Path(__file__).resolve().parents[1] / "vectors" / "tap-21"
VECTOR_FILES = ("negative.json", "trie.json", "mainnet-bsc-11.1013.json", "layouts-mainnet.json")
EXPECTED_ROW_COUNTS = (17, 23, 15, 3, 53, 5, 252, 5, 11, 44)


def _copy_vectors(dst: Path) -> None:
    for name in VECTOR_FILES:
        (dst / name).write_bytes((VECTORS_DIR / name).read_bytes())


def _write_json(path: Path, doc: Any) -> None:
    path.write_text(json.dumps(doc), encoding="utf-8", newline="\n")


def _flip_last_hex_nibble(word: str) -> str:
    return word[:-1] + format(int(word[-1], 16) ^ 0xF, "x")


def _load_schema(name: str) -> dict[str, Any]:
    path = SCHEMA_DIR / (name if name.endswith(".json") else f"{name}.json")
    return json.loads(path.read_text(encoding="utf-8"))


def _assert_schema_valid(instance: Any, schema_name: str) -> None:
    schema = _load_schema(schema_name)
    Draft202012Validator.check_schema(schema)
    errors = list(Draft202012Validator(schema).iter_errors(instance))
    assert not errors, "; ".join(f"{list(e.path)}: {e.message}" for e in errors)


def _assert_schema_rejects(instance: Any, schema_name: str) -> None:
    schema = _load_schema(schema_name)
    with pytest.raises(ValidationError):
        Draft202012Validator(schema).validate(instance)


def test_vector_run_constants(vector_report: VectorReport) -> None:
    assert vector_report.ok is True
    assert vector_report.total_passed == 428
    assert vector_report.total_failed == 0
    assert [row.passed for row in vector_report.rows] == [17, 23, 15, 3, 53, 5, 252, 5, 11, 44]
    assert [row.failed for row in vector_report.rows] == [0] * 10
    assert [row.name for row in vector_report.rows] == list(ROW_NAMES)
    assert len(vector_report.cases) == 428
    assert vector_report.total_passed + vector_report.total_failed == len(vector_report.cases)


def test_vector_report_to_dict_shape(vector_report: VectorReport) -> None:
    doc = vector_report.to_dict()
    assert doc["ok"] is True
    assert doc["summary"] == {"passed": 428, "failed": 0, "checks": 428}
    assert len(doc["rows"]) == 10
    assert len(doc["cases"]) == 428
    assert doc["rows"][0] == {"name": ROW_NAMES[0], "passed": 17, "failed": 0}
    assert all("detail" not in case for case in doc["cases"])


def test_synthetic_capture_validates_against_capture_schema() -> None:
    capture = build_capture(default_site())
    doc = capture_to_dict(capture)
    _assert_schema_valid(doc, "capture-v1")

    # unknown top-level keys are rejected (capture-v1 is additionalProperties: false)
    bad = copy.deepcopy(doc)
    bad["extra"] = 1
    _assert_schema_rejects(bad, "capture-v1")

    # unknown read keys are allowed: they become notCovered and never proof-verified
    with_account_of = copy.deepcopy(doc)
    with_account_of["reads"]["accountOf"] = "0x" + "11" * 20
    _assert_schema_valid(with_account_of, "capture-v1")
    reloaded = load_capture_document(with_account_of, chain_id=with_account_of["chainId"])
    report = evaluate_capture(reloaded)
    assert report["notCovered"] == ["accountOf"]
    assert report["summary"]["notCovered"] == 1


def test_evaluated_report_validates_against_report_schema() -> None:
    capture = build_capture(default_site())
    report = evaluate_capture(capture)
    _assert_schema_valid(report, "report-v1")

    bad = copy.deepcopy(report)
    bad["unexpected"] = True
    _assert_schema_rejects(bad, "report-v1")


def test_unadopted_report_validates_against_report_schema() -> None:
    capture = build_capture(default_site())
    unadopted = build_unadopted_report(
        chain_id=capture.chain_id,
        inputs=capture.inputs,
        contracts=capture.contracts,
        policy=capture.policy,
        reason="pin-unavailable",
        block_number=None,
    )
    _assert_schema_valid(unadopted, "report-v1")
    assert unadopted["block"] == {"number": None, "hash": None, "stateRoot": None}
    assert unadopted["stateRootReason"] == "pin-unavailable"
    assert unadopted["summary"] == {
        "proven": 0,
        "proofUnavailable": 6,
        "proofMismatch": 0,
        "notCovered": 0,
    }


def test_run_vectors_missing_directory_raises(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="cannot load vector file"):
        run_vectors(tmp_path / "no-such-dir")


def test_run_vectors_malformed_top_level_raises(tmp_path: Path) -> None:
    (tmp_path / "negative.json").write_text('{"about": "x"}', encoding="utf-8")
    (tmp_path / "trie.json").write_text("{}", encoding="utf-8")
    (tmp_path / "mainnet-bsc-11.1013.json").write_text("{}", encoding="utf-8")
    (tmp_path / "layouts-mainnet.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="malformed vector file"):
        run_vectors(tmp_path)


def test_run_vectors_rejects_duplicate_json_keys(tmp_path: Path) -> None:
    text = (VECTORS_DIR / "negative.json").read_text(encoding="utf-8")
    assert text.lstrip().startswith("{")
    tampered = text.replace("{", '{"rlp": null, ', 1)
    (tmp_path / "negative.json").write_text(tampered, encoding="utf-8", newline="\n")
    with pytest.raises(ConfigurationError, match="duplicate JSON key"):
        run_vectors(tmp_path)


def test_run_vectors_rejects_missing_case(tmp_path: Path) -> None:
    _copy_vectors(tmp_path)
    path = tmp_path / "negative.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc["rlp"]["cases"].pop()
    _write_json(path, doc)
    with pytest.raises(ConfigurationError, match=r"expected 17, found 16"):
        run_vectors(tmp_path)


def test_run_vectors_malformed_nested_vector_raises(tmp_path: Path) -> None:
    _write_json(
        tmp_path / "negative.json",
        {"rlp": {}, "trie": {"cases": []}, "account": {"cases": []}, "addressWord": {"cases": []}},
    )
    _write_json(tmp_path / "trie.json", {"cases": []})
    _write_json(
        tmp_path / "mainnet-bsc-11.1013.json",
        {"block": {}, "accounts": [], "mutations": [], "wrongRoot": {}, "layoutCheck": {}, "reads": {}},
    )
    _write_json(tmp_path / "layouts-mainnet.json", {"chains": []})
    with pytest.raises(ConfigurationError, match="malformed vector file"):
        run_vectors(tmp_path)


def test_run_vectors_mainnet_proof_tamper_reports_failures(tmp_path: Path) -> None:
    """A flipped proof byte fails the affected checks; the run still reports all 428."""
    _copy_vectors(tmp_path)
    path = tmp_path / "mainnet-bsc-11.1013.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    proof = doc["accounts"][0]["answer"]["accountProof"]
    proof[0] = _flip_last_hex_nibble(proof[0])
    _write_json(path, doc)

    report = run_vectors(tmp_path)

    assert report.ok is False
    assert report.total_passed == 425 and report.total_failed == 3
    assert report.total_passed + report.total_failed == 428
    assert [row.passed + row.failed for row in report.rows] == list(EXPECTED_ROW_COUNTS)
    assert [row.failed for row in report.rows] == [0, 0, 0, 0, 0, 1, 0, 0, 2, 0]
    failed = {case.name for case in report.cases if not case.passed}
    assert "0x68224F668083c29e9800Be2a646d42d18cedF7e2" in failed
    assert {"reads.cpuAt", "reads.isCPU"} <= failed


def test_default_vectors_dir_resolves_to_repo() -> None:
    directory = default_vectors_dir()
    assert (directory / "negative.json").is_file()
    assert (directory / "trie.json").is_file()
    assert (directory / "mainnet-bsc-11.1013.json").is_file()
    assert (directory / "layouts-mainnet.json").is_file()


def test_vector_report_format_includes_failure_detail() -> None:
    failing = VectorReport(
        directory="fake",
        rows=(RowResult("row", 0, 1),),
        cases=(CaseResult("row", "case", False, "got reject, expected accept"),),
    )
    formatted = format_vector_report(failing)
    assert "FAILURES:" in formatted
    assert "  - row: case (got reject, expected accept)" in formatted


def test_row_and_case_to_dict_shape() -> None:
    case = CaseResult("g", "c", True)
    assert case.to_dict() == {"group": "g", "name": "c", "passed": True}
    row = RowResult("r", 3, 0)
    assert row.to_dict() == {"name": "r", "passed": 3, "failed": 0}
