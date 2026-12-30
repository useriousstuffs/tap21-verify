"""Tests for the ``tap21-verify`` CLI and ``python -m tap21_verify`` entry point.

All ``verify-site`` tests inject :class:`helpers.VectorTransport` and a fixed
clock; the session socket guard in ``conftest.py`` makes any accidental live
network access fail the test.  ``check-vectors`` is exercised with synthetic
:class:`VectorReport` objects, missing/corrupt vector files and one tampered
vector copy (the real 428-check run lives in the session fixture and in
``test_schema_vectors.py``).
"""
from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from helpers import (
    DEFAULT_CONTAINER,
    FixedClock,
    VectorTransport,
    abi_word,
    build_capture,
    default_site,
)

import tap21_verify.cli as cli
from tap21_verify import __version__
from tap21_verify.abi import cpu_count_call
from tap21_verify.decode import DECODED_KEYS, capture_from_record, capture_to_dict, evaluate_capture
from tap21_verify.errors import RpcError
from tap21_verify.layouts import compute_slots
from tap21_verify.report import dump_json, format_report_text
from tap21_verify.session import GRACE_SECONDS, Endpoint, Inputs, SessionConfig
from tap21_verify.vectors import CaseResult, RowResult, VectorReport, format_vector_report

A_URL = "http://a.rpc"
B_URL = "http://b.rpc"
C_URL = "http://c.rpc"


def run_cli(
    argv: list[str],
    *,
    transport: Any = None,
    clock: Any = None,
) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(argv, transport=transport, clock=clock, stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def site_args(record: dict[str, Any], *extra: str) -> list[str]:
    inp = record["inputs"]
    return [
        "verify-site",
        "--chain",
        str(record["chainId"]),
        "--container",
        inp["container"],
        "--path",
        inp["path"],
        "--token-id",
        str(inp["tokenId"]),
        "--processor-number",
        str(inp["processorNumber"]),
        *extra,
    ]


def _write_capture(path: Path, doc: dict[str, Any]) -> Path:
    path.write_text(dump_json(doc), encoding="utf-8", newline="\n")
    return path


def file_check_text(check: dict[str, Any]) -> str:
    """The expected ``verify-file`` text rendering of a ``file-check-v1`` dict."""
    status = "OK" if check["ok"] else "FAILED"
    proven_size = "(unavailable)" if check["provenSize"] is None else str(check["provenSize"])
    proven_sha = "(unavailable)" if check["provenSha256"] is None else check["provenSha256"]
    return (
        f"file {check['path']}  {status}\n"
        f"  length  local {check['localSize']}  proven {proven_size}\n"
        f"  sha256  local {check['localSha256']}  proven {proven_sha}\n"
        f"  reason  {check['reason']}\n"
        f"  exit    {check['exitCode']}\n"
    )


def verify_file_argv(capture: Path, local: Path, *extra: str, path: str = "index.html") -> list[str]:
    return [
        "verify-file",
        "--chain",
        "56",
        "--capture",
        str(capture),
        "--path",
        path,
        "--file",
        str(local),
        *extra,
    ]


@pytest.fixture(scope="module")
def file_case(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """A canonical capture-v1 and a local file whose bytes match its proven fileInfo."""
    root = tmp_path_factory.mktemp("cli-file")
    data = b"tapeout proof-verified reads\n"
    digest = "0x" + hashlib.sha256(data).hexdigest()
    parts = default_site(size=len(data), sha256=digest, chunk_count=1)
    capture_doc = capture_to_dict(build_capture(parts))
    capture_path = root / "capture.json"
    capture_path.write_text(dump_json(capture_doc), encoding="utf-8", newline="\n")
    local_path = root / "site.bin"
    local_path.write_bytes(data)
    return {
        "root": root,
        "data": data,
        "sha256": digest,
        "parts": parts,
        "capture_doc": capture_doc,
        "capture_path": capture_path,
        "local_path": local_path,
    }


# ---------------------------------------------------------------------------
# Version, help, usage errors and entry points
# ---------------------------------------------------------------------------


def test_version_and_help_exit_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert __version__ == "0.1.0"
    code, out, err = run_cli(["--version"])
    captured = capsys.readouterr()
    assert code == 0 and out == "" and err == ""
    assert captured.out.strip() == "tap21-verify 0.1.0"
    assert captured.err == ""

    code, out, err = run_cli(["--help"])
    captured = capsys.readouterr()
    assert code == 0 and out == "" and err == ""
    assert "usage: tap21-verify" in captured.out
    for command in ("check-vectors", "slots", "decode", "verify-file", "verify-site"):
        assert command in captured.out

    code, out, err = run_cli(["decode", "--help"])
    captured = capsys.readouterr()
    assert code == 0 and "usage: tap21-verify decode" in captured.out


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["nope"],
        ["decode"],
        ["decode", "--chain", "abc", "--capture", "x"],
        ["decode", "--chain", "56", "--capture", "x", "--policy", "bogus"],
        ["decode", "--chain", "56", "--capture", "x", "--unknown"],
        ["slots", "--chain", "56"],
        ["slots", "--chain", "56", "--container", DEFAULT_CONTAINER, "--path", "p", "--token-id", "-1"],
        ["verify-file", "--chain", "56"],
        ["verify-site", "--chain", "56"],
        ["check-vectors", "--bogus"],
    ],
)
def test_usage_errors_exit_one(argv: list[str]) -> None:
    code, out, err = run_cli(argv)
    assert code == 1
    assert out == ""
    assert "error:" in err


def test_entrypoint_raises_system_exit_with_main_code(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "main", lambda: 3)
    with pytest.raises(SystemExit) as excinfo:
        cli.entrypoint()
    assert excinfo.value.code == 3


def test_python_m_tap21_verify_subprocess(repo_root: Path) -> None:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo_root / "src")
    env["PYTHONIOENCODING"] = "utf-8"

    def run(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "tap21_verify", *args],
            capture_output=True,
            text=True,
            env=env,
            cwd=repo_root,
            check=False,
        )

    version = run("--version")
    assert version.returncode == 0
    assert version.stdout.strip() == "tap21-verify 0.1.0"
    assert version.stderr == ""

    no_args = run()
    assert no_args.returncode == 1
    assert "error:" in no_args.stderr

    missing = run("check-vectors", "no-such-vector-dir")
    assert missing.returncode == 1
    assert "cannot load vector file" in missing.stderr

    bad_chain = run(
        "slots", "--chain", "999", "--container", DEFAULT_CONTAINER, "--path", "index.html"
    )
    assert bad_chain.returncode == 1
    assert "unsupported chain id" in bad_chain.stderr


def test_offline_commands_do_not_construct_a_transport(
    monkeypatch: pytest.MonkeyPatch, vectors_dir: Path, file_case: dict[str, Any]
) -> None:
    def boom(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("offline command constructed a network transport")

    monkeypatch.setattr(cli, "StdlibTransport", boom)
    code, _, _ = run_cli(
        ["slots", "--chain", "56", "--container", DEFAULT_CONTAINER, "--path", "index.html", "--json"]
    )
    assert code == 0
    code, _, _ = run_cli(
        ["decode", "--chain", "56", "--capture", str(vectors_dir / "layouts-mainnet.json"), "--json"]
    )
    assert code == 0
    code, _, _ = run_cli(
        [
            "verify-file",
            "--chain",
            "56",
            "--capture",
            str(file_case["capture_path"]),
            "--path",
            "index.html",
            "--file",
            str(file_case["local_path"]),
            "--json",
        ]
    )
    assert code == 0


# ---------------------------------------------------------------------------
# slots
# ---------------------------------------------------------------------------


def test_slots_text_and_json(bsc_record: dict[str, Any]) -> None:
    inp = bsc_record["inputs"]
    expected_slots = compute_slots(
        56,
        inp["container"],
        inp["path"],
        token_id=inp["tokenId"],
        processor=inp["processor"],
        processor_number=inp["processorNumber"],
    ).to_dict()
    expected_json = {
        "schema": "slots-v1",
        "chainId": 56,
        "container": inp["container"].lower(),
        "path": inp["path"],
        "tokenId": inp["tokenId"],
        "processor": inp["processor"].lower(),
        "processorNumber": inp["processorNumber"],
        "slots": expected_slots,
    }
    base = [
        "slots",
        "--chain",
        "56",
        "--container",
        inp["container"],
        "--path",
        inp["path"],
        "--token-id",
        str(inp["tokenId"]),
        "--processor",
        inp["processor"],
        "--processor-number",
        str(inp["processorNumber"]),
    ]
    code, out, err = run_cli([*base, "--json"])
    assert code == 0 and err == ""
    assert out == dump_json(expected_json)
    assert json.loads(out) == expected_json
    for key in (
        "file",
        "sizeAndUpdatedAt",
        "sha256Hash",
        "contentType",
        "cpuCount",
        "cpuAt",
        "isCPU",
        "ownerOf",
    ):
        assert expected_slots[key] == bsc_record["slots"][key]

    code, out, err = run_cli(base)
    assert code == 0 and err == ""
    lines = out.splitlines()
    assert lines[0] == "chain 56 (BNB Smart Chain)"
    for name, value in expected_slots.items():
        assert f"{name:<16} {value}" in lines


def test_slots_minimal_and_uppercase_hex() -> None:
    upper = "0x" + DEFAULT_CONTAINER[2:].upper()
    code, out, err = run_cli(
        ["slots", "--chain", "56", "--container", upper, "--path", "index.html", "--json"]
    )
    assert code == 0 and err == ""
    doc = json.loads(out)
    assert doc["schema"] == "slots-v1"
    assert doc["container"] == DEFAULT_CONTAINER
    assert doc["slots"] == compute_slots(56, DEFAULT_CONTAINER, "index.html").to_dict()
    assert "tokenId" not in doc and "processor" not in doc and "processorNumber" not in doc

    code, out, err = run_cli(["slots", "--chain", "56", "--container", upper, "--path", "index.html"])
    assert code == 0 and err == ""
    assert out.startswith("chain 56 (BNB Smart Chain)\n")
    assert "cpuAt" not in out and "isCPU" not in out and "ownerOf" not in out
    slots = compute_slots(56, DEFAULT_CONTAINER, "index.html").to_dict()
    for name, value in slots.items():
        assert f"{name:<16} {value}\n" in out


def test_slots_rejects_bad_inputs() -> None:
    good = ["--container", DEFAULT_CONTAINER, "--path", "index.html"]
    cases = [
        (["--chain", "999", *good], "unsupported chain id"),
        (["--chain", "56", "--container", "nope", "--path", "index.html"], "hex"),
        (
            ["--chain", "56", "--container", DEFAULT_CONTAINER, "--path", "index.html", "--processor", "0x1234"],
            "20 bytes",
        ),
        (
            ["--chain", "56", "--container", DEFAULT_CONTAINER, "--path", "index.html", "--token-id", "abc"],
            "non-negative integer",
        ),
    ]
    for argv, fragment in cases:
        code, out, err = run_cli(["slots", *argv])
        assert code == 1
        assert out == ""
        assert "error:" in err and fragment in err


# ---------------------------------------------------------------------------
# decode
# ---------------------------------------------------------------------------


def test_decode_vector_records_json_text_and_policy(
    vectors_dir: Path, layouts_doc: dict[str, Any]
) -> None:
    capture = str(vectors_dir / "layouts-mainnet.json")
    for chain_id in (56, 8453):
        record = next(c for c in layouts_doc["chains"] if c["chainId"] == chain_id)
        code, out, err = run_cli(
            ["decode", "--chain", str(chain_id), "--capture", capture, "--json"]
        )
        assert code == 0 and err == ""
        report = json.loads(out)
        assert out == dump_json(report)
        assert report["summary"] == {
            "proven": 6,
            "proofUnavailable": 0,
            "proofMismatch": 0,
            "notCovered": 1,
        }
        assert report["notCovered"] == ["accountOf"]
        assert report["stateRootAdopted"] is True
        assert report["stateRootReason"] == "adopted"
        assert report["gates"] == record["gates"]
        assert report["decoded"] == record["decoded"]
        assert report["policy"] == "required"
        assert report["block"] == record["block"]

    code, out, err = run_cli(
        ["decode", "--chain", "56", "--capture", capture, "--policy", "opportunistic", "--json"]
    )
    assert code == 0 and err == ""
    assert json.loads(out)["policy"] == "opportunistic"

    code, out, err = run_cli(["decode", "--chain", "56", "--capture", capture])
    assert code == 0 and err == ""
    assert "state root: adopted" in out
    assert "block 124927736" in out
    assert "not covered by TAP-21 §8.1 (never proof-verified): accountOf" in out
    assert "summary: proven=6 proof-unavailable=0 proof-mismatch=0 not-covered=1  exit=0" in out


def test_format_report_text_uses_chain_registry_and_falls_back() -> None:
    report = evaluate_capture(build_capture(default_site()))
    for chain_id, name in ((56, "BNB Smart Chain"), (8453, "Base"), (196, "X Layer")):
        first = format_report_text({**report, "chainId": chain_id}).splitlines()[0]
        assert first.startswith(f"chain {chain_id} ({name})  policy ")
    assert format_report_text({**report, "chainId": 999}).splitlines()[0].startswith("chain 999 (999)  policy ")


def test_decode_exit_codes_and_errors(
    tmp_path: Path, vectors_dir: Path, bsc_record: dict[str, Any]
) -> None:
    bundle = str(vectors_dir / "layouts-mainnet.json")
    code, out, err = run_cli(["decode", "--chain", "196", "--capture", bundle, "--json"])
    assert code == 1 and out == ""
    assert "no chain record for chainId 196" in err

    code, out, err = run_cli(["decode", "--chain", "56", "--capture", str(tmp_path / "absent.json")])
    assert code == 1 and out == ""
    assert "cannot read capture" in err

    doc = capture_to_dict(capture_from_record(bsc_record, chain_id=56))
    mismatch = copy.deepcopy(doc)
    mismatch["reads"]["cpuCount"] = doc["reads"]["cpuCount"] + 1
    mismatch_path = tmp_path / "mismatch.json"
    mismatch_path.write_text(dump_json(mismatch), encoding="utf-8", newline="\n")
    code, out, err = run_cli(["decode", "--chain", "56", "--capture", str(mismatch_path), "--json"])
    assert code == 3 and err == ""
    report = json.loads(out)
    assert report["summary"] == {
        "proven": 5,
        "proofUnavailable": 0,
        "proofMismatch": 1,
        "notCovered": 0,
    }
    assert report["policy"] == "required"
    # opportunistic never hides a mismatch
    code, out, err = run_cli(
        ["decode", "--chain", "56", "--capture", str(mismatch_path), "--policy", "opportunistic", "--json"]
    )
    assert code == 3 and err == ""
    assert json.loads(out)["summary"]["proofMismatch"] == 1

    unavailable = copy.deepcopy(doc)
    unavailable["reads"].pop("beaconImplementation")
    unavailable_path = tmp_path / "unavailable.json"
    unavailable_path.write_text(dump_json(unavailable), encoding="utf-8", newline="\n")
    code, out, err = run_cli(
        ["decode", "--chain", "56", "--capture", str(unavailable_path), "--json"]
    )
    assert code == 2 and err == ""
    report = json.loads(out)
    assert report["summary"] == {
        "proven": 5,
        "proofUnavailable": 1,
        "proofMismatch": 0,
        "notCovered": 0,
    }
    beacon_entry = next(entry for entry in report["reads"] if entry["read"] == "beaconImplementation")
    assert beacon_entry["outcome"] == "proof-unavailable"
    assert beacon_entry["reason"] == "tap10-unavailable"
    assert beacon_entry["adopted"] is None
    assert beacon_entry["proven"] == bsc_record["reads"]["beaconImplementation"].lower()


# ---------------------------------------------------------------------------
# verify-file
# ---------------------------------------------------------------------------


def test_verify_file_success_json_and_text(file_case: dict[str, Any]) -> None:
    data = file_case["data"]
    digest = file_case["sha256"]
    code, out, err = run_cli(verify_file_argv(file_case["capture_path"], file_case["local_path"], "--json"))
    assert code == 0 and err == ""
    check = json.loads(out)
    assert out == dump_json(check)
    assert check == {
        "schema": "file-check-v1",
        "ok": True,
        "exitCode": 0,
        "reason": "length and sha256 match proven fileInfo",
        "path": "index.html",
        "localSize": len(data),
        "localSha256": digest,
        "provenSize": len(data),
        "provenSha256": digest,
        "chunkCount": 1,
    }
    code, text, err = run_cli(verify_file_argv(file_case["capture_path"], file_case["local_path"]))
    assert code == 0 and err == ""
    assert text == file_check_text(check)


def test_verify_file_length_and_sha_mismatch(file_case: dict[str, Any], tmp_path: Path) -> None:
    data = file_case["data"]
    digest = file_case["sha256"]
    longer = tmp_path / "longer.bin"
    longer.write_bytes(data + b"x")
    same = tmp_path / "same.bin"
    same.write_bytes(b"X" + data[1:])

    code, out, err = run_cli(verify_file_argv(file_case["capture_path"], longer, "--json"))
    assert code == 3 and err == ""
    check = json.loads(out)
    assert check["ok"] is False
    assert check["exitCode"] == 3
    assert check["reason"] == f"length mismatch: local {len(data) + 1} bytes, proven size {len(data)}"
    assert check["localSize"] == len(data) + 1
    assert check["localSha256"] == "0x" + hashlib.sha256(data + b"x").hexdigest()
    assert check["provenSize"] == len(data)
    assert check["provenSha256"] == digest
    assert check["chunkCount"] == 1
    code, text, err = run_cli(verify_file_argv(file_case["capture_path"], longer))
    assert code == 3 and err == ""
    assert text == file_check_text(check)

    code, out, err = run_cli(verify_file_argv(file_case["capture_path"], same, "--json"))
    assert code == 3 and err == ""
    check2 = json.loads(out)
    local_sha = "0x" + hashlib.sha256(b"X" + data[1:]).hexdigest()
    assert check2["reason"] == f"sha256 mismatch: local {local_sha}, proven {digest}"
    assert check2["localSize"] == len(data)
    assert check2["provenSize"] == len(data)
    code, text, err = run_cli(verify_file_argv(file_case["capture_path"], same))
    assert code == 3 and err == ""
    assert text == file_check_text(check2)


def test_verify_file_absent_file_is_exit_three(tmp_path: Path) -> None:
    parts = default_site(size=0, sha256="0x" + "00" * 32, chunk_count=0)
    capture_doc = capture_to_dict(build_capture(parts))
    capture_path = _write_capture(tmp_path / "absent-capture.json", capture_doc)
    local = tmp_path / "local.bin"
    local.write_bytes(b"unexpected")
    code, out, err = run_cli(verify_file_argv(capture_path, local, "--json"))
    assert code == 3 and err == ""
    check = json.loads(out)
    assert check["ok"] is False
    assert check["exitCode"] == 3
    assert check["reason"] == "file is absent (proven chunkCount is 0)"
    assert check["provenSize"] == 0
    assert check["provenSha256"] == "0x" + "00" * 32
    assert check["chunkCount"] == 0
    assert check["localSize"] == len(b"unexpected")


def test_verify_file_unproven_file_info_is_exit_two(file_case: dict[str, Any], tmp_path: Path) -> None:
    doc = copy.deepcopy(file_case["capture_doc"])
    del doc["reads"]["fileInfo"]
    capture_path = _write_capture(tmp_path / "no-file-info.json", doc)
    code, out, err = run_cli(verify_file_argv(capture_path, file_case["local_path"], "--json"))
    assert code == 2 and err == ""
    check = json.loads(out)
    assert check["ok"] is False
    assert check["exitCode"] == 2
    assert check["reason"] == "fileInfo is not proof-verified (tap10-unavailable)"
    assert check["provenSize"] is None
    assert check["provenSha256"] is None
    assert check["chunkCount"] is None
    assert check["localSize"] == len(file_case["data"])
    assert check["localSha256"] == file_case["sha256"]
    code, text, err = run_cli(verify_file_argv(capture_path, file_case["local_path"]))
    assert code == 2 and err == ""
    assert text == file_check_text(check)
    assert f"  length  local {len(file_case['data'])}  proven (unavailable)\n" in text


def test_verify_file_other_read_mismatch_and_unavailable(file_case: dict[str, Any], tmp_path: Path) -> None:
    data = file_case["data"]
    digest = file_case["sha256"]

    mismatch = copy.deepcopy(file_case["capture_doc"])
    mismatch["reads"]["cpuCount"] += 1
    mismatch_path = _write_capture(tmp_path / "cpu-count-mismatch.json", mismatch)
    code, out, err = run_cli(verify_file_argv(mismatch_path, file_case["local_path"], "--json"))
    assert code == 3 and err == ""
    check = json.loads(out)
    assert check["reason"] == "bytes match proven fileInfo, but another read is a proof-mismatch"
    assert check["exitCode"] == 3
    assert check["provenSize"] == len(data)
    assert check["provenSha256"] == digest
    assert check["chunkCount"] == 1
    code, text, err = run_cli(verify_file_argv(mismatch_path, file_case["local_path"]))
    assert code == 3 and err == ""
    assert text == file_check_text(check)

    unavailable = copy.deepcopy(file_case["capture_doc"])
    del unavailable["reads"]["beaconImplementation"]
    unavailable_path = _write_capture(tmp_path / "beacon-missing.json", unavailable)
    code, out, err = run_cli(verify_file_argv(unavailable_path, file_case["local_path"], "--json"))
    assert code == 2 and err == ""
    check2 = json.loads(out)
    assert check2["reason"] == "bytes match proven fileInfo, but another read is proof-unavailable"
    assert check2["exitCode"] == 2
    assert check2["provenSize"] == len(data)
    assert check2["provenSha256"] == digest
    assert check2["chunkCount"] == 1
    code, text, err = run_cli(verify_file_argv(unavailable_path, file_case["local_path"]))
    assert code == 2 and err == ""
    assert text == file_check_text(check2)


def test_verify_file_configuration_and_io_errors_exit_one(file_case: dict[str, Any], tmp_path: Path) -> None:
    capture = file_case["capture_path"]
    local = file_case["local_path"]
    base = ["verify-file", "--chain", "56", "--capture", str(capture), "--file", str(local)]

    code, out, err = run_cli([*base, "--path", "other.html"])
    assert code == 1 and out == ""
    assert err == "tap21-verify: error: capture is for path 'index.html', not 'other.html'\n"

    code, out, err = run_cli([*base, "--path", "index.html", "--file", str(tmp_path / "missing.bin")])
    assert code == 1 and out == ""
    assert err.startswith("tap21-verify: error: cannot read local file ")

    code, out, err = run_cli(
        ["verify-file", "--chain", "56", "--capture", str(tmp_path / "missing.json"), "--path", "index.html", "--file", str(local)]
    )
    assert code == 1 and out == ""
    assert "cannot read capture" in err

    code, out, err = run_cli(
        ["verify-file", "--chain", "8453", "--capture", str(capture), "--path", "index.html", "--file", str(local)]
    )
    assert code == 1 and out == ""
    assert "capture is for chainId 56, not 8453" in err


# ---------------------------------------------------------------------------
# verify-site
# ---------------------------------------------------------------------------


def test_verify_site_strict_happy_path_json_and_text(bsc_record: dict[str, Any]) -> None:
    base = site_args(bsc_record, "--rpc", f"a={A_URL}", "--rpc", f"b={B_URL}")
    transport = VectorTransport(bsc_record)
    code, out, err = run_cli([*base, "--json"], transport=transport, clock=FixedClock(0.0))
    assert code == 0 and err == ""
    report = json.loads(out)
    assert out == dump_json(report)
    assert report["schema"] == "report-v1"
    assert report["chainId"] == 56
    assert report["policy"] == "required"
    inp = bsc_record["inputs"]
    assert report["inputs"] == {
        "container": inp["container"].lower(),
        "path": inp["path"],
        "tokenId": inp["tokenId"],
        "processorNumber": inp["processorNumber"],
    }
    assert report["contracts"] == {k: v.lower() for k, v in bsc_record["contracts"].items()}
    assert report["block"] == bsc_record["block"]
    assert report["stateRootAdopted"] is True
    assert report["stateRootReason"] == "adopted"
    assert report["gates"] == bsc_record["gates"]
    assert report["decoded"] == bsc_record["decoded"]
    assert report["notCovered"] == []
    assert report["summary"] == {"proven": 6, "proofUnavailable": 0, "proofMismatch": 0, "notCovered": 0}
    assert [entry["read"] for entry in report["reads"]] == [
        "beaconImplementation",
        "cpuAt",
        "cpuCount",
        "fileInfo",
        "isCPU",
        "ownerOf",
    ]
    assert all(
        entry["outcome"] == "proven" and entry["proofVerified"] is True and entry["accepted"] is True
        for entry in report["reads"]
    )
    assert transport.count("eth_blockNumber") == 2
    assert transport.count("eth_getBlockByNumber") == 2
    assert transport.count("eth_call") == 12
    assert transport.count("eth_getProof") == 4
    assert transport.count() == 20

    text_transport = VectorTransport(bsc_record)
    code, text, err = run_cli(base, transport=text_transport, clock=FixedClock(0.0))
    assert code == 0 and err == ""
    lines = text.splitlines()
    assert lines[0] == "chain 56 (BNB Smart Chain)  policy required  state root: adopted"
    assert lines[-1] == "summary: proven=6 proof-unavailable=0 proof-mismatch=0 not-covered=0  exit=0"
    gate_line = next(line for line in lines if line.startswith("gates: "))
    for name in report["gates"]:
        assert f"{name}=hold" in gate_line


def test_verify_site_save_capture_replays_offline(
    bsc_record: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    saved = tmp_path / "capture.json"
    live_transport = VectorTransport(bsc_record)
    argv = [
        *site_args(bsc_record, "--rpc", f"a={A_URL}", "--rpc", f"b={B_URL}"),
        "--save-capture",
        str(saved),
        "--json",
    ]
    code, out, err = run_cli(argv, transport=live_transport, clock=FixedClock(0.0))
    assert code == 0 and err == ""
    live_report = json.loads(out)
    raw = saved.read_text(encoding="utf-8")
    doc = json.loads(raw)
    assert raw == dump_json(doc)
    assert doc["schema"] == "capture-v1"
    assert doc["chainId"] == 56
    expected_block = {
        "number": bsc_record["block"]["number"],
        "hash": bsc_record["block"]["hash"],
        "stateRoot": bsc_record["block"]["stateRoot"],
    }
    if "pinLag" in bsc_record["block"]:
        expected_block["pinLag"] = bsc_record["block"]["pinLag"]
    assert doc["block"] == expected_block
    assert doc["policy"] == "required"
    assert [a["address"] for a in doc["accounts"]] == [
        bsc_record["contracts"]["factory"].lower(),
        bsc_record["contracts"]["siteStore"].lower(),
        bsc_record["contracts"]["processor"].lower(),
        bsc_record["contracts"]["beacon"].lower(),
    ]
    assert [len(a["slots"]) for a in doc["accounts"]] == [4, 5, 2, 1]
    assert set(doc["reads"]) == {"beaconImplementation", "cpuAt", "cpuCount", "fileInfo", "isCPU", "ownerOf"}

    def no_transport(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("offline replay must not construct a transport")

    monkeypatch.setattr(cli, "StdlibTransport", no_transport)
    code, out, err = run_cli(["decode", "--chain", "56", "--capture", str(saved), "--json"])
    assert code == 0 and err == ""
    assert json.loads(out) == live_report


def test_verify_site_unadopted_save_capture_note(bsc_record: dict[str, Any], tmp_path: Path) -> None:
    target = tmp_path / "never.json"
    transport = VectorTransport(bsc_record, default_rpc_urls=(A_URL,))
    argv = [
        *site_args(bsc_record, "--rpc", f"solo={A_URL}"),
        "--save-capture",
        str(target),
        "--json",
    ]
    code, out, err = run_cli(argv, transport=transport, clock=FixedClock(0.0))
    assert code == 2
    assert err == (
        f"tap21-verify: note: no capture written to {target}: "
        "state root not adopted (TAP-21 §3.4)\n"
    )
    assert not target.exists()
    report = json.loads(out)
    assert report["stateRootAdopted"] is False
    assert report["stateRootReason"] == "single-operator"
    assert report["block"] == {
        "number": bsc_record["block"]["number"],
        "hash": None,
        "stateRoot": None,
        "pinLag": 2,
    }
    assert report["summary"] == {"proven": 0, "proofUnavailable": 6, "proofMismatch": 0, "notCovered": 0}
    assert report["decoded"] == {key: None for key in DECODED_KEYS}
    for entry in report["reads"]:
        assert entry["outcome"] == "proof-unavailable"
        assert entry["reason"] == "tap10-unavailable"
        assert entry["adopted"] is None and entry["proven"] is None
        assert entry["proofVerified"] is False and entry["accepted"] is False
    assert transport.count("eth_blockNumber") == 1
    assert transport.count("eth_getBlockByNumber") == 0
    assert transport.count("eth_call") == 3
    assert transport.count("eth_getProof") == 0
    assert transport.count() == 4


def test_verify_site_default_agreement_and_opportunistic_policy(bsc_record: dict[str, Any]) -> None:
    block = bsc_record["block"]["number"]

    def make_transport() -> VectorTransport:
        transport = VectorTransport(bsc_record, default_rpc_urls=(A_URL, B_URL, C_URL))
        transport.head_overrides = {A_URL: block + 3, B_URL: block + 2, C_URL: block + 1}
        transport.header_overrides[C_URL] = RpcError(-32000, "header unavailable")
        return transport

    base = site_args(
        bsc_record,
        "--rpc",
        f"a={A_URL}",
        "--rpc",
        f"b={B_URL}",
        "--rpc",
        f"c={C_URL}",
        "--agreement",
        "default",
    )
    beacon_value = bsc_record["reads"]["beaconImplementation"].lower()
    summary = {"proven": 5, "proofUnavailable": 1, "proofMismatch": 0, "notCovered": 0}

    transport = make_transport()
    code, out, err = run_cli([*base, "--policy", "required", "--json"], transport=transport, clock=FixedClock(0.0))
    assert code == 2 and err == ""
    report = json.loads(out)
    assert report["policy"] == "required"
    assert report["stateRootAdopted"] is True
    assert report["stateRootReason"] == "adopted"
    assert report["decoded"] == bsc_record["decoded"]
    assert report["summary"] == summary
    beacon = next(entry for entry in report["reads"] if entry["read"] == "beaconImplementation")
    assert beacon == {
        "read": "beaconImplementation",
        "outcome": "proof-unavailable",
        "proofVerified": False,
        "accepted": False,
        "adopted": None,
        "proven": beacon_value,
        "reason": "tap10-unavailable",
    }
    for entry in report["reads"]:
        if entry["read"] != "beaconImplementation":
            assert entry["outcome"] == "proven"
            assert entry["accepted"] is True
            assert entry["proofVerified"] is True
    assert transport.count() == 25

    transport_opp = make_transport()
    code, out, err = run_cli([*base, "--policy", "opportunistic", "--json"], transport=transport_opp, clock=FixedClock(0.0))
    assert code == 2 and err == ""
    report_opp = json.loads(out)
    assert report_opp["policy"] == "opportunistic"
    assert report_opp["summary"] == summary
    assert report_opp["decoded"] == bsc_record["decoded"]
    beacon_opp = next(entry for entry in report_opp["reads"] if entry["read"] == "beaconImplementation")
    assert beacon_opp["outcome"] == "proof-unavailable"
    assert beacon_opp["reason"] == "tap10-unavailable"
    assert beacon_opp["adopted"] is None
    assert beacon_opp["proven"] == beacon_value
    assert beacon_opp["proofVerified"] is False
    assert beacon_opp["accepted"] is True
    for entry in report_opp["reads"]:
        if entry["read"] != "beaconImplementation":
            assert entry["accepted"] is True


def test_verify_site_mismatch_exit_three(bsc_record: dict[str, Any]) -> None:
    actual_count = bsc_record["decoded"]["cpuCount"]
    transport = VectorTransport(bsc_record)
    transport.call_overrides[cpu_count_call()] = abi_word(actual_count + 1)
    base = site_args(bsc_record, "--rpc", f"a={A_URL}", "--rpc", f"b={B_URL}")
    code, out, err = run_cli([*base, "--json"], transport=transport, clock=FixedClock(0.0))
    assert code == 3 and err == ""
    report = json.loads(out)
    assert report["summary"] == {"proven": 5, "proofUnavailable": 0, "proofMismatch": 1, "notCovered": 0}
    assert report["decoded"]["cpuCount"] == actual_count
    entry = next(entry for entry in report["reads"] if entry["read"] == "cpuCount")
    assert entry == {
        "read": "cpuCount",
        "outcome": "proof-mismatch",
        "proofVerified": False,
        "accepted": False,
        "adopted": actual_count + 1,
        "proven": actual_count,
        "reason": "value-differs",
    }
    code, text, err = run_cli(base, transport=transport, clock=FixedClock(0.0))
    assert code == 3 and err == ""
    assert text.splitlines()[-1] == (
        "summary: proven=5 proof-unavailable=0 proof-mismatch=1 not-covered=0  exit=3"
    )


def test_verify_site_proof_rpc_and_config_plumbing(bsc_record: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    fake_report = {"summary": {"proven": 0, "proofUnavailable": 0, "proofMismatch": 0, "notCovered": 0}}
    captured: dict[str, Any] = {}

    def fake_run_session(config: Any, transport: Any, clock: Any) -> Any:
        captured["config"] = config
        captured["transport"] = transport
        captured["clock"] = clock
        return SimpleNamespace(report=fake_report, capture=None)

    monkeypatch.setattr(cli, "run_session", fake_run_session)
    argv = [
        *site_args(
            bsc_record,
            "--rpc",
            f"a={A_URL}",
            "--rpc",
            "a=http://a2.rpc",
            "--rpc",
            f"b={B_URL}",
            "--proof-rpc",
            "http://p1.rpc",
            "--proof-rpc",
            "http://p2.rpc",
            "--proof-rpc",
            "http://p1.rpc",
            "--policy",
            "opportunistic",
            "--agreement",
            "default",
            "--json",
        )
    ]
    sentinel_transport = object()
    sentinel_clock = FixedClock(7.0)
    code, out, err = run_cli(argv, transport=sentinel_transport, clock=sentinel_clock)
    assert code == 0 and err == ""
    assert out == dump_json(fake_report)
    config = captured["config"]
    assert isinstance(config, SessionConfig)
    inp = bsc_record["inputs"]
    assert config.chain_id == 56
    assert config.inputs == Inputs.create(inp["container"], inp["path"], inp["tokenId"], inp["processorNumber"])
    assert config.endpoints == (
        Endpoint("a", A_URL, 0),
        Endpoint("a", "http://a2.rpc", 1),
        Endpoint("b", B_URL, 0),
    )
    assert config.proof_urls == ("http://p1.rpc", "http://p2.rpc")
    assert config.policy == "opportunistic"
    assert config.agreement == "default"
    assert config.grace_seconds == GRACE_SECONDS
    assert captured["transport"] is sentinel_transport
    assert captured["clock"] is sentinel_clock


def test_verify_site_uses_stdlib_transport_when_none_injected(
    bsc_record: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    transport = VectorTransport(bsc_record)
    created: list[VectorTransport] = []

    def factory() -> VectorTransport:
        created.append(transport)
        return transport

    monkeypatch.setattr(cli, "StdlibTransport", factory)
    code, out, err = run_cli(site_args(bsc_record, "--rpc", f"a={A_URL}", "--rpc", f"b={B_URL}", "--json"))
    assert code == 0 and err == ""
    assert created == [transport]
    assert json.loads(out)["summary"] == {
        "proven": 6,
        "proofUnavailable": 0,
        "proofMismatch": 0,
        "notCovered": 0,
    }
    assert transport.count() == 20


@pytest.mark.parametrize(
    ("extra", "fragment"),
    [
        ([], "required"),
        (["--rpc", "nope"], "NAME=URL"),
        (["--rpc", "=http://a.rpc"], "empty operator name"),
        (["--rpc", "a=ftp://a.rpc"], "http(s)"),
        (["--rpc", f"a={A_URL}", "--rpc", f"b={A_URL}"], "already configured"),
        (["--rpc", f"a={A_URL}", "--proof-rpc", "ftp://p.rpc"], "http(s)"),
        (["--rpc", f"a={A_URL}", "--container", "not-an-address"], "container must be a 0x-prefixed 20-byte hex address"),
        (["--rpc", f"a={A_URL}", "--chain", "999"], "unsupported chain id"),
        (["--rpc", f"a={A_URL}", "--token-id", "-1"], "non-negative integer"),
        (["--rpc", f"a={A_URL}", "--processor-number", "abc"], "non-negative integer"),
        (["--rpc", f"a={A_URL}", "--policy", "bogus"], "invalid choice"),
        (["--rpc", f"a={A_URL}", "--agreement", "bogus"], "invalid choice"),
        (["--rpc", f"a={A_URL}", "--save-capture"], "expected one argument"),
    ],
)
def test_verify_site_bad_arguments_exit_one_without_network(
    bsc_record: dict[str, Any], extra: list[str], fragment: str
) -> None:
    transport = VectorTransport(bsc_record)
    base = [
        "verify-site",
        "--chain",
        "56",
        "--container",
        DEFAULT_CONTAINER,
        "--path",
        "index.html",
        "--token-id",
        "4246",
        "--processor-number",
        "0",
    ]
    code, out, err = run_cli([*base, *extra], transport=transport, clock=FixedClock(0.0))
    assert code == 1
    assert out == ""
    assert "error:" in err
    assert fragment in err
    assert transport.calls == []


def test_verify_site_save_capture_write_failure_exit_one(bsc_record: dict[str, Any], tmp_path: Path) -> None:
    target = tmp_path / "missing-dir" / "capture.json"
    transport = VectorTransport(bsc_record)
    argv = [
        *site_args(bsc_record, "--rpc", f"a={A_URL}", "--rpc", f"b={B_URL}"),
        "--save-capture",
        str(target),
        "--json",
    ]
    code, out, err = run_cli(argv, transport=transport, clock=FixedClock(0.0))
    assert code == 1
    assert out == ""
    assert err.startswith(f"tap21-verify: error: cannot write capture {target}: ")


# ---------------------------------------------------------------------------
# check-vectors
# ---------------------------------------------------------------------------


def _synthetic_vector_report(*, failing: bool = False) -> VectorReport:
    rows = (
        RowResult("row A", 2, 0),
        RowResult("row B", 1, 1 if failing else 0),
    )
    cases: list[CaseResult] = [
        CaseResult("row A", "case 1", True),
        CaseResult("row A", "case 2", True),
        CaseResult("row B", "case 3", True),
    ]
    cases.append(
        CaseResult("row B", "case 4", not failing, None if not failing else "got reject, expected accept")
    )
    return VectorReport(directory="/fake/vectors", rows=rows, cases=tuple(cases))


def test_check_vectors_success_json_and_text(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    report = _synthetic_vector_report()
    seen: list[str | None] = []

    def fake_run_vectors(directory: str | Path | None = None) -> VectorReport:
        seen.append(None if directory is None else str(directory))
        return report

    monkeypatch.setattr(cli, "run_vectors", fake_run_vectors)
    code, out, err = run_cli(["check-vectors", "--json"])
    assert code == 0 and err == ""
    assert seen == [None]
    assert out == dump_json(report.to_dict())
    assert json.loads(out) == {
        "directory": "/fake/vectors",
        "ok": True,
        "summary": {"passed": 3, "failed": 0, "checks": 3},
        "rows": [
            {"name": "row A", "passed": 2, "failed": 0},
            {"name": "row B", "passed": 1, "failed": 0},
        ],
        "cases": [
            {"group": "row A", "name": "case 1", "passed": True},
            {"group": "row A", "name": "case 2", "passed": True},
            {"group": "row B", "name": "case 3", "passed": True},
            {"group": "row B", "name": "case 4", "passed": True},
        ],
    }
    explicit = tmp_path / "vectors"
    code, out, err = run_cli(["check-vectors", str(explicit)])
    assert code == 0 and err == ""
    assert seen == [None, str(explicit)]
    assert out == format_vector_report(report) + "\n"
    assert "3 pass" in out and "0 fail" in out
    assert "FAILURES:" not in out


def test_check_vectors_failure_json_and_text(monkeypatch: pytest.MonkeyPatch) -> None:
    report = _synthetic_vector_report(failing=True)
    monkeypatch.setattr(cli, "run_vectors", lambda directory=None: report)
    code, out, err = run_cli(["check-vectors", "--json"])
    assert code == 1 and err == ""
    doc = json.loads(out)
    assert doc["ok"] is False
    assert doc["summary"] == {"passed": 3, "failed": 1, "checks": 4}
    assert doc["rows"] == [
        {"name": "row A", "passed": 2, "failed": 0},
        {"name": "row B", "passed": 1, "failed": 1},
    ]
    assert doc["cases"][-1] == {
        "group": "row B",
        "name": "case 4",
        "passed": False,
        "detail": "got reject, expected accept",
    }
    assert all("detail" not in case for case in doc["cases"][:-1])
    code, out, err = run_cli(["check-vectors"])
    assert code == 1 and err == ""
    assert out == format_vector_report(report) + "\n"
    assert "FAILURES:" in out
    assert "  - row B: case 4 (got reject, expected accept)" in out


def test_case_and_row_to_dict_omit_absent_detail() -> None:
    case = CaseResult("g", "n", False)
    assert case.to_dict() == {"group": "g", "name": "n", "passed": False}
    row = RowResult("r", 0, 1)
    assert row.to_dict() == {"name": "r", "passed": 0, "failed": 1}


def test_check_vectors_real_missing_or_corrupt_vector_files(tmp_path: Path) -> None:
    missing = tmp_path / "missing-vectors"
    code, out, err = run_cli(["check-vectors", str(missing)])
    assert code == 1 and out == ""
    assert err.startswith("tap21-verify: error: cannot load vector file ")
    assert "negative.json" in err

    corrupt = tmp_path / "corrupt-vectors"
    corrupt.mkdir()
    (corrupt / "negative.json").write_text("{not json", encoding="utf-8")
    code, out, err = run_cli(["check-vectors", str(corrupt), "--json"])
    assert code == 1 and out == ""
    assert "cannot load vector file" in err
    assert "negative.json" in err


def test_check_vectors_tampered_layout_proof_reports_failures(tmp_path: Path) -> None:
    """A tampered account proof is a failed check in the report, not a crash."""
    source = Path(__file__).resolve().parents[1] / "vectors" / "tap-21"
    for name in ("negative.json", "trie.json", "mainnet-bsc-11.1013.json", "layouts-mainnet.json"):
        (tmp_path / name).write_bytes((source / name).read_bytes())
    path = tmp_path / "layouts-mainnet.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    chain = doc["chains"][0]
    proof = chain["accounts"][0]["answer"]["accountProof"]
    proof[0] = proof[0][:-1] + format(int(proof[0][-1], 16) ^ 0xF, "x")
    path.write_text(json.dumps(doc), encoding="utf-8", newline="\n")

    code, out, err = run_cli(["check-vectors", str(tmp_path), "--json"])

    assert code == 1 and err == ""
    report = json.loads(out)
    assert report["ok"] is False
    assert report["summary"] == {"passed": 424, "failed": 4, "checks": 428}
    assert [row["passed"] + row["failed"] for row in report["rows"]] == [17, 23, 15, 3, 53, 5, 252, 5, 11, 44]
    failures = [case for case in report["cases"] if not case["passed"]]
    assert len(failures) == 4
    names = {case["name"] for case in failures}
    assert f"{chain['name']} account {chain['accounts'][0]['address']}" in names
    assert f"{chain['name']} gate factoryImplementation" in names
    assert f"{chain['name']} decoded values" in names
    assert f"{chain['name']} reads equal decoded" in names
    assert all("detail" in case for case in failures)
