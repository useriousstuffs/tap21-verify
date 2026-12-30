"""Run the pinned official TAP-21 test vectors against the package APIs.

Ported from the frozen Day-1 runner (``poc/run_vectors.py``): 10 rows, 428
checks, no network, no third-party packages.  Row names and counts match the
published Day-1 output exactly.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .chains import get_chain
from .decode import DECODED_KEYS, loads_strict
from .errors import CaptureError, ConfigurationError, LayoutUnavailable, Reject
from .gates import evaluate_gates
from .hex import to_hex
from .layouts import (
    CPU_COUNT_SLOT,
    cpu_at_slot,
    decode_file_info_from_mapping,
    file_record_slot,
    files_mapping_slot,
    is_cpu_slot,
    owner_of_slot,
    site_record_slot,
    slot_hex,
)
from .proof import AccountProof, verify_account
from .rlp import decode_rlp
from .trie import walk_proof
from .words import address_word_hex


@dataclass(frozen=True)
class CaseResult:
    """One vector check."""

    group: str
    name: str
    passed: bool
    detail: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"group": self.group, "name": self.name, "passed": self.passed}
        if self.detail is not None:
            out["detail"] = self.detail
        return out


@dataclass(frozen=True)
class RowResult:
    """One row of the Day-1 summary table."""

    name: str
    passed: int
    failed: int

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "passed": self.passed, "failed": self.failed}


@dataclass(frozen=True)
class VectorReport:
    """Full result of a vector run."""

    directory: str
    rows: tuple[RowResult, ...]
    cases: tuple[CaseResult, ...]

    @property
    def total_passed(self) -> int:
        return sum(row.passed for row in self.rows)

    @property
    def total_failed(self) -> int:
        return sum(row.failed for row in self.rows)

    @property
    def ok(self) -> bool:
        return self.total_failed == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "directory": self.directory,
            "ok": self.ok,
            "summary": {
                "passed": self.total_passed,
                "failed": self.total_failed,
                "checks": self.total_passed + self.total_failed,
            },
            "rows": [row.to_dict() for row in self.rows],
            "cases": [case.to_dict() for case in self.cases],
        }


#: Expected reference constants by chainId (default = Base / X Layer family).
_REFERENCE = {
    "56": (
        "0xa68ccf4931d98ad0a4be15ee40542edc0dec6422",
        "0x1d279d138a4d803378a7d4557c056f1bed53c261",
        "0xd8c4b0216e0aadd615fbd134465b6af060a11769edc7c844d8f14d1b8a783992",
        "0xf8d6d8eb894d6971c8976ad8b4971cbefe028156",
        "0x964014cd563c5bc62e1f8a3b2995969d6385f25da1e4efa353a01a62e0b75cca",
        "0x8e1d125def6d3826c278299273a0760d47626068",
    ),
    "default": (
        "0x74956236ab64ed143933040b4137e8a352e4d17b",
        "0xa85c4143d1d4a77f54b8e4ecc9e6d1418afea45f",
        "0x57aa306fd0be97087da3534e03398f5ff4efd533b5be4e45a405ce86fa6717d5",
        "0xf70d1ed4f62cf3780157b0b421b7e2f45bd0991c",
        "0xc7cc9854e1465f48d6d8d6d220c04efa6509939832930be4b04ee7fe86575362",
        "0x977f217887e085d298cb3819cdad5a0ee35f29b2",
    ),
}

ROW_NAMES: tuple[str, ...] = (
    "negative: RLP (section 4)",
    "negative: trie (section 5)",
    "negative: account (section 6)",
    "negative: address words (7.1)",
    "trie.json: plain+secure proofs (section 5)",
    "mainnet: 5 account proofs (section 6)",
    "mainnet: 252 single-byte mutations rejected",
    "mainnet: wrong state root rejects all",
    "mainnet: layoutCheck slots + decoded reads (7.3-7.5, 8.1)",
    "layouts-mainnet: slots, 8 proofs, 10 gates, decoded",
)

#: Expected check count per row: the published Day-1 suite has 428 checks.
EXPECTED_ROW_COUNTS: tuple[int, ...] = (17, 23, 15, 3, 53, 5, 252, 5, 11, 44)


def default_vectors_dir() -> Path:
    """Locate the pinned vectors: packaged copy first, then the repository checkout."""
    packaged = Path(__file__).resolve().parent / "_vectors"
    if (packaged / "negative.json").is_file():
        return packaged
    repo = Path(__file__).resolve().parents[2] / "vectors" / "tap-21"
    if (repo / "negative.json").is_file():
        return repo
    return packaged


def _load(vdir: Path, filename: str) -> Any:
    path = vdir / filename
    try:
        return loads_strict(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, CaptureError) as exc:
        raise ConfigurationError(f"cannot load vector file {path}: {exc}") from exc


def _expect_top_level(data: Any, keys: tuple[str, ...], path: Path) -> dict[str, Any]:
    """Guard the top-level shape of a vector file (malformed input is a configuration error)."""
    if not isinstance(data, dict) or not all(key in data for key in keys):
        found = sorted(data) if isinstance(data, dict) else data
        raise ConfigurationError(f"malformed vector file {path}: expected top-level keys {list(keys)}, found {found}")
    return data


def _require_row_counts(counts: tuple[int, ...], directory: Path) -> None:
    """Require the published 428-check row shape (detects truncated or extended vector files)."""
    if counts == EXPECTED_ROW_COUNTS:
        return
    diffs = [
        f"{name!r}: expected {want}, found {got}"
        for name, want, got in zip(ROW_NAMES, EXPECTED_ROW_COUNTS, counts, strict=False)
        if want != got
    ]
    if len(counts) != len(EXPECTED_ROW_COUNTS):
        diffs.append(f"expected {len(EXPECTED_ROW_COUNTS)} rows, found {len(counts)}")
    raise ConfigurationError(f"unexpected vector case counts in {directory}: " + "; ".join(diffs))


def _vector_row_counts(
    neg: dict[str, Any],
    trie: dict[str, Any],
    main: dict[str, Any],
    lay: dict[str, Any],
    directory: Path,
) -> tuple[int, ...]:
    """Count checks implied by the loaded vectors before running any of them."""
    try:
        return (
            len(neg["rlp"]["cases"]),
            len(neg["trie"]["cases"]),
            len(neg["account"]["cases"]),
            len(neg["addressWord"]["cases"]),
            sum(len(case["proofs"]) for case in trie["cases"]),
            len(main["accounts"]),
            len(main["mutations"]),
            len(main["accounts"]),
            11,
            sum(11 + len(chain["accounts"]) + 5 + 2 for chain in lay["chains"]),
        )
    except (KeyError, TypeError) as exc:
        raise ConfigurationError(f"malformed vector file in {directory}: {exc}") from exc


def _safe_address_hex(values: dict[int, int], slot: int) -> str | None:
    """Address-word at *slot* from proven values, or ``None`` if absent or malformed."""
    try:
        return address_word_hex(values.get(slot))
    except Reject:
        return None


def _account_matches(proof: AccountProof, expect: dict[str, Any]) -> bool:
    if proof.exists != expect["exists"]:
        return False
    if to_hex(proof.storage_root) != expect["storageRoot"].lower():
        return False
    if to_hex(proof.code_hash) != expect["codeHash"].lower():
        return False
    if "nonce" in expect and proof.nonce != int(expect["nonce"], 16):
        return False
    if "balance" in expect and proof.balance != int(expect["balance"], 16):
        return False
    want = {int(k, 16): int(v, 16) for k, v in expect["values"].items()}
    return proof.values == want


def _apply_mutation(main: dict[str, Any], mutation: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of one mainnet account answer with a single proof byte flipped."""
    answer: dict[str, Any] = json.loads(json.dumps(main["accounts"][mutation["account"]]["answer"]))
    if mutation["list"] == "accountProof":
        nodes = answer["accountProof"]
    else:
        nodes = answer["storageProof"][int(mutation["list"].split(".")[1])]["proof"]
    raw = bytearray(bytes.fromhex(nodes[mutation["node"]][2:]))
    raw[mutation["byte"]] ^= mutation["xor"]
    nodes[mutation["node"]] = "0x" + raw.hex()
    return answer


def run_vectors(vdir: str | Path | None = None) -> VectorReport:
    """Run all 428 checks over *vdir* (default: packaged vectors, then repo vectors)."""
    directory = default_vectors_dir() if vdir is None else Path(vdir)
    neg = _load(directory, "negative.json")
    _expect_top_level(neg, ("rlp", "trie", "account", "addressWord"), directory / "negative.json")
    trie = _load(directory, "trie.json")
    _expect_top_level(trie, ("cases",), directory / "trie.json")
    main = _load(directory, "mainnet-bsc-11.1013.json")
    _expect_top_level(main, ("block", "accounts", "mutations", "wrongRoot", "layoutCheck", "reads"), directory / "mainnet-bsc-11.1013.json")
    lay = _load(directory, "layouts-mainnet.json")
    _expect_top_level(lay, ("chains",), directory / "layouts-mainnet.json")
    _require_row_counts(_vector_row_counts(neg, trie, main, lay, directory), directory)

    cases: list[CaseResult] = []
    rows: list[RowResult] = []

    def finish_row(group: str) -> None:
        mine = [c for c in cases if c.group == group]
        rows.append(RowResult(name=group, passed=sum(1 for c in mine if c.passed), failed=sum(1 for c in mine if not c.passed)))

    # 1. negative.json: RLP
    group = ROW_NAMES[0]
    for c in neg["rlp"]["cases"]:
        try:
            decode_rlp(c["input"])
            rlp_got = "accept"
        except Reject:
            rlp_got = "reject"
        ok = rlp_got == c["expect"]
        cases.append(CaseResult(group, c["name"], ok, None if ok else f"got {rlp_got}, expected {c['expect']}"))
    finish_row(group)

    # 2. negative.json: trie
    group = ROW_NAMES[1]
    for c in neg["trie"]["cases"]:
        trie_got: str | None
        try:
            result = walk_proof(c["root"], c["key"], c["proof"], c["secure"])
            trie_got = None if result is None else to_hex(result)
        except Reject:
            trie_got = "reject"
        exp = c["expect"]
        if trie_got is None or trie_got == "reject":
            ok = trie_got == exp
        else:
            ok = isinstance(exp, str) and trie_got == exp.lower()
        cases.append(CaseResult(group, c["name"], ok, None if ok else f"got {trie_got!r}, expected {exp!r}"))
    finish_row(group)

    # 3. negative.json: account
    group = ROW_NAMES[2]
    for c in neg["account"]["cases"]:
        try:
            res = verify_account(c["stateRoot"], c["address"], [int(s, 16) for s in c["slots"]], c["answer"])
            ok = c["expect"] != "reject" and _account_matches(res, c["expect"])
        except Reject:
            ok = c["expect"] == "reject"
        cases.append(CaseResult(group, c["name"], ok, None if ok else "result does not match expect"))
    finish_row(group)

    # 4. negative.json: address words
    group = ROW_NAMES[3]
    for c in neg["addressWord"]["cases"]:
        got_word = address_word_hex(c["word"])
        exp_word = None if c["expect"] is None else c["expect"].lower()
        ok = got_word == exp_word
        cases.append(CaseResult(group, str(c["word"]), ok, None if ok else f"got {got_word!r}, expected {exp_word!r}"))
    finish_row(group)

    # 5. trie.json: all proofs
    group = ROW_NAMES[4]
    for case in trie["cases"]:
        for p in case["proofs"]:
            names = f"{case['name']} {p['key']}"
            proof_got: str | None
            try:
                result = walk_proof(case["root"], p["path"], p["proof"], case["secure"])
                proof_got = None if result is None else to_hex(result)
            except Reject:
                proof_got = "reject"
            exp = None if p["value"] is None else p["value"].lower()
            ok = proof_got == exp
            cases.append(CaseResult(group, names, ok, None if ok else f"got {proof_got!r}, expected {exp!r}"))
    finish_row(group)

    # 6-8. mainnet-bsc-11.1013.json: accounts, mutations, wrong root
    root = main["block"]["stateRoot"]
    proofs: list[AccountProof | None] = []
    group = ROW_NAMES[5]
    for a in main["accounts"]:
        name = a["address"]
        try:
            res = verify_account(root, a["address"], [int(s, 16) for s in a["slots"]], a["answer"])
            proofs.append(res)
            ok = _account_matches(res, a["expect"])
            detail = None if ok else "expect mismatch"
        except Reject as exc:
            proofs.append(None)
            ok, detail = False, f"unexpected reject: {exc}"
        cases.append(CaseResult(group, name, ok, detail))
    finish_row(group)

    def verify_index(i: int, answer: Any, state_root: str = root) -> AccountProof:
        account = main["accounts"][i]
        return verify_account(state_root, account["address"], [int(s, 16) for s in account["slots"]], answer)

    group = ROW_NAMES[6]
    for idx, mutation in enumerate(main["mutations"]):
        name = f"mutation {idx}: account={mutation['account']} {mutation['list']} node={mutation['node']} byte={mutation['byte']}"
        answer = _apply_mutation(main, mutation)
        try:
            verify_index(mutation["account"], answer)
            ok, detail = False, "mutation accepted"
        except Reject:
            ok, detail = True, None
        cases.append(CaseResult(group, name, ok, detail))
    finish_row(group)

    group = ROW_NAMES[7]
    wrong_root = main["wrongRoot"]["stateRoot"]
    for i, account in enumerate(main["accounts"]):
        name = f"wrong root rejects account {i} ({account['address']})"
        try:
            verify_index(i, account["answer"], wrong_root)
            ok, detail = False, "wrong root accepted"
        except Reject:
            ok, detail = True, None
        cases.append(CaseResult(group, name, ok, detail))
    finish_row(group)

    # 9. mainnet layoutCheck: slot math and reads decoded from proven words
    group = ROW_NAMES[8]
    lc, reads = main["layoutCheck"], main["reads"]
    by_addr: dict[str, dict[int, int]] = {}
    for account, proof in zip(main["accounts"], proofs, strict=True):
        if proof is not None:
            by_addr.setdefault(account["address"].lower(), {}).update(proof.values)
    s = site_record_slot(lc["container"])
    f = file_record_slot(lc["container"], lc["path"])
    proc_addr = reads["cpuAt"].lower()
    want_slots: dict[str, tuple[str, Any]] = {
        "fileInfo.size": (slot_hex((f + 1) % (1 << 256)), lc["fileInfo"]["size"]),
        "fileInfo.sha256Hash": (slot_hex((f + 2) % (1 << 256)), lc["fileInfo"]["sha256Hash"]),
        "ownerOf": (slot_hex(owner_of_slot(int(lc["tokenId"]))), lc["ownerOf"]),
        "cpuAt.length": (hex(CPU_COUNT_SLOT), lc["cpuAt"]["length"]),
        "cpuAt.element": (slot_hex(cpu_at_slot(int(lc["processor"]))), lc["cpuAt"]["element"]),
        "isCPU": (slot_hex(is_cpu_slot(proc_addr)), lc["isCPU"]),
    }
    for key, (got, exp) in want_slots.items():
        ok = isinstance(exp, str) and got == exp.lower()
        cases.append(CaseResult(group, f"slot {key}", ok, None if ok else f"got {got}, expected {exp}"))

    def add_case(name: str, ok: bool, detail: str | None = None) -> None:
        cases.append(CaseResult(group, name, ok, None if ok else detail))

    processor_vals = by_addr.get(proc_addr, {})
    factory_vals = by_addr.get(main["accounts"][0]["address"].lower(), {})
    site_vals = next((p.values for p in proofs if p is not None and (f + 1) % (1 << 256) in p.values), {})
    size_word = site_vals.get((f + 1) % (1 << 256))
    add_case("reads.size", size_word is not None and size_word % (1 << 32) == reads["size"])
    hash_word = site_vals.get((f + 2) % (1 << 256))
    add_case("reads.sha256Hash", hash_word is not None and to_hex(hash_word.to_bytes(32, "big")) == reads["sha256Hash"].lower())
    owner_hex = _safe_address_hex(processor_vals, owner_of_slot(int(lc["tokenId"])))
    add_case("reads.ownerOf", owner_hex is not None and owner_hex == reads["ownerOf"].lower(), f"got {owner_hex!r}")
    cpu_at_hex = _safe_address_hex(factory_vals, cpu_at_slot(int(lc["processor"])))
    add_case("reads.cpuAt", cpu_at_hex is not None and cpu_at_hex == reads["cpuAt"].lower(), f"got {cpu_at_hex!r}")
    is_cpu_word = factory_vals.get(is_cpu_slot(proc_addr))
    add_case(
        "reads.isCPU",
        is_cpu_word is not None and (is_cpu_word == 1) == reads["isCPU"],
        f"got {is_cpu_word!r}",
    )
    finish_row(group)

    # 10. layouts-mainnet.json: both chains
    group = ROW_NAMES[9]
    for ch in lay["chains"]:
        cid = str(ch["chainId"])
        fimpl, simpl, pcode, beacon_addr, bcode, bimpl = _REFERENCE.get(cid, _REFERENCE["default"])
        inp, sm, con = ch["inputs"], ch["slots"], ch["contracts"]
        chain_name = ch["name"]
        s = site_record_slot(inp["container"])
        f = file_record_slot(inp["container"], inp["path"])
        slots_want = {
            "site": slot_hex(s),
            "files": slot_hex(files_mapping_slot(inp["container"])),
            "file": slot_hex(f),
            "chunkCount": slot_hex(f),
            "sizeAndUpdatedAt": slot_hex((f + 1) % (1 << 256)),
            "sha256Hash": slot_hex((f + 2) % (1 << 256)),
            "contentType": slot_hex((f + 3) % (1 << 256)),
            "cpuCount": slot_hex(CPU_COUNT_SLOT),
            "cpuAt": slot_hex(cpu_at_slot(inp["processorNumber"])),
            "isCPU": slot_hex(is_cpu_slot(inp["processor"])),
            "ownerOf": slot_hex(owner_of_slot(inp["tokenId"])),
        }
        for key, want in slots_want.items():
            ok = sm[key] == want
            cases.append(CaseResult(group, f"{chain_name} slot {key}", ok, None if ok else f"{want} != {sm[key]}"))

        proofs_by: dict[str, AccountProof | None] = {}
        for a in ch["accounts"]:
            name = f"{chain_name} account {a['address']}"
            try:
                proof = verify_account(ch["block"]["stateRoot"], a["address"], [int(x, 16) for x in a["slots"]], a["answer"])
                proofs_by[a["address"].lower()] = proof
                ok = _account_matches(proof, a["expect"])
                detail = None if ok else "expect mismatch"
            except Reject as exc:
                proofs_by[a["address"].lower()] = None
                ok, detail = False, str(exc)
            cases.append(CaseResult(group, name, ok, detail))

        fac = proofs_by.get(con["factory"].lower())
        site = proofs_by.get(con["siteStore"].lower())
        proc = proofs_by.get(con["processor"].lower())
        bcn = proofs_by.get(con["beacon"].lower())

        got_gates = evaluate_gates(
            get_chain(int(ch["chainId"])), factory=fac, site_store=site, processor=proc, beacon=bcn
        ).to_dict()
        bcn_code = None if bcn is None else to_hex(bcn.code_hash)
        req = {
            "factoryImplementation": fimpl,
            "siteStoreImplementation": simpl,
            "processorCodeHash": pcode,
            "processorBeacon": beacon_addr,
            "beaconImplementation": bimpl,
        }
        for key, required in req.items():
            g = ch["gates"][key]
            ok = (
                g.get("required") == required
                and g.get("holds") is True
                and got_gates[key] == g
                and bcn_code == bcode
            )
            detail = None if ok else f"computed={got_gates[key]} vector={g} required={required}"
            cases.append(CaseResult(group, f"{chain_name} gate {key}", ok, detail))

        ordered: dict[str, Any] | None = None
        decode_error = "cannot decode proven values"
        missing_roles = [
            role
            for role, proof in (("factory", fac), ("siteStore", site), ("processor", proc), ("beacon", bcn))
            if proof is None
        ]
        if missing_roles:
            decode_error = "required proof unavailable: " + ", ".join(missing_roles)
        else:
            assert fac is not None and site is not None and proc is not None and bcn is not None
            try:
                fi = decode_file_info_from_mapping(site.values, f)
                decoded_want = {
                    "cpuCount": fac.values[CPU_COUNT_SLOT],
                    "cpuAt": address_word_hex(fac.values[int(sm["cpuAt"], 16)]),
                    "isCPU": fac.values[int(sm["isCPU"], 16)] == 1,
                    "ownerOf": address_word_hex(proc.values[int(sm["ownerOf"], 16)]),
                    "fileInfo": fi,
                    "beaconImplementation": address_word_hex(bcn.values[1]),
                }
                ordered = {key: decoded_want[key] for key in DECODED_KEYS}
            except (KeyError, TypeError, ValueError, LayoutUnavailable) as exc:
                decode_error = f"cannot decode proven values: {exc}"
        if ordered is None:
            cases.append(CaseResult(group, f"{chain_name} decoded values", False, decode_error))
            cases.append(CaseResult(group, f"{chain_name} reads equal decoded", False, decode_error))
        else:
            ok = ordered == ch["decoded"]
            cases.append(CaseResult(group, f"{chain_name} decoded values", ok, None if ok else f"{ordered} != {ch['decoded']}"))
            reads_sub = {key: ch["reads"][key] for key in DECODED_KEYS}
            ok = ordered == reads_sub
            cases.append(CaseResult(group, f"{chain_name} reads equal decoded", ok, None if ok else f"{ordered} != {reads_sub}"))
    finish_row(group)

    _require_row_counts(tuple(row.passed + row.failed for row in rows), directory)
    return VectorReport(directory=str(directory), rows=tuple(rows), cases=tuple(cases))


def format_vector_report(report: VectorReport) -> str:
    """Human-readable summary table (same layout as the Day-1 runner)."""
    width = max(len(row.name) for row in report.rows)
    lines = [f"TAP-21 vector run  ({report.directory})", "-" * (width + 18)]
    for row in report.rows:
        lines.append(f"{row.name:<{width}}  {row.passed:>4} pass  {row.failed:>3} fail")
    lines.append("-" * (width + 18))
    lines.append(f"{'TOTAL':<{width}}  {report.total_passed:>4} pass  {report.total_failed:>3} fail")
    failures = [c for c in report.cases if not c.passed]
    if failures:
        lines.append("")
        lines.append("FAILURES:")
        for case in failures:
            lines.append(f"  - {case.group}: {case.name}" + (f" ({case.detail})" if case.detail else ""))
    return "\n".join(lines)
