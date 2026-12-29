"""Run the official TAP-21 test vectors against poc/tap21_poc.py.

Usage:  python poc/run_vectors.py vectors/tap-21
Exit code 0 only if every case matches its expected result. No network, no
third-party packages. Covers RLP (17), trie (23 + 53), account (15), address
words (3), mainnet-bsc-11.1013.json (5 accounts, 252 mutations, wrong root,
layoutCheck) and layouts-mainnet.json (2 chains, 8 accounts, gates, decoded).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from tap21_poc import (EMPTY_CODE_HASH, EMPTY_TRIE_ROOT, Reject, address_word, keccak256,
                       rlp_decode, verify_account, walk_proof)

IMPL_SLOT = int("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc", 16)
BEACON_SLOT = int("a3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50", 16)
ERC721_BASE = 0x80bb2b638cc20bc4d0a60d66940f3ab4a00c1d7b313497ca82fb0b4ab0079300
M = 1 << 256


def hx(v) -> str:
    return "0x" + (v.hex() if isinstance(v, bytes) else f"{v:064x}")


def u256(x: int) -> bytes:
    return (x % M).to_bytes(32, "big")


def kint(*parts: bytes) -> int:
    return int.from_bytes(keccak256(b"".join(parts)), "big")


# --- TAP-21 section 7 slot math (the full package moves this to layouts.py) --------
def site_slots(container: str, path: str):
    s = kint(u256(int(container, 16)), u256(1))
    f = kint(keccak256(path.encode("utf-8")), u256(s + 2))
    return s, f


def cpu_at_slot(n: int) -> int:
    return (kint(u256(6)) + n) % M


def is_cpu_slot(addr: str) -> int:
    return kint(u256(int(addr, 16)), u256(7))


def owner_of_slot(token_id: int) -> int:
    return kint(u256(token_id), u256(ERC721_BASE + 2))


def decode_file_info(get, f: int) -> dict:
    """Decode section 7.4 fileInfo from proven words; get(slot) -> int word."""
    w1, w2 = get(f + 1), get(f + 2)
    cw = get(f + 3)
    if cw & 1 == 0:
        n = (cw & 0xFF) // 2
        if n > 31:
            raise Reject("short string length")
        ctype = cw.to_bytes(32, "big")[:n].decode("utf-8")
    else:
        n = (cw - 1) // 2
        base = kint(u256(f + 3))
        raw = b"".join(get(base + k).to_bytes(32, "big") for k in range((n + 31) // 32))
        ctype = raw[:n].decode("utf-8")
    return {"size": w1 % (1 << 32), "updatedAt": (w1 >> 32) % (1 << 40),
            "sha256Hash": hx(w2), "chunkCount": get(f), "contentType": ctype}


def fmt_word(w: int) -> str:
    return hx(w) if w else "0x0"


# --- checks -------------------------------------------------------------------------
def run(vdir: Path) -> int:
    neg = json.loads((vdir / "negative.json").read_text(encoding="utf-8"))
    trie = json.loads((vdir / "trie.json").read_text(encoding="utf-8"))
    main = json.loads((vdir / "mainnet-bsc-11.1013.json").read_text(encoding="utf-8"))
    lay = json.loads((vdir / "layouts-mainnet.json").read_text(encoding="utf-8"))
    rows, failures = [], []

    def record(name: str, passed: int, failed: list[str]):
        rows.append((name, passed, len(failed)))
        for f in failed:
            failures.append(f"{name}: {f}")

    # negative.json: RLP
    bad = []
    for c in neg["rlp"]["cases"]:
        try:
            rlp_decode(c["input"])
            got = "accept"
        except Reject:
            got = "reject"
        if got != c["expect"]:
            bad.append(f"{c['name']} -> {got}")
    record("negative: RLP (section 4)", len(neg["rlp"]["cases"]) - len(bad), bad)

    # negative.json: trie
    bad = []
    for c in neg["trie"]["cases"]:
        try:
            r = walk_proof(c["root"], c["key"], c["proof"], c["secure"])
            got = None if r is None else hx(r)
        except Reject:
            got = "reject"
        exp = c["expect"]
        ok = got == exp if (got is None or got == "reject") else (isinstance(exp, str) and got == exp.lower())
        if not ok:
            bad.append(f"{c['name']} -> {got!r} != {exp!r}")
    record("negative: trie (section 5)", len(neg["trie"]["cases"]) - len(bad), bad)

    # negative.json: account
    def check_expect(res: dict, exp: dict) -> bool:
        if res["exists"] != exp["exists"]:
            return False
        if hx(res["storageRoot"]) != exp["storageRoot"].lower() or hx(res["codeHash"]) != exp["codeHash"].lower():
            return False
        if "nonce" in exp and res["nonce"] != int(exp["nonce"], 16):
            return False
        if "balance" in exp and res["balance"] != int(exp["balance"], 16):
            return False
        want = {int(k, 16): int(v, 16) for k, v in exp["values"].items()}
        return res["values"] == want

    bad = []
    for c in neg["account"]["cases"]:
        try:
            res = verify_account(c["stateRoot"], c["address"], [int(s, 16) for s in c["slots"]], c["answer"])
            ok = c["expect"] != "reject" and check_expect(res, c["expect"])
        except Reject:
            ok = c["expect"] == "reject"
        if not ok:
            bad.append(c["name"])
    record("negative: account (section 6)", len(neg["account"]["cases"]) - len(bad), bad)

    # negative.json: address words
    bad = []
    for c in neg["addressWord"]["cases"]:
        r = address_word(c["word"])
        got = None if r is None else hx(r)
        exp = None if c["expect"] is None else c["expect"].lower()
        if got != exp:
            bad.append(f"{c['word']} -> {got} != {exp}")
    record("negative: address words (7.1)", len(neg["addressWord"]["cases"]) - len(bad), bad)

    # trie.json: all proofs
    n = passed = 0
    bad = []
    for case in trie["cases"]:
        for p in case["proofs"]:
            n += 1
            try:
                r = walk_proof(case["root"], p["path"], p["proof"], case["secure"])
                got = None if r is None else hx(r)
            except Reject:
                got = "reject"
            exp = None if p["value"] is None else p["value"].lower()
            if got == exp:
                passed += 1
            else:
                bad.append(f"{case['name']} {p['key']} -> {got!r} != {exp!r}")
    record("trie.json: plain+secure proofs (section 5)", passed, bad)

    # mainnet-bsc-11.1013.json: accounts, mutations, wrong root, layoutCheck
    root = main["block"]["stateRoot"]
    results = []
    bad = []
    for a in main["accounts"]:
        try:
            res = verify_account(root, a["address"], [int(s, 16) for s in a["slots"]], a["answer"])
            results.append(res)
            if not check_expect(res, a["expect"]):
                bad.append(f"expect mismatch for {a['address']}")
        except Reject as e:
            results.append(None)
            bad.append(f"unexpected Reject for {a['address']}: {e}")
    record("mainnet: 5 account proofs (section 6)", len(main["accounts"]) - len(bad), bad)

    def verify_idx(i: int, answer, state_root=root):
        a = main["accounts"][i]
        return verify_account(state_root, a["address"], [int(s, 16) for s in a["slots"]], answer)

    bad = []
    for m in main["mutations"]:
        ans = json.loads(json.dumps(main["accounts"][m["account"]]["answer"]))
        if m["list"] == "accountProof":
            nodes = ans["accountProof"]
        else:
            nodes = ans["storageProof"][int(m["list"].split(".")[1])]["proof"]
        raw = bytearray(bytes.fromhex(nodes[m["node"]][2:]))
        raw[m["byte"]] ^= m["xor"]
        nodes[m["node"]] = "0x" + raw.hex()
        try:
            verify_idx(m["account"], ans)
        except Reject:
            continue
        bad.append(f"mutation accepted: {m}")
    record("mainnet: 252 single-byte mutations rejected", len(main["mutations"]) - len(bad), bad)

    bad = []
    for i in range(len(main["accounts"])):
        try:
            verify_idx(i, main["accounts"][i]["answer"], main["wrongRoot"]["stateRoot"])
            bad.append(f"wrong root accepted for account {i}")
        except Reject:
            pass
    record("mainnet: wrong state root rejects all", len(main["accounts"]) - len(bad), bad)

    # mainnet layoutCheck: slot math and reads decoded from proven words
    lc, reads = main["layoutCheck"], main["reads"]
    by_addr = {}  # the vector splits one contract across two answers; merge proven slots
    for a, r in zip(main["accounts"], results):
        if r is not None:
            by_addr.setdefault(a["address"].lower(), {"values": {}})["values"].update(r["values"])
    bad = []
    s, f = site_slots(lc["container"], lc["path"])
    proc_addr = reads["cpuAt"].lower()
    want_slots = {
        "fileInfo.size": (hx(f + 1), lc["fileInfo"]["size"]),
        "fileInfo.sha256Hash": (hx(f + 2), lc["fileInfo"]["sha256Hash"]),
        "ownerOf": (hx(owner_of_slot(int(lc["tokenId"]))), lc["ownerOf"]),
        "cpuAt.length": (hex(6), lc["cpuAt"]["length"]),
        "cpuAt.element": (hx(cpu_at_slot(int(lc["processor"]))), lc["cpuAt"]["element"]),
        "isCPU": (hx(is_cpu_slot(proc_addr)), lc["isCPU"]),
    }
    for k, (got, exp) in want_slots.items():
        if got != exp.lower():
            bad.append(f"slot {k}: {got} != {exp}")
    processor = by_addr[proc_addr]
    factory = by_addr[main["accounts"][0]["address"].lower()]
    site = next(r for r in results if r is not None and (f + 1) in r["values"])
    if site["values"][f + 1] % (1 << 32) != reads["size"]:
        bad.append("reads.size")
    if hx(site["values"][f + 2]) != reads["sha256Hash"].lower():
        bad.append("reads.sha256Hash")
    if hx(address_word(processor["values"][owner_of_slot(int(lc["tokenId"]))])) != reads["ownerOf"].lower():
        bad.append("reads.ownerOf")
    if hx(address_word(factory["values"][cpu_at_slot(int(lc["processor"]))])) != reads["cpuAt"].lower():
        bad.append("reads.cpuAt")
    if (factory["values"][is_cpu_slot(proc_addr)] == 1) != reads["isCPU"]:
        bad.append("reads.isCPU")
    total = len(want_slots) + 5
    record("mainnet: layoutCheck slots + decoded reads (7.3-7.5, 8.1)", total - len(bad), bad)

    # layouts-mainnet.json: both chains
    perf = {"56": ("0xa68ccf4931d98ad0a4be15ee40542edc0dec6422", "0x1d279d138a4d803378a7d4557c056f1bed53c261",
                   "0xd8c4b0216e0aadd615fbd134465b6af060a11769edc7c844d8f14d1b8a783992",
                   "0xf8d6d8eb894d6971c8976ad8b4971cbefe028156",
                   "0x964014cd563c5bc62e1f8a3b2995969d6385f25da1e4efa353a01a62e0b75cca",
                   "0x8e1d125def6d3826c278299273a0760d47626068"),
            "default": ("0x74956236ab64ed143933040b4137e8a352e4d17b", "0xa85c4143d1d4a77f54b8e4ecc9e6d1418afea45f",
                        "0x57aa306fd0be97087da3534e03398f5ff4efd533b5be4e45a405ce86fa6717d5",
                        "0xf70d1ed4f62cf3780157b0b421b7e2f45bd0991c",
                        "0xc7cc9854e1465f48d6d8d6d220c04efa6509939832930be4b04ee7fe86575362",
                        "0x977f217887e085d298cb3819cdad5a0ee35f29b2")}
    n = passed = 0
    bad = []
    for ch in lay["chains"]:
        cid = str(ch["chainId"])
        fimpl, simpl, pcode, beacon_addr, bcode, bimpl = perf.get(cid, perf["default"])
        inp, sm, con = ch["inputs"], ch["slots"], ch["contracts"]
        s, f = site_slots(inp["container"], inp["path"])
        # (a) slot math
        slots_want = {"site": hx(s), "files": hx(s + 2), "file": hx(f), "chunkCount": hx(f),
                      "sizeAndUpdatedAt": hx(f + 1), "sha256Hash": hx(f + 2), "contentType": hx(f + 3),
                      "cpuCount": hx(6), "cpuAt": hx(cpu_at_slot(inp["processorNumber"])),
                      "isCPU": hx(is_cpu_slot(inp["processor"])), "ownerOf": hx(owner_of_slot(inp["tokenId"]))}
        for k, v in slots_want.items():
            n += 1
            if sm[k] == v:
                passed += 1
            else:
                bad.append(f"{ch['name']} slot {k}: {v} != {sm[k]}")
        # (b) proofs + expected values
        res_by = {}
        for a in ch["accounts"]:
            n += 1
            try:
                r = verify_account(ch["block"]["stateRoot"], a["address"], [int(x, 16) for x in a["slots"]], a["answer"])
                res_by[a["address"].lower()] = r
                if check_expect(r, a["expect"]):
                    passed += 1
                else:
                    bad.append(f"{ch['name']} account {a['address']}: expect mismatch")
            except Reject as e:
                bad.append(f"{ch['name']} account {a['address']}: {e}")
        fac, site, proc, bcn = (res_by[x.lower()] for x in (con["factory"], con["siteStore"], con["processor"], con["beacon"]))
        aw = lambda w: None if w is None else hx(w)
        # (c) gates
        gates_want = {
            "factoryImplementation": aw(address_word(fac["values"][IMPL_SLOT])),
            "siteStoreImplementation": aw(address_word(site["values"][IMPL_SLOT])),
            "processorCodeHash": hx(proc["codeHash"]),
            "processorBeacon": aw(address_word(proc["values"][BEACON_SLOT])),
            "beaconImplementation": aw(address_word(bcn["values"][1])),
        }
        req = {"factoryImplementation": fimpl, "siteStoreImplementation": simpl, "processorCodeHash": pcode,
               "processorBeacon": beacon_addr, "beaconImplementation": bimpl}
        for k in req:
            n += 1
            g = ch["gates"][k]
            ok = gates_want[k] == req[k] and g["required"] == req[k] and g["proven"] == gates_want[k] and g["holds"] is True
            ok = ok and hx(bcn["codeHash"]) == bcode
            if ok:
                passed += 1
            else:
                bad.append(f"{ch['name']} gate {k}: proven={gates_want[k]} vector={g}")
        # (d) decoded values
        fi = decode_file_info(lambda q: site["values"].get(q, 0), f)
        dec_want = {"cpuCount": fac["values"][6], "cpuAt": aw(address_word(fac["values"][int(sm["cpuAt"], 16)])),
                    "isCPU": fac["values"][int(sm["isCPU"], 16)] == 1,
                    "ownerOf": aw(address_word(proc["values"][int(sm["ownerOf"], 16)])),
                    "fileInfo": fi, "beaconImplementation": aw(address_word(bcn["values"][1]))}
        n += 1
        if dec_want == ch["decoded"]:
            passed += 1
        else:
            bad.append(f"{ch['name']} decoded mismatch: {dec_want} != {ch['decoded']}")
        n += 1
        reads_sub = {k: ch["reads"][k] for k in dec_want}
        if dec_want == reads_sub:
            passed += 1
        else:
            bad.append(f"{ch['name']} reads mismatch")
    record("layouts-mainnet: slots, 8 proofs, 10 gates, decoded", passed, bad)

    # report
    width = max(len(r[0]) for r in rows)
    print(f"\nTAP-21 vector run  ({vdir})")
    print("-" * (width + 18))
    for name, ok, failed in rows:
        print(f"{name:<{width}}  {ok:>4} pass  {failed:>3} fail")
    print("-" * (width + 18))
    total_pass = sum(r[1] for r in rows)
    total_fail = sum(r[2] for r in rows)
    print(f"{'TOTAL':<{width}}  {total_pass:>4} pass  {total_fail:>3} fail")
    if failures:
        print("\nFAILURES:")
        for f in failures:
            print("  -", f)
        return 1
    return 0


if __name__ == "__main__":
    default = Path(__file__).resolve().parent.parent / "vectors" / "tap-21"
    vdir = Path(sys.argv[1]) if len(sys.argv) > 1 else default
    raise SystemExit(run(vdir))
