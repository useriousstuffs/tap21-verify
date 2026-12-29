# tap21-verify

**An independent, auditable Python implementation of [TAP-21 Proof-Verified Reads](https://github.com/TapeOutProtocol/TAPs/blob/main/TAPs/TAP-21.md), with an offline conformance CLI.**

> **Status: Day-1 proof of concept (unaudited).** Not yet released on PyPI. The
> repository currently contains a zero-dependency core prototype and a vector
> runner; packaging, the typed library, the CLI and TAP-10 integration are the
> funded milestones described under [Roadmap](#roadmap).

## Why this exists

TAP-21 lets a TapeOut client check the state it reads over JSON-RPC against
EIP-1186 Merkle proofs of the TAP-10 pinned block's `stateRoot`, producing
exactly one of three outcomes per read: `proven`, `proof-unavailable` or
`proof-mismatch`.

Today the only implementation is the JavaScript reference in
[`BruceLanLan/tapeapi`](https://github.com/BruceLanLan/tapeapi) (`sdk/src/proof.js`,
v1.3.0). Its proof mode is experimental and off by default, and the TAP itself
records that "No part has had an independent audit." TAP-21's Backwards
Compatibility section lists eight places where the SDK and
`spec/vectors/verify.py` still differ from the specification, and its
informative node survey (2026-09-30) shows `eth_getProof` support is uneven
(BSC 1 of 3 default nodes, Base 1–3 of 4, X Layer 0 of 3).

No independent, auditable, non-JavaScript implementation and no offline
TAP-21 conformance checker exists. `tap21-verify` fills that gap: a small,
dependency-free Python package that any client, indexer or CI job can run to
decide whether a proof answer is valid for a given state root, whether a
layout gate holds, and what outcome an answer must receive.

## Quickstart

Requirements: Python 3.10 or newer. No third-party packages, no network.

```sh
python3 poc/run_vectors.py            # Windows: py -3 poc/run_vectors.py
# or point at another copy of the pinned vectors:
python3 poc/run_vectors.py vectors/tap-21
```

Tested with Python 3.12.16 on Windows (exit code `0`, about 8 s):

```text
TAP-21 vector run  (vectors\tap-21)
---------------------------------------------------------------------------
negative: RLP (section 4)                                    17 pass    0 fail
negative: trie (section 5)                                   23 pass    0 fail
negative: account (section 6)                                15 pass    0 fail
negative: address words (7.1)                                 3 pass    0 fail
trie.json: plain+secure proofs (section 5)                   53 pass    0 fail
mainnet: 5 account proofs (section 6)                         5 pass    0 fail
mainnet: 252 single-byte mutations rejected                 252 pass    0 fail
mainnet: wrong state root rejects all                         5 pass    0 fail
mainnet: layoutCheck slots + decoded reads (7.3-7.5, 8.1)    11 pass    0 fail
layouts-mainnet: slots, 8 proofs, 10 gates, decoded          44 pass    0 fail
---------------------------------------------------------------------------
TOTAL                                                       428 pass    0 fail
```

## What the proof of concept covers

`poc/tap21_poc.py` (287 lines, standard library only) implements:

- pure-Python Keccak-256 (Ethereum padding) and strict canonical RLP decoding
  with the 64-level nesting limit (TAP-21 §4);
- Merkle-Patricia proof walking, plain and secure, including embedded nodes,
  proof-of-absence and the unused-node rule (TAP-21 §5);
- EIP-1186 account and storage proof checking with canonical integer encodings
  and exact slot-once matching (TAP-21 §6);
- address words: a 32-byte word is an address only when its upper 96 bits are
  zero (TAP-21 §1, §7.1).

Every failure raises one exception type, `Reject`; proof answers are treated
as hostile input throughout.

`poc/run_vectors.py` (352 lines) drives the four pinned upstream vector files
through those functions and, inline, checks the §7.3–7.5 slot formulas on both
chains in `layouts-mainnet.json` (including the beacon code hashes and
implementation chain, and decoding the `fileInfo` word layout) and the
`layoutCheck` expectations of `mainnet-bsc-11.1013.json`. Those layout and gate
helpers are prototype code in the runner today; moving them into a typed,
tested package is Milestone 1–2 work. The upstream vectors only exercise the
short-string `contentType` form; the runner's long-string branch is untested
until Milestone 2 adds synthetic boundary tests.

## What is not here yet

- Installable package (`pip install tap21-verify`), `pyproject.toml`, typed
  public API (`tap21_verify`) and `tap21-verify` command-line entry point.
- Library modules for layouts, gates, outcomes, file bytes and TAP-10 §5.3
  pinning / §3 state-root session handling.
- pytest suite, property tests, lint/type-check CI and the conformance report
  schema. The POC's only automated checks are the vector runner in this repo.

## Roadmap

| Milestone | Scope | Version | Budget |
|---|---|---|---|
| M1 — Core engine and conformance CLI | Package layout, typed modules for §4–§7.1, `tap21-verify check-vectors` and `decode`/`verify-file`, pytest migration of all 428 checks, CI, PyPI trusted publishing | 0.1.0 | US$300 |
| M2 — Layouts, gates, outcomes | §7.2–7.5 layouts for BSC, Base and X Layer, gate verification, §8 outcomes and policies, file-byte checks, JSON report schema | 0.2.0 | US$400 |
| M3 — Sessions, live reads, 1.0 | TAP-10 §5.3 pinning and §3 state-root session with mock transport, prover fan-out, `verify-site`, conformance matrix, opt-in live smoke script | 1.0.0 | US$300 |

Details and acceptance criteria are in the grant proposal. Everything in M1–M3
keeps the zero-runtime-dependency constraint and the rule that the default test
suite never touches the network.

## Scope and non-goals

- **Not a TAP-10 client replacement.** `tap21-verify` checks proofs and
  outcomes; adopting reads by operator agreement is TAP-10's job. A proof adds
  a check and never replaces one (TAP-21 §2).
- **No custody, no keys, no transactions.** The CLI only reads and verifies.
  RPC access, when added in M3, is read-only (`eth_getProof`,
  `eth_getBlockByNumber`, `eth_blockNumber`, plus caller-supplied answers).
- **Not a light client.** Trust in the operators that agree on the header is
  unchanged; see TAP-21 Security Considerations.
- **No audits of on-chain contracts.** The implementation checks the measured
  layouts and gates published in TAP-21.
- **Unofficial.** This is a community project, not a TapeOut Foundation
  deliverable.

## Pinned upstream artifacts

`vectors/tap-21/` contains unmodified copies of the TAP-21 specification and
its four test-vector files from `TapeOutProtocol/TAPs` at commit
`527477ecb7cf68ee9e86d8292669d57fe1680572`, with SHA-256 checksums and
licences recorded in [`vectors/tap-21/UPSTREAM.md`](vectors/tap-21/UPSTREAM.md).

## License

Code: [MIT](LICENSE). TAP-21 specification and test vectors: CC0-1.0 (see
`UPSTREAM.md` for third-party notices on `trie.json`).
