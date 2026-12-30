# AUDIT (self-review)

This is an honest self-review of the `tap21-verify` prototype (version
`0.1.0`), not an independent audit. It records what was built, how it was
tested, and the known limitations. Independent audit and external review
are still open.

## What was built

A zero-runtime-dependency Python package (`tap21_verify`, version
`0.1.0`, Python >= 3.10, MIT, hatchling build backend, `py.typed`,
console script `tap21-verify`) implementing:

- strict canonical RLP decoding (TAP-21 §4), Merkle-Patricia proof
  walking (TAP-21 §5), EIP-1186 account and storage proof verification
  (TAP-21 §6), and address-word rules (TAP-21 §1, §7.1);
- TAP-21 §7 storage layouts, fileInfo decoding and layout gates for the
  BSC (56), Base (8453) and X Layer (196) chain registry;
- TAP-21 §8 outcome classification (`proven`, `proof-unavailable`,
  `proof-mismatch`) with `required` and `opportunistic` policies;
- offline capture loading (`capture-v1`) and `report-v1` serialization,
  plus `verify-file` byte checks;
- TAP-10 §5.3 pin selection and §3 state-root session with injectable
  transports (the default path is read-only JSON-RPC with an allowlist
  and a 4 MiB response cap);
- CLI commands: `check-vectors`, `slots`, `decode`, `verify-file`,
  `verify-site`, with exit codes 0/1/2/3 as specified;
- schemas `report-v1` and `capture-v1`, packaged pinned vectors
  (`tap21_verify/_vectors` in the wheel).

## How it was tested

- The pinned vector suite: 428 checks, all passing (10 rows).
- Unit, integration and property tests (598 tests total) covering every
  module: parsing, trie/proof edge cases, gates, outcomes, sessions with
  fake transports and virtual clocks, CLI behaviour including exit
  codes and usage errors, JSON schema validation of `report-v1` and
  `capture-v1`, and Hypothesis property tests (RLP round-trip,
  garbage-input handling, trie proof round-trip, word/slot/quantity
  round-trips).
- `ruff check` clean on `src`, `tests` and `scripts`; `mypy --strict`
  clean on `src` (21 source files).
- Measured branch coverage 97.55% overall (branch coverage enabled,
  95% floor configured in `pyproject.toml`).

## Hardening review (2026-12-30)

A senior review pass over every module, the CLI, packaging and CI found
and fixed these issues:

- `loads_strict` could leak `ValueError` (integers over 4300 digits) and
  `RecursionError` (deeply nested JSON), and accepted float overflow
  (`1e999`). `loads_strict` and the JSON-RPC envelope parser now reject
  duplicate keys, non-finite numbers, integers over 1000 digits, deep
  nesting and non-text capture input with `CaptureError` /
  `TransportError` only.
- JSON-RPC envelope validation accepted `id: true` and `id: 1.0` for
  `id: 1` through Python equality; the id must now be an integer.
- `validate_url` accepted host-less authorities such as `http://:8545`
  and deferred bad ports to `urllib`; it now requires a hostname and a
  valid non-zero port up front.
- `walk_proof` raised bare `Reject` for malformed roots, keys and proof
  entries; it now reports `InvalidTrie` (a `Reject` subclass)
  consistently.
- `format_report_text` hard-coded the supported chain ids; it now uses
  the chain registry with a safe fallback.
- `is_hex_string("0x", 0)` returned `False`; it now returns `True` for
  the empty byte string.
- The package version is single-sourced (`_version.py`, read dynamically
  by hatchling and used by the RPC `User-Agent`), license metadata uses
  PEP 639, CI is least-privilege with timeouts and concurrency, a pinned
  PyPI trusted-publishing release workflow and Dependabot were added,
  and contributor/security docs were added.

## Known limitations

- Version `0.1.0` is a prototype; the public API is not yet audited.
- Live RPC behavior is only exercised manually (`scripts/live_smoke.py`
  and opt-in runs). The automated suite always injects fake transports
  and blocks outbound sockets.
- Vector-file validation checks top-level keys only: a vector file with
  valid JSON but broken nested structure may still fail with a
  `KeyError`/`TypeError` instead of a clean `ConfigurationError`.
  Fixing that is future work.
- **`beaconImplementation` under strict header agreement**: TAP-10
  §13.8 requires the beacon implementation to be read under strict
  agreement. In `verify-site`, when default header adoption succeeds
  but strict header adoption does not (for example, one of three or
  more operators is missing and there is no disagreement), the session
  does not issue the read and reports `proof-unavailable`
  (`reason: tap10-unavailable`, `adopted: null`). When both header
  adoptions succeed they adopt the same state root, so reads proven
  against the default root are safe; the session skips the beacon read
  rather than present it under a root that strict agreement did not
  adopt. Offline `decode` evaluates the beacon read recorded in the
  capture as given.
- **`contracts.processor` is authoritative in `capture-v1`**: the
  offline evaluator checks processor-account reads (`isCPU`, `ownerOf`,
  processor gates) against `contracts.processor`, independently of the
  proven `decoded.cpuAt`. The live session sets `contracts.processor`
  from the adopted `cpuAt`. Consumers of hand-written or third-party
  captures should check that `contracts.processor` equals the proven
  `decoded.cpuAt`; a mismatch cannot forge storage (all proofs verify
  against the same `stateRoot`) but can describe processor reads for a
  different processor contract.
- **Duplicate-address proofs are merged**: if a capture contains several
  valid proofs for the same address (the mainnet vector has two
  processor answers), the first entry's account metadata is kept and
  proven storage words are merged, with later entries overriding the
  same slot. This is safe because every proof verifies against the
  capture's single `stateRoot`.
- Performance is not benchmarked.
- The upstream vector files (`vectors/tap-21/`) are frozen Day-1
  artifacts and are not modified.
