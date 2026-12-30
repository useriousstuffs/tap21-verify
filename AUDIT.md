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
- Unit, integration and property tests (~580 tests total) covering every
  module: parsing, trie/proof edge cases, gates, outcomes, sessions with
  fake transports and virtual clocks, CLI behaviour including exit
  codes and usage errors, JSON schema validation of `report-v1` and
  `capture-v1`, and Hypothesis property tests (RLP round-trip,
  garbage-input handling, trie proof round-trip, word/slot/quantity
  round-trips).
- `ruff check` clean on `src` and `tests`; `mypy --strict` clean on
  `src`.
- Measured branch coverage about 98% overall (branch coverage enabled).

## Known limitations

- Version `0.1.0` is a prototype; the public API is not yet audited.
- Live RPC behavior is only exercised manually (`scripts/live_smoke.py`
  and opt-in runs). The automated suite always injects fake transports
  and blocks outbound sockets.
- The vector runner's top-level shape validation is intentionally
  shallow: a vector file with valid JSON but wrong internal structure
  may still fail with a `KeyError`/`TypeError` instead of a clean
  `ConfigurationError`. Fixing that is future work.
- Performance is not benchmarked.
- The upstream vector files (`vectors/tap-21/`) are frozen Day-1
  artifacts and are not modified.
