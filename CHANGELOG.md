# Changelog

## 0.1.0 - 2026-12-29

Initial prototype release of the independent, zero-dependency Python
implementation of TAP-21 Proof-Verified Reads.

### Added

- Typed package `tap21_verify` (zero runtime dependencies, Python >= 3.10,
  MIT, `py.typed`, hatchling build backend) with console script
  `tap21-verify`.
- Core engine: strict canonical RLP decoding (§4), Merkle-Patricia proof
  walking (§5), EIP-1186 account and storage proof verification (§6),
  address-word rules (§1, §7.1), strict hex/number helpers.
- TAP-21 §7 layouts, fileInfo decoding and layout gates for chains 56,
  8453 and 196.
- TAP-21 §8 outcome classification (`required`/`opportunistic` policies,
  `proven`/`proof-unavailable`/`proof-mismatch`) and exit codes 0/1/2/3.
- Offline capture loading (`capture-v1`), `report-v1` serialization and
  `verify-file` byte checks.
- TAP-10 §5.3 pin selection and §3 state-root session with injectable
  transports (read-only JSON-RPC allowlist, 4 MiB response cap).
- CLI commands: `check-vectors`, `slots`, `decode`, `verify-file`,
  `verify-site` (with `--save-capture` and `--proof-rpc`).
- JSON schemas `report-v1` and `capture-v1`.
- Pinned vector suite runner: 428 checks over the frozen
  `vectors/tap-21/` files.
- Test suite (~580 tests), Hypothesis property tests, ruff and mypy
  (strict) configuration.
- CI workflow (Ubuntu + Windows, Python 3.10–3.13), docs
  (`docs/conformance.md`, `docs/layouts.md`, `docs/robustness.md`,
  `docs/live-smoke.md`), opt-in live smoke script
  (`scripts/live_smoke.py`), and self-review (`AUDIT.md`).

### Notes

- Version `0.1.0` is a prototype and is not yet on PyPI.
