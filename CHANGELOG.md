# Changelog

## Unreleased

### Fixed

- `loads_strict` and JSON-RPC response parsing no longer leak `ValueError`
  or `RecursionError` on hostile JSON: integers over 1000 digits, float
  literals that overflow to infinity, deeply nested arrays/objects and
  non-text capture input are rejected as `CaptureError` / `TransportError`.
- JSON-RPC envelope `id` must be the integer request id; `true` and `1.0`
  no longer match `1` through Python equality.
- `validate_url` now requires a hostname and a valid non-zero port, so
  host-less authorities (`http://:8545`), invalid ports and malformed IPv6
  literals fail with `ConfigurationError` before any connection attempt.
- `walk_proof` reports malformed roots, keys and proof-node encodings as
  `InvalidTrie` (still a `Reject` subclass) instead of a bare `Reject`.
- `format_report_text` resolves chain names through the chain registry
  instead of a hard-coded chain list.
- `is_hex_string("0x", 0)` now returns `True` for a zero-length byte string.
- `check-vectors` / `run_vectors` report tampered proofs as failed checks
  (still 428 checks) instead of crashing: `layouts-mainnet.json` missing
  account proofs no longer raise `KeyError`/`InvalidWord` in gates or
  decoded checks, and `mainnet-bsc-11.1013.json` missing words no longer
  escape from the layout reads row.
- Vector files are loaded with `loads_strict` (duplicate keys, non-finite
  numbers, deep nesting and invalid JSON become `ConfigurationError`) and
  the runner guards the published per-row check counts (17, 23, 15, 3, 53,
  5, 252, 5, 11, 44 = 428), rejecting truncated or extended vector files
  with `ConfigurationError`.
- `scripts/live_smoke.py` usage errors now exit 1 like the CLI instead of
  argparse's default exit 2.

### Changed

- Package version is single-sourced in `tap21_verify/_version.py`; hatchling
  reads it dynamically and the RPC `User-Agent` uses it.
- `pyproject.toml` uses PEP 639 license metadata, pins `hatchling==1.33.0`,
  and configures a 95% branch-coverage floor.
- Dev dependencies are pinned exactly to Python 3.10-compatible releases
  (`build==1.6.1`, `coverage==7.16.2`, `hypothesis==6.168.5`,
  `jsonschema==4.26.0`, `mypy==2.5.0`, `pytest==9.2.0`, `pytest-cov==7.1.0`,
  `ruff==0.17.8`).
- `LICENSE` is plain MIT text again; the third-party vector notice moved to
  `NOTICE` (included in the sdist) so GitHub detects the MIT license, and
  the README points to it.
- `docs/conformance.md` relative links fixed.

### Added

- `CONTRIBUTING.md`, `SECURITY.md`, issue templates and a pull-request
  template.
- `NOTICE`, `tests/test_live_smoke.py`, and tampered-vector negative-control
  tests in `tests/test_schema_vectors.py` and `tests/test_cli.py`.
- `release.yml` workflow: publishes to PyPI via trusted publishing when a
  GitHub Release is published, after checking the tag against
  `_version.py` and smoke-testing the wheel offline. All actions are pinned
  by commit SHA.
- Dependabot configuration for `pip` and `github-actions`.
- CI hardening: least-privilege permissions, concurrency group, job
  timeouts, linting of `scripts/`, and a wheel smoke test run outside the
  checkout so `check-vectors` must use the vectors bundled in the wheel.
- Regression tests for every fix above (605 tests total; 97.71% branch
  coverage).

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
