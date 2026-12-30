# tap21-verify

[![CI](https://github.com/useriousstuffs/tap21-verify/actions/workflows/ci.yml/badge.svg)](https://github.com/useriousstuffs/tap21-verify/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**An independent, zero-dependency Python implementation of TAP-21
Proof-Verified Reads, with an offline conformance CLI.**

Python >= 3.10, no runtime dependencies, MIT. Package `tap21-verify`,
CLI `tap21-verify`. Status: prototype (`0.1.0`, not yet on PyPI, not yet
independently audited).

## Why this exists

TAP-21 lets a client check the state it reads over JSON-RPC against
EIP-1186 Merkle proofs of the TAP-10 pinned block's `stateRoot`, producing
exactly one of three outcomes per read: `proven`, `proof-unavailable` or
`proof-mismatch`. Until now the only implementation was the JavaScript
reference SDK, whose proof mode is experimental and off by default, and
whose TAP compliance is incomplete. `tap21-verify` is an independent,
auditable, non-JS implementation plus an offline conformance CLI.

## Install

```sh
pip install tap21-verify
```

(While the prototype is unpublished, use the repository: install the
editable package with `pip install -e .[dev]`.)

## Quickstart

Requirements: Python 3.10+. No third-party packages, no network for the
offline commands.

```sh
# 428 vector checks (offline)
tap21-verify check-vectors

# decode the pinned vector bundle for chain 56 (offline)
tap21-verify decode --chain 56 --capture vectors/tap-21/layouts-mainnet.json --json

# check local file bytes against a proven fileInfo (offline)
tap21-verify verify-file --chain 56 --capture capture.json --path index.html --file site.bin

# live, opt-in: pin, adopt the state root and fetch proofs
tap21-verify verify-site \
  --chain 56 \
  --container 0x86ddaef00401e3f10418398d67d7189fc458ea95 \
  --path index.html \
  --token-id 4246 --processor-number 0 \
  --rpc a=http://bsc1.rpc --rpc b=http://bsc2.rpc
```

Exit codes: `0` all reads proven (or all vector checks passed),
`2` some read is `proof-unavailable` (none mismatched),
`3` some read is `proof-mismatch`; `1` for usage, configuration or I/O
errors. `check-vectors` exits 0 or 1 only.

## Commands

| Command | Purpose |
|---|---|
| `check-vectors [directory] [--json]` | run the pinned vector suite (428 checks) |
| `slots --chain ID --container ADDRESS --path PATH [--token-id T] [--processor ADDRESS] [--processor-number N] [--json]` | compute TAP-21 §7 storage slots |
| `decode --chain ID --capture FILE [--policy {required,opportunistic}] [--json]` | verify a capture-v1 or legacy vector record offline |
| `verify-file --chain ID --capture FILE --path PATH --file LOCAL [--policy ...] [--json]` | check local file bytes against a proven fileInfo |
| `verify-site ... [--rpc NAME=URL] [--proof-rpc URL] [--policy ...] [--agreement {default,strict}] [--json] [--save-capture FILE]` | opt-in live session |

## Safety model

- Read-only: no keys, no transactions, no custody. The live path only
  sends allowlisted JSON-RPC read methods (`eth_blockNumber`,
  `eth_getBlockByNumber`, `eth_getProof`, `eth_call`, `eth_getStorageAt`)
  to http(s) URLs, with a 4 MiB response cap.
- Offline by default: only `verify-site` performs network I/O, and only
  when no transport is injected. The test suite blocks outbound sockets.
- Untrusted input: malformed proofs, RLP, trie nodes, words and captures
  raise documented error classes only (see
  [docs/robustness.md](docs/robustness.md)).
- No silent claims: reads outside TAP-21 §8.1 (`accountOf`, ...) are
  reported as `notCovered` and never marked proof-verified.

## Documentation

- [docs/conformance.md](docs/conformance.md) — vector suite, rows and output
- [docs/layouts.md](docs/layouts.md) — §7 slot arithmetic and gates
- [docs/robustness.md](docs/robustness.md) — error taxonomy, strict parsing, offline-only guarantees
- [docs/live-smoke.md](docs/live-smoke.md) — opt-in live smoke
- [AUDIT.md](AUDIT.md) — self-review and known limitations
- [CONTRIBUTING.md](CONTRIBUTING.md) — development setup, checks and release process
- [SECURITY.md](SECURITY.md) — how to report a vulnerability privately
- [CHANGELOG.md](CHANGELOG.md)

## Repository layout

| Path | Contents |
|---|---|
| `src/tap21_verify/` | typed package (`py.typed`), zero runtime dependencies |
| `tests/` | offline pytest + Hypothesis suite, schema validation, fake-transport sessions |
| `schema/` | JSON Schemas for `report-v1` and `capture-v1` |
| `vectors/tap-21/` | pinned upstream TAP-21 spec and vectors (frozen Day-1 artifact) |
| `poc/` | frozen Day-1 proof-of-concept and vector runner |
| `docs/` | conformance, layouts, robustness and live-smoke notes |
| `scripts/live_smoke.py` | opt-in live session script (never run by CI or tests) |
| `.github/` | CI, release workflow (PyPI trusted publishing) and Dependabot |
| `NOTICE` | third-party licence notice for the pinned upstream vectors |

## Development

```sh
python -m pip install -e .[dev]
ruff check src tests scripts
mypy src
python -m pytest --cov=tap21_verify --cov-report=term-missing
python -m build
```

The suite is offline: outbound sockets are blocked for the whole session.
Live RPC is never a test or acceptance gate. CI runs the suite on Ubuntu
and Windows across Python 3.10–3.13. See
[CONTRIBUTING.md](CONTRIBUTING.md) for details.

## Pinned upstream artifacts

`vectors/tap-21/` contains unmodified copies of the TAP-21 specification
and its four test-vector files, with checksums and licences recorded in
`vectors/tap-21/UPSTREAM.md`.

## License

Code: [MIT](LICENSE). TAP-21 specification and test vectors: CC0-1.0 (see
[`NOTICE`](NOTICE) and `vectors/tap-21/UPSTREAM.md`).
