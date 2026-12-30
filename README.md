# tap21-verify

**An independent, zero-dependency Python implementation of TAP-21
Proof-Verified Reads, with an offline conformance CLI.**

Python >= 3.10, no runtime dependencies, MIT. Package `tap21-verify`,
CLI `tap21-verify`. Status: prototype (`0.1.0`, not yet on PyPI).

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

## Documentation

- [docs/conformance.md](docs/conformance.md) — vector suite, rows and output
- [docs/layouts.md](docs/layouts.md) — §7 slot arithmetic and gates
- [docs/robustness.md](docs/robustness.md) — error taxonomy, strict parsing, offline-only guarantees
- [docs/live-smoke.md](docs/live-smoke.md) — opt-in live smoke
- [AUDIT.md](AUDIT.md) — self-review and known limitations
- [CHANGELOG.md](CHANGELOG.md)

## Development

```sh
python -m pip install -e .[dev]
ruff check src tests
mypy src
python -m pytest --cov=tap21_verify --cov-report=term-missing
```

The suite is offline: outbound sockets are blocked for the whole session.
Live RPC is never a test or acceptance gate.

## Pinned upstream artifacts

`vectors/tap-21/` contains unmodified copies of the TAP-21 specification
and its four test-vector files, with checksums and licences recorded in
`vectors/tap-21/UPSTREAM.md`.

## License

Code: [MIT](LICENSE). TAP-21 specification and test vectors: CC0-1.0 (see
`UPSTREAM.md`).
