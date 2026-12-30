# Robustness and error handling

This document summarizes the guarantees of the package and CLI. The
automated test suite enforces the offline-only, hostile-input and
exit-code rules.

## Error taxonomy

All errors derive from `tap21_verify.errors.Tap21Error`:

- `Reject` and its subclasses (`InvalidRlp`, `InvalidTrie`, `InvalidProof`,
  `InvalidWord`, `LayoutError`) are raised for malformed or invalid
  *proof material* (RLP, trie nodes, proof answers, words, layouts).
  They also subclass `ValueError`.
- Operational errors are separate branches: `LayoutUnavailable`,
  `ConfigurationError`, `CaptureError`, `ProviderError`, `RpcError`,
  `RevertError`, `TransportError`, `ResponseTooLarge`, and `AbiError`
  (a `ProviderError`/`ValueError`).

Because every failure is one of these, callers can always distinguish
"this proof is invalid" from "the tool could not run".

## Strict input parsing

Capture documents are parsed with `loads_strict`, and JSON-RPC responses
are parsed by the transport with the same strictness. Both reject, with
`CaptureError` or `TransportError` respectively:

- duplicate JSON object keys;
- `NaN`/`Infinity` constants and float literals that overflow to
  infinity (for example `1e999`);
- integer literals longer than 1000 digits, independent of the Python
  version's int-string conversion limit;
- nesting deep enough to exhaust the interpreter recursion limit;
- non-text input to `loads_strict` (anything other than `str`, `bytes`
  or `bytearray`).

No `ValueError` or `RecursionError` from `json` leaks to callers.
Field validation is strict: addresses must be 20-byte hex, words 32
bytes, quantities non-negative integers in range, etc. `walk_proof`
reports a malformed root, key or proof entry as `InvalidTrie` (still a
`Reject`). `is_hex_string("0x", 0)` is true (an empty byte string),
while `parse_quantity("0x")` is rejected because a quantity needs at
least one digit.

## Offline by default

Only `verify-site` can perform network I/O, and only when the caller does
not inject a transport. The test suite blocks outbound sockets for the
whole session (see `tests/conftest.py`), so no test can regress into a
live RPC call.

## Transport restrictions (live path)

`tap21_verify.rpc.StdlibTransport` is a read-only JSON-RPC client:

- method allowlist: `eth_blockNumber`, `eth_getBlockByNumber`,
  `eth_getProof`, `eth_call`, `eth_getStorageAt`;
- responses larger than 4 MiB are rejected (`ResponseTooLarge`);
- URLs must be http(s) with a host and a valid non-zero port; malformed
  URLs (including invalid IPv6 brackets) are rejected with
  `ConfigurationError` before any connection is attempted;
- response envelopes must be JSON-RPC 2.0 objects whose `id` is the
  integer request id (not `true`, a string or `1.0`) and carry exactly
  one of `result`/`error`.

## CLI exit codes

- `0` — every covered read is `proven` (or `check-vectors` all checks
  passed);
- `2` — some read is `proof-unavailable` and none is `proof-mismatch`;
- `3` — some read is `proof-mismatch`;
- `1` — usage error, configuration error, I/O failure, or internal error
  (argparse usage errors also exit 1, not 2).

`check-vectors` exits 0 or 1 only.

## Vector file handling

`run_vectors` reports unreadable or unparseable vector files with
`ConfigurationError` (CLI exit 1). Vector files with the wrong top-level
shape are also rejected with a `ConfigurationError` instead of crashing.

## Agreement and capture semantics

Two deliberate behaviors of the offline evaluator and live session are
worth knowing when reading a report (also recorded in
[AUDIT.md](../AUDIT.md#known-limitations)):

- **`beaconImplementation` under strict header agreement.** TAP-10 §13.8
  requires the beacon implementation to be read under strict agreement.
  In `verify-site`, if the default header agreement succeeds but strict
  header agreement does not (for example, one of three or more operators
  is missing and there is no disagreement), the session does not issue
  the `beaconImplementation` read at all: it reports `proof-unavailable`
  with reason `tap10-unavailable` and `adopted: null`. When both header
  adoptions succeed they yield the same root, so reads proven against
  the default root are safe; the session skips the beacon read rather
  than claim a proof under a root that strict agreement did not adopt.
- **`contracts.processor` is authoritative in `capture-v1`.** The offline
  `decode` / `verify-file` evaluator checks processor-account reads
  (`isCPU`, `ownerOf` and the processor gates) against
  `contracts.processor`, independently of `decoded.cpuAt`. The live
  session sets `contracts.processor` from the adopted `cpuAt`; consumers
  of hand-written or third-party captures should check that
  `contracts.processor` equals the proven `decoded.cpuAt`. Account
  proofs in the same capture all verify against the same `stateRoot`, so
  a mismatch cannot forge storage, but it can describe processor reads
  for a different processor contract than the factory reports.

## Known limitations

- The package version `0.1.0` is a prototype; the public API is not yet
  audited.
- Live RPC behavior is only exercised manually (opt-in); the automated
  suite uses injected fake transports.
- Vector-file validation covers top-level structure; a vector file with
  valid JSON but broken nested structure can fail with a `KeyError` or
  `TypeError` rather than `ConfigurationError` (see `AUDIT.md`).
