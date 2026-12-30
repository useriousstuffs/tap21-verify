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

Capture and capture documents are parsed with `loads_strict`: duplicate
JSON object keys and `NaN`/`Infinity` are rejected with
`CaptureError`. Field validation is strict: addresses must be 20-byte
hex, words 32 bytes, quantities non-negative integers in range, etc.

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
- URLs must be http(s).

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

## Known limitations

- The package version `0.1.0` is a prototype; the public API is not yet
  audited.
- Live RPC behavior is only exercised manually (opt-in); the automated
  suite uses injected fake transports.
