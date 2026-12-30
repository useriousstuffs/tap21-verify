# Security policy

`tap21-verify` checks untrusted proof data and produces outcomes that may
be relied on by other software. Security reports are taken seriously.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x (prototype) | Best effort; the project is pre-1.0 and unaudited |

## Reporting a vulnerability

**Do not open a public issue.** Use GitHub's private vulnerability
reporting:

<https://github.com/useriousstuffs/tap21-verify/security/advisories/new>

Please include:

- the affected version (`tap21-verify --version`) and Python version;
- a description of the impact;
- a minimal reproduction, preferably offline (a capture/vector snippet or
  an exact command). If live RPC is involved, name the endpoint and
  block only if it is public;
- any suggested fix or mitigation.

This is a solo-maintained project. You can expect an initial
acknowledgement on a best-effort basis (typically within 7 days) and
credit in the advisory unless you ask otherwise. There is no bug bounty.

## In scope

- Accepting malformed or tampered RLP, trie nodes, account/storage
  proofs, address words or layout data that should be rejected.
- Leaking an exception outside the documented `Tap21Error` hierarchy on
  untrusted input (proof material, capture files, RPC responses, vector
  files).
- Misclassifying a read's outcome (`proven`, `proof-unavailable`,
  `proof-mismatch`) or exit code contrary to TAP-21 §8.
- Bypassing the read-only RPC method allowlist, the http(s)-only URL
  check, or the 4 MiB response cap.
- Resource-exhaustion issues that violate the documented limits
  (64-level RLP nesting, 4 MiB answers, capture JSON nesting/integer
  limits, `MAX_CONTENT_CHUNKS`).

## Out of scope

- An RPC provider lying about chain state in a way the TAP-10/TAP-21
  trust model (operator agreement, proofs against the adopted state root)
  is designed to detect. Dishonest providers are expected; the verifier
  must not accept invalid proofs or present unverified reads as proven.
- Vulnerabilities in the upstream TAP-21 specification or pinned vectors
  (`vectors/tap-21/`); please report those to the TapeOut/TAP maintainers.
- Findings that require a malicious caller with full control of the
  process (for example, monkeypatching library internals).
- The absence of an independent audit for the 0.1.x prototype. It is a
  known limitation, recorded in [AUDIT.md](AUDIT.md).
