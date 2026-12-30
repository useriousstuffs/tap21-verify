# Offline conformance vectors

`tap21-verify check-vectors` replays the pinned official TAP-21 test vectors
against the package APIs. It is fully offline: no network access, no
third-party Python packages.

The runner is ported from the frozen Day-1 runner
(`poc/run_vectors.py`) and preserves its output exactly: 10 rows, 428
checks.

## CLI

```sh
tap21-verify check-vectors                 # run the bundled vectors
tap21-verify check-vectors vectors/tap-21  # run a local copy
tap21-verify check-vectors --json         # machine-readable output
```

Exit code `0` when every check passes, `1` when any check fails.

The default vector directory is the packaged copy (installed with the
wheel) or the repository copy `vectors/tap-21`.

## Rows

| Row | Checks |
|---|---:|
| negative: RLP (section 4) | 17 |
| negative: trie (section 5) | 23 |
| negative: account (section 6) | 15 |
| negative: address words (7.1) | 3 |
| trie.json: plain+secure proofs (section 5) | 53 |
| mainnet: 5 account proofs (section 6) | 5 |
| mainnet: 252 single-byte mutations rejected | 252 |
| mainnet: wrong state root rejects all | 5 |
| mainnet: layoutCheck slots + decoded reads (7.3-7.5, 8.1) | 11 |
| layouts-mainnet: slots, 8 proofs, 10 gates, decoded | 44 |

Total: 428 checks.

## Output

Text (default) prints the same table as the Day-1 runner, plus a
`FAILURES:` section listing the failed checks with details.

JSON (`--json`) emits a `VectorReport`:

```json
{
  "directory": "...",
  "ok": true,
  "summary": {"passed": 428, "failed": 0, "checks": 428},
  "rows": [{"name": "...", "passed": 17, "failed": 0}],
  "cases": [{"group": "...", "name": "...", "passed": true}]
}
```

## Where the checks live

Each row exercises a TAP clause directly:

- **§4 RLP** — canonical encoding/decoding, including the 64-level nesting
  limit;
- **§5 trie** — Merkle-Patricia proof walking (plain and secure), including
  embedded nodes, proof-of-absence and the unused-node rule;
- **§6 account** — EIP-1186 account and storage proof verification with
  canonical integer encodings and exact slot-once matching;
- **7.1 address words** — a 32-byte word is an address only when its upper
  96 bits are zero;
- **§7.3–7.5** — slot formulas, gate comparisons and decoded read values for
  the BSC and Base layouts in `layouts-mainnet.json`.

See [docs/layouts.md](docs/layouts.md) for the slot arithmetic and
[docs/robustness.md](docs/robustness.md) for the error taxonomy.
