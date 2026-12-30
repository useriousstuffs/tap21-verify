# Live smoke (opt-in)

`scripts/live_smoke.py` runs one `verify-site` session against real RPC
endpoints. It is **never** part of CI and never runs as part of the test
suite; the automated tests use fake transports.

## Prerequisites

- Python 3.10+.
- At least two distinct JSON-RPC endpoints (for TAP-10 agreement and
  pinning) for chain 56/8453/196.

## Usage

```sh
python scripts/live_smoke.py \
  --rpc a=http://bsc1.rpc \
  --rpc b=http://bsc2.rpc \
  --container 0x86ddaef00401e3f10418398d67d7189fc458ea95 \
  --path index.html --token-id 4246 --processor-number 0
```

Useful options: `--chain {56,8453,196}`, `--policy {required,opportunistic}`,
`--agreement {default,strict}`, `--json`, `--save-capture FILE`.

The script prints the same report as the CLI and exits with the report's
exit code (0 proven, 2 unavailable, 3 mismatch). Any usage, transport or
configuration error is reported on stderr and exits 1.

## Recorded live run (2026-12-30)

Two opt-in runs against public RPC endpoints (three per chain, default
`--policy required --agreement strict`) adopted the pinned state root and
exited 2 with 3 `proven` reads and 3 `proof-unavailable` reads (reason
`gate-failed`, 0 `proof-mismatch`):

- **BSC (56)**, block 142365246, state root
  `0x389f51a97a6645cd7487c33efba10c16593f798c3594369bc1fd61e26cebe77a`:
  factory implementation proven
  `0x51535d8e41fe8e9b26134ed6deeee71a66b33fc4`, required
  `0xa68ccf4931d98ad0a4be15ee40542edc0dec6422`.
- **Base (8453)**, block 77211096, state root
  `0xb00cf1bab65c164293f628675234f6898f3509fd9c5667cf186cfe5e7bf5037a`:
  factory implementation proven
  `0xefc6b7eaea35a4894c980b74cb1d5d468ae2b4d4`, required
  `0x74956236ab64ed143933040b4137e8a352e4d17b`.

In both runs the deployed factory's `factoryImplementation` gate does not
match the TAP-21 reference registry, so the factory-dependent reads
(`cpuAt`, `cpuCount`, `isCPU`) are `proof-unavailable` (`gate-failed`)
while `beaconImplementation`, `fileInfo` and `ownerOf` are proven. Saving
each run with `--save-capture` and replaying it offline with
`tap21-verify decode` reproduced the live report byte-for-byte. These are
historical snapshots, not CI gates; live state changes with every block.

## What it does not do

- It does not modify the network, submit transactions, or write captures
  unless `--save-capture` is passed.
- It does not install the package; run it from the repository (the
  `src` layout is importable from the repository root via `PYTHONPATH=src`
  or after `pip install -e .`).
