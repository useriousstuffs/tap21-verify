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
exit code (0 proven, 2 unavailable, 3 mismatch). Any transport or
configuration error is reported on stderr and exits 1.

## What it does not do

- It does not modify the network, submit transactions, or write captures
  unless `--save-capture` is passed.
- It does not install the package; run it from the repository (the
  `src` layout is importable from the repository root via `PYTHONPATH=src`
  or after `pip install -e .`).
