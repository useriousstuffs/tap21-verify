# Contributing to tap21-verify

Thanks for helping improve `tap21-verify`. Bug reports, conformance
findings, documentation fixes and focused pull requests are welcome.

For security vulnerabilities, **do not open a public issue**; follow
[SECURITY.md](SECURITY.md).

## Ground rules

- The package has **zero runtime dependencies** and supports Python 3.10+.
  Do not add a runtime dependency; dev-only tools belong in the `dev`
  optional dependency group.
- `poc/` and `vectors/tap-21/` are frozen Day-1 artifacts pinned to an
  upstream commit and checksums. Do not modify them. If the TAP-21
  specification or vectors need to be re-pinned, that is a separate,
  explicitly scoped change.
- Untrusted proof material (RLP, trie nodes, proof answers, words, layout
  words) must raise only subclasses of `Reject`; operational failures use
  the other `Tap21Error` branches. See [docs/robustness.md](docs/robustness.md).
- The test suite is offline. Outbound sockets are blocked for the whole
  session (`tests/conftest.py`), and live RPC must never become a test or
  CI acceptance gate.

## Development setup

```sh
python -m venv .venv
# Windows: .venv\Scripts\activate    POSIX: source .venv/bin/activate
python -m pip install -e .[dev]
```

## Checks before opening a pull request

```sh
ruff check src tests scripts
mypy src
python -m pytest --cov=tap21_verify --cov-report=term-missing
python -m build
```

The full pytest run takes a couple of minutes; the suite is also run in CI
on Ubuntu and Windows across Python 3.10–3.13. Coverage has a 95 % floor
(branch coverage is enabled).

Useful shortcuts while iterating:

```sh
python -m pytest tests/test_decode.py -q
python -m pytest -k "trie or rlp" -q
```

## Adding a conformance check or test vector

- Fixtures in `tests/` are synthetic and offline. Reuse the helpers in
  `tests/helpers.py` where possible.
- Negative vectors belong next to the module they exercise, with an
  explicit assertion on the error class (and message fragment).
- If you change report, capture or CLI behavior, update
  `schema/report-v1.json` or `schema/capture-v1.json` only for additive,
  backwards-compatible changes, and note the change in `CHANGELOG.md`.

## Pull requests

- Keep changes focused and explain the "why" in the description.
- Add or update tests for behavior changes; update docs and
  `CHANGELOG.md` under `Unreleased` when user-visible behavior changes.
- Fill in the pull request template checklist.
- By submitting a contribution you agree it is licensed under the MIT
  License (see [LICENSE](LICENSE)).

## Releases (maintainers)

1. Update `src/tap21_verify/_version.py` and `CHANGELOG.md`.
2. Tag the commit `vX.Y.Z` and publish a GitHub Release for that tag.
3. The `Release` workflow checks that the tag matches the package
   version, builds the sdist and wheel, smoke-tests the wheel offline and
   publishes to PyPI through trusted publishing (GitHub OIDC, environment
   `pypi`). No PyPI token is stored in the repository.
