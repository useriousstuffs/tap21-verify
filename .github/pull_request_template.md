## Summary

<!-- What changed and why. Link the issue or TAP section if relevant. -->

## Checklist

- [ ] Tests added or updated for behavior changes
- [ ] `ruff check src tests scripts` passes
- [ ] `mypy src` passes
- [ ] `python -m pytest --cov=tap21_verify --cov-report=term-missing` passes offline
- [ ] Docs and `CHANGELOG.md` updated for user-visible changes
- [ ] `poc/` and `vectors/tap-21/` are unchanged (or the PR explains why not)
- [ ] No runtime dependencies added; live RPC is not required by tests or CI
- [ ] Contribution is submitted under the MIT License
