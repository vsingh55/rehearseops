# Contributing to RehearseOps

Thank you for your interest in contributing to **RehearseOps**!

Everyone participating in this project is expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Development Setup

```bash
git clone https://github.com/vsingh55/rehearseops.git
cd rehearseops
uv sync --dev
uv run ruff check .
uv run mypy src
uv run pytest -v
```

## Pull Requests

1. Open an issue describing the bug or feature before large refactors.
2. Add or update unit tests using the deterministic in-memory fake client (`src/rehearseops/fake.py`) so CI verifies changes without requiring a live Virtax cluster.
3. Ensure `ruff check`, `ruff format --check`, `mypy src`, and `pytest` all pass.
4. Keep commits focused and never commit keys, databases, or `.env` files.

## License

By contributing to RehearseOps, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE).
