# Engineering Contribution Guide

- Keep pull requests small, modular, and strictly tested with `pytest`.
- Extract repeated UI or Python patterns into macros or helpers.
- Never commit raw PII samples, secrets, or generated SQLite databases.

## Pre-PR Verification

Run `python -m pytest -q && python scripts/check_quality.py` before pushing a feature branch.
