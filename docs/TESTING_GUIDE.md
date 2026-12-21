# Testing & QA Guide

Run the complete test suite locally inside isolated temporary SQLite directories:

```bash
python -m pytest -v
```

## Offline Verification Scripts

```bash
python scripts/check_quality.py
python scripts/verify_platform.py
```
