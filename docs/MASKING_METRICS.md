# Column Risk & Masking Completeness Metrics

`scanner/masking_metrics.py` measures two operational safeguards: whether every recorded finding holds both a masked value and a salted hash digest, and whether staged upload files were purged cleanly.

## Badge Thresholds

- `Critical` (`>= 70`), `Moderate` (`40-69`), `Guarded` (`1-39`), `Clean` (`0`).
- APIs: `GET /api/analytics/masking` and `GET /api/scans/<id>/masking-audit`.

## Verification Status

Covered by unit, integration, and security header checks in `tests/test_masking_metrics.py`.
