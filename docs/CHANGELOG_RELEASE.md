# DataGuard v1.0.0 Release Notes

- Deterministic CSV/TXT leakage screening across email, phone, Luhn cards, SSN/PAN/tokens, keywords, and custom regex rules.
- Hardened HTTP response headers (`COOP`, `XFO`, `nosniff`), strict CSRF enforcement, zero `.innerHTML` JS sinks, and reusable Jinja macros.

## Analytics & QA

- Integrated `exposure_analytics.py` and `masking_metrics.py` with JSON endpoints.
- Verified via GitHub Actions CI, offline QA scripts, and comprehensive pytest suite.

## Release Status: Verified

All tests, static hygiene checks, and smoke verifications pass.
