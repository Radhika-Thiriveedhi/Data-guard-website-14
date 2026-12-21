# Phase 1 Changelog

- Hardened HTTP headers with `Cross-Origin-Opener-Policy: same-origin` and strict redirect guards.
- Eliminated unsafe `.innerHTML` writes in `static/js/dashboard.js`.
- Extracted reusable Jinja macros in `templates/_macros.html`.

## Diagnostics & Tests

- Added `/api/health`, `/api/metrics/overview`, `/api/scans*`, `/api/rules`, and `/api/diagnostics`.
- Added scanner diagnostics, redaction policy, and structural batch verifier modules with pytest coverage.

## Status: Verified

Phase 1 modules, JSON API routes, and template macros verified.
