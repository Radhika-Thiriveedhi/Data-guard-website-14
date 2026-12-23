# DataGuard API Reference

- `GET /api/health` — Readiness check and safe runtime posture summary.
- `GET /api/metrics/overview` — Aggregate scan KPI counts and rule totals.
- `GET /api/scans` — Query scans filtered by risk level, file type, or filename.

## Detailed Endpoints

- `GET /api/scans/<id>` — Masked summary record for one scan.
- `GET /api/scans/<id>/findings` — Masked finding rows with query filters.
- `GET /api/scans/<id>/columns` — Column sensitivity profiles.
- `GET /api/diagnostics` — Built-in detector rule inventory.
- `POST /api/test-rule` — Dry-run custom regex matcher (CSRF required).

## Exposure Analytics Endpoints

- `GET /api/analytics/exposure` — Workspace-wide exposure breakdown & density snapshot.
- `GET /api/scans/<id>/exposure` — Per-scan density and hotspot ranking.

## Masking Audit Endpoints

- `GET /api/analytics/masking` — Workspace upload purge & masking mode metrics.
- `GET /api/scans/<id>/masking-audit` — Per-scan completeness & remediation queue.
