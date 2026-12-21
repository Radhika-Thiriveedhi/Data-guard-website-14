# Exposure Density & Category Breakdown Analytics

`scanner/exposure_analytics.py` quantifies PII distribution across categories (`email`, `phone`, `id`, `keyword`, `custom`), average findings per row, and column sensitivity hotspots.

## Density Thresholds

- `Critical`: `>= 1.0` findings per row
- `Elevated`: `>= 0.35` findings per row
- `Low`: `< 0.35` findings per row

Exposed endpoints: `GET /api/analytics/exposure` and `GET /api/scans/<id>/exposure`.
