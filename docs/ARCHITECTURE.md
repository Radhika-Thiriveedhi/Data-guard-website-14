# DataGuard Architecture

DataGuard uses modular Flask blueprints (`main`, `upload`, `scan`, `preview`, `history`, `report`, `api`) backed by deterministic regex/Luhn detectors in `scanner/` and SQLite storage in `models/scan_model.py`.

## Persistence Layout

- `scans`: scan summary metadata, masked previews, and risk scores
- `scan_findings`: masked findings linked by foreign key with salted hashes
- `column_profiles`: per-column sensitivity metrics
- `custom_rules`: user-configured pattern rules
