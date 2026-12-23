# DataGuard — Sensitive Data Leakage Scanner

DataGuard is a local Python Flask web application for screening CSV and TXT files before sharing or exporting them. It detects potentially sensitive information—including email addresses, phone numbers, government/payment ID patterns, credential assignments, and organization-specific regex rules—masks exposed values in previews and exports, scores column and file risk, and produces privacy screening PDF reports.

All scanning executes locally on your machine without paid APIs, external AI services, or cloud uploads.

## Key Features

- **CSV & TXT Screening**: Parses delimited CSV exports with `pandas` (with resilient encoding and delimiter detection) and scans plain-text `.txt` notes line by line.
- **Multi-Category Detection**:
  - **Email Addresses** (webmail vs. corporate domains, skips image asset filenames)
  - **Phone Numbers** (international E.164, parenthesized, separated, and 10-digit formats with date/IP/numeric false-positive filtering)
  - **Structured IDs & Tokens** (US SSN, Luhn-validated payment cards, PAN, Aadhaar-format IDs, AWS/API token prefixes, JWTs, labeled IDs)
  - **Suspicious Keywords & Inline Credentials** (`password=...`, `api_key=...`, `secret=...`, plus financial/compliance markers)
  - **Custom Organization Rules** (create, dry-run test, pause/resume, and remove custom regex rules stored in SQLite)
- **Column Risk Profiling & Heatmap**: Flags columns containing sensitive values, boosts scores for mixed-content columns, and renders a row-by-column risk heatmap.
- **Before & After Comparison + Masked Downloads**: Inspect side-by-side privacy-safe exposure footprints vs. masked values, and download sanitized `.csv` or `.txt` files.
- **Duplicate Exposure Detection**: Tracks repeated sensitive values across rows using keyed SHA-256 fingerprints—never storing raw values.
- **ReportLab PDF & JSON Reports**: Generates formatted PDF privacy screening reports and masked JSON audit summaries.
- **Security & Retention Controls**: Validates extensions, rejects binary disguises, enforces upload size limits, applies CSRF protection and security headers, and purges temporary raw uploads immediately after scanning by default.

## Tech Stack

- **Backend**: Python 3.11+, Flask 3.0, Werkzeug 3.0
- **Data Processing**: Pandas 2.1, Python `re`
- **Database**: SQLite (`instance/dataguard.db`)
- **Reporting**: ReportLab 4.5
- **Frontend**: HTML5, CSS3, Bootstrap 5, Vanilla JavaScript

## Project Structure

```text
DataGuard/
├── app.py
├── config.py
├── requirements.txt
├── pytest.ini
├── database/
│   ├── __init__.py
│   └── db.py
├── scanner/
│   ├── __init__.py
│   ├── file_reader.py
│   ├── data_scanner.py
│   ├── email_detector.py
│   ├── phone_detector.py
│   ├── id_detector.py
│   ├── keyword_detector.py
│   ├── column_analyzer.py
│   ├── risk_analyzer.py
│   ├── data_masker.py
│   └── scan_engine.py
├── routes/
│   ├── __init__.py
│   ├── main_routes.py
│   ├── upload_routes.py
│   ├── scan_routes.py
│   ├── preview_routes.py
│   ├── history_routes.py
│   └── report_routes.py
├── models/
│   ├── __init__.py
│   └── scan_model.py
├── utils/
│   ├── __init__.py
│   ├── file_handler.py
│   ├── validators.py
│   ├── helpers.py
│   └── security.py
├── templates/
├── static/
├── sample_data/
├── tests/
├── uploads/
├── generated_reports/
└── instance/
```

## Quick Start

```bash
cd DataGuard
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000` in your browser. You can upload your own `.csv` / `.txt` files or run one-click scans on the bundled datasets inside `sample_data/`.

## Running Tests

```bash
pytest
```

## Privacy & Screening Disclaimer

DataGuard never stores raw sensitive values in SQLite scan history, UI findings logs, or generated PDF/JSON reports. Detection is pattern-based and can produce false positives or miss unfamiliar formats; treat DataGuard as a preventive screening aid rather than a formal guarantee of regulatory compliance.

## JSON API Endpoints

- `GET /api/health` & `GET /api/diagnostics`
- `GET /api/metrics/overview` & `GET /api/scans`
- See [docs/API_REFERENCE.md](docs/API_REFERENCE.md) for payload schemas.

## Documentation Index

- [Architecture](docs/ARCHITECTURE.md)
- [Security Controls](docs/SECURITY.md)
- [Testing Guide](docs/TESTING_GUIDE.md)

## Quality & Continuous Integration

Every pull request is gated by pytest, static hygiene/duplication scanning (`scripts/check_quality.py`), and offline Flask smoke checks (`scripts/verify_platform.py`).

## Analytics Modules

- Exposure density & PII distribution (`GET /api/analytics/exposure`) — [docs/EXPOSURE_ANALYTICS.md](docs/EXPOSURE_ANALYTICS.md)
- Masking completeness & remediation queues (`GET /api/analytics/masking`) — [docs/MASKING_METRICS.md](docs/MASKING_METRICS.md)
- [Contributor Ownership](docs/CONTRIBUTORS.md) & [Contribution Guide](docs/CONTRIBUTING_GUIDE.md)

## Release Baseline

Version `1.0.0` — Offline-verified CSV & TXT privacy screening platform.
