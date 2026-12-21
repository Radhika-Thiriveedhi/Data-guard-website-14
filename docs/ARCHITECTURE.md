# DataGuard Architecture

DataGuard uses modular Flask blueprints (`main`, `upload`, `scan`, `preview`, `history`, `report`, `api`) backed by deterministic regex/Luhn detectors in `scanner/` and SQLite storage in `models/scan_model.py`.
