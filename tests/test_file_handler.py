"""Unit tests for masked CSV/TXT byte export builders."""

from utils.file_handler import build_masked_csv_bytes, build_masked_txt_bytes


def test_build_masked_csv_neutralizes_formula_injection():
    scan = {
        "masked_preview": {
            "headers": ["Note", "Email"],
            "rows": [{"cells": {"Note": "=CMD()", "Email": "r***@example.com"}}],
        }
    }
    raw = build_masked_csv_bytes(scan).decode("utf-8")
    assert "'=CMD()" in raw
    assert "r***@example.com" in raw


def test_build_masked_txt_bytes_joins_lines():
    scan = {"masked_preview": {"rows": [{"cells": {"Content": "line A masked"}}, {"cells": {"Content": "line B masked"}}]}}
    txt = build_masked_txt_bytes(scan).decode("utf-8")
    assert "line A masked" in txt and "line B masked" in txt


def test_purge_stale_uploads_zero_age(tmp_path):
    import os, time
    from utils.file_handler import purge_stale_uploads
    stale = tmp_path / "stale.csv"
    stale.write_text("a,b\n1,2\n", encoding="utf-8")
    old_ts = time.time() - 60
    os.utime(stale, (old_ts, old_ts))
    removed = purge_stale_uploads(tmp_path, max_age_minutes=0)
    assert removed >= 1
    assert not stale.exists()


def test_sanitize_csv_cell_keeps_safe_strings():
    from utils.security import sanitize_csv_cell
    assert sanitize_csv_cell("normal value") == "normal value"
    assert sanitize_csv_cell("=SUM(A1)").startswith("'")
