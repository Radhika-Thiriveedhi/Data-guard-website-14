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
