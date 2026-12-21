"""Unit tests for pre-scan CSV/TXT structural verifier."""

from scanner.batch_verifier import inspect_csv_structure, inspect_txt_lines


def test_inspect_csv_structure_detects_ragged_and_valid_tables():
    good = inspect_csv_structure("Name,Email\nAlice,a@example.com\n")
    assert good["valid"] is True
    assert good["row_count"] == 1
    assert good["ragged_rows"] == 0

    ragged = inspect_csv_structure("Name,Email\nOnlyOneCell\n")
    assert ragged["valid"] is False
    assert ragged["ragged_rows"] == 1


def test_inspect_txt_lines_counts_empty_vs_populated():
    stats = inspect_txt_lines("line 1\n\nline 2\n")
    assert stats["total_lines"] == 3
    assert stats["non_empty_lines"] == 2
    assert stats["blank_lines"] == 1


def test_inspect_csv_empty_input():
    res = inspect_csv_structure("   ")
    assert res["valid"] is False
    assert res["row_count"] == 0
