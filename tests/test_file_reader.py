"""Unit tests for local CSV and TXT ingestion in scanner.file_reader."""

from scanner.file_reader import read_uploaded_file


def test_read_uploaded_csv_returns_headers_and_rows(tmp_path):
    p = tmp_path / "team.csv"
    p.write_text("Name,City\nAsha,Pune\nDev,Kochi\n", encoding="utf-8")
    parsed = read_uploaded_file(p, file_type="csv")
    assert parsed.file_type == "csv"
    assert parsed.headers == ["Name", "City"]
    assert parsed.row_count == 2


def test_read_uploaded_txt_preserves_lines(tmp_path):
    p = tmp_path / "notes.txt"
    p.write_text("first line\nsecond line\n", encoding="utf-8")
    parsed = read_uploaded_file(p, file_type="txt", max_rows=5)
    assert parsed.file_type == "txt"
    assert parsed.row_count == 2
