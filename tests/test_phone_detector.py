"""Unit tests for phone number detection and false-positive filtering."""

from scanner.phone_detector import detect_phones


def test_detects_domestic_and_international_phones():
    text = "Primary 9876543210, US (415) 555-0192, Intl +91 98201 44512"
    hits = detect_phones(text)
    values = [h["value"] for h in hits]
    assert "9876543210" in values
    assert "(415) 555-0192" in values
    assert "+91 98201 44512" in values


def test_ignores_dates_ips_and_numeric_salary_columns():
    assert detect_phones("2026-12-21 and 192.168.10.25") == []
    assert detect_phones("1200000000", column_hint="annual_salary") == []
    assert detect_phones("0000000000") == []


def test_accepts_standalone_10_digit_in_phone_column():
    hits = detect_phones("9123456780", column_hint="Phone")
    assert len(hits) == 1
    assert hits[0]["confidence"] >= 95


def test_detects_formatted_international_numbers():
    from scanner.phone_detector import detect_phones
    hits = detect_phones("Desk: +91 98765 43210 | Backup: +1 (415) 555-0198")
    assert len(hits) == 2


def test_ignores_short_ticket_numbers():
    from scanner.phone_detector import detect_phones
    assert detect_phones("Ticket 10428 closed in sprint 12") == []
