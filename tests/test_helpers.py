"""Unit tests for Jinja presentation helpers and PDF generation."""

from utils.helpers import format_timestamp, risk_badge_class


def test_risk_badge_and_timestamp_filters():
    assert risk_badge_class("High") == "dg-badge-high"
    assert risk_badge_class("Clean") == "dg-badge-low"
    assert "2026" in format_timestamp("2026-12-21T10:00:00+00:00")
