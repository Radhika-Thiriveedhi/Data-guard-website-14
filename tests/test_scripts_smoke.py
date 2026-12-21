"""Tests confirming offline QA scripts pass cleanly."""

from scripts.check_quality import find_duplicate_windows, run_hygiene_checks


def test_static_hygiene_checks_are_clean():
    assert run_hygiene_checks() == []
    assert find_duplicate_windows({".html"}, 35) == 0
