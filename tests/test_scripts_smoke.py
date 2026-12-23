"""Tests confirming offline QA scripts pass cleanly."""

from scripts.check_quality import find_duplicate_windows, run_hygiene_checks


def test_static_hygiene_checks_are_clean():
    assert run_hygiene_checks() == []
    assert find_duplicate_windows({".html"}, 35) == 0


def test_platform_smoke_runner_succeeds():
    from scripts.verify_platform import run_smoke_verification
    res = run_smoke_verification()
    assert res["ok"] is True
    assert res["total_findings"] >= 2


def test_collect_quality_report_structure():
    from scripts.check_quality import collect_quality_report
    rep = collect_quality_report()
    assert rep["issues"] == []
    assert rep["html_dupes"] == 0


def test_smoke_verifies_analytics_routes():
    from scripts.verify_platform import run_smoke_verification
    res = run_smoke_verification()
    assert res.get("analytics_checked") is True
