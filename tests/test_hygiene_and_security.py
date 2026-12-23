"""Repository-wide hygiene, WSGI, and security baseline assertions."""

from pathlib import Path
from scripts.check_quality import collect_quality_report
import wsgi

ROOT = Path(__file__).resolve().parent.parent


def test_repo_hygiene_and_duplication_zero():
    rep = collect_quality_report()
    assert rep["issues"] == []
    assert rep["code_dupes"] == 0
    assert rep["html_dupes"] == 0


def test_wsgi_application_instance_valid():
    assert wsgi.application is not None
    assert wsgi.application.url_map is not None


def test_sample_datasets_present():
    samples = {p.name for p in (ROOT / "sample_data").glob("*")}
    assert {"sample_customers.csv", "sample_employees.csv", "sample_notes.txt"}.issubset(samples)
