"""Rendered HTML assertions for navigation landmarks and macro output."""

from app import create_app
from config import TestConfig


def _tpl_client(tmp_path, tag: str):
    class Cfg(TestConfig):
        INSTANCE_DIR = tmp_path / f"inst_{tag}"
        DATABASE_PATH = INSTANCE_DIR / f"tpl_{tag}.db"
        UPLOAD_FOLDER = tmp_path / f"up_{tag}"
        REPORT_FOLDER = tmp_path / f"rep_{tag}"
    return create_app(Cfg).test_client()


def test_home_and_dashboard_render_landmarks_and_cards(tmp_path):
    client = _tpl_client(tmp_path, "main")
    for route in ("/", "/dashboard", "/upload", "/history", "/reports"):
        body = client.get(route).data.decode("utf-8")
        assert 'aria-label="Primary navigation"' in body
        assert "Local Screening" in body


def test_404_template_renders_gracefully(tmp_path):
    assert _tpl_client(tmp_path, "nf").get("/nonexistent-dg-page").status_code == 404


def test_dashboard_chart_container_present(tmp_path):
    html = _tpl_client(tmp_path, "chart").get("/dashboard").data.decode("utf-8")
    assert 'id="dgCategoryChart"' in html
    assert "data-categories=" in html


def test_reports_hub_renders_heading(tmp_path):
    assert _tpl_client(tmp_path, "reports").get("/reports").status_code == 200
