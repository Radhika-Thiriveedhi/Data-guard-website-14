"""Persistence tests for SQLite ScanModel and CustomRuleModel."""

from app import create_app
from config import TestConfig
from models.scan_model import CustomRuleModel, ScanModel


def _model_app(tmp_path, tag: str = "a"):
    class Cfg(TestConfig):
        INSTANCE_DIR = tmp_path / f"instance_{tag}"
        DATABASE_PATH = INSTANCE_DIR / f"model_{tag}.db"
        UPLOAD_FOLDER = tmp_path / f"uploads_{tag}"
        REPORT_FOLDER = tmp_path / f"reports_{tag}"
    return create_app(Cfg)


def test_custom_rule_lifecycle_and_dashboard_metrics(tmp_path):
    app = _model_app(tmp_path, "lifecycle")
    with app.app_context():
        rule_id = CustomRuleModel.create_rule("Internal ID", r"\bINT-\d{4}\b", "Medium", "Internal tag")
        assert CustomRuleModel.toggle_rule(rule_id) == 0
        assert CustomRuleModel.delete_rule(rule_id) is True
        metrics = ScanModel.get_dashboard_metrics()
        assert metrics["total_scans"] == 0


def test_delete_missing_scan_returns_false(tmp_path):
    app = _model_app(tmp_path, "missing")
    with app.app_context():
        assert ScanModel.delete_scan(99999) is False
