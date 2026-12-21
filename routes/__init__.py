"""Blueprint registration for DataGuard."""

from __future__ import annotations

from flask import Flask

from .history_routes import history_bp
from .main_routes import main_bp
from .preview_routes import preview_bp
from .report_routes import report_bp
from .scan_routes import scan_bp
from .api_routes import api_bp
from .upload_routes import upload_bp


def register_blueprints(app: Flask) -> None:
    """Register all modular route blueprints onto the Flask app."""
    app.register_blueprint(main_bp)
    app.register_blueprint(upload_bp)
    app.register_blueprint(scan_bp)
    app.register_blueprint(preview_bp)
    app.register_blueprint(history_bp)
    app.register_blueprint(report_bp)
    app.register_blueprint(api_bp)
