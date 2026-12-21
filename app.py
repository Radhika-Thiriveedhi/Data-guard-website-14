"""Flask application factory and entrypoint for DataGuard."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Type

from flask import Flask, abort, flash, redirect, render_template, request, url_for
from werkzeug.exceptions import RequestEntityTooLarge

from config import Config
from database.db import close_db, init_db
from routes import register_blueprints
from utils.helpers import (
    category_label,
    format_bytes,
    format_timestamp,
    risk_badge_class,
)
from utils.security import (
    apply_security_headers,
    generate_csrf_token,
    validate_csrf_token,
)


def create_app(config_class: Type[Config] | Config = Config) -> Flask:
    """Create and configure the DataGuard Flask application."""
    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )
    app.config.from_object(config_class)
    app.config.setdefault("CSRF_ENABLED", True)

    for folder_key in ("INSTANCE_DIR", "UPLOAD_FOLDER", "REPORT_FOLDER"):
        Path(app.config[folder_key]).mkdir(parents=True, exist_ok=True)

    init_db(app.config["DATABASE_PATH"])
    app.teardown_appcontext(close_db)

    register_blueprints(app)

    @app.before_request
    def verify_csrf_on_post():
        if request.method == "POST" and app.config.get("CSRF_ENABLED", True):
            submitted = (
                request.form.get("csrf_token")
                or request.headers.get("X-CSRFToken")
            )
            if not validate_csrf_token(submitted):
                abort(403, description="Invalid or missing CSRF security token.")

    @app.after_request
    def add_security_headers(response):
        return apply_security_headers(response)

    @app.context_processor
    def inject_globals():
        return {
            "app_name": app.config["APP_NAME"],
            "app_tagline": app.config["APP_TAGLINE"],
            "csrf_token": generate_csrf_token,
        }

    app.jinja_env.filters["format_bytes"] = format_bytes
    app.jinja_env.filters["format_timestamp"] = format_timestamp
    app.jinja_env.filters["risk_badge_class"] = risk_badge_class
    app.jinja_env.filters["category_label"] = category_label

    @app.errorhandler(404)
    def page_not_found(_error):
        return render_template("404.html"), 404

    @app.errorhandler(413)
    @app.errorhandler(RequestEntityTooLarge)
    def file_too_large(_error):
        limit_mb = round(app.config["MAX_CONTENT_LENGTH"] / (1024 * 1024), 1)
        flash(f"Upload rejected: file exceeds the {limit_mb} MB size limit.", "danger")
        return redirect(url_for("upload.upload_file"))

    return app


app = create_app()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="127.0.0.1", port=port, debug=False)
