"""Application Flask de gestion des rendez-vous."""

import os
from pathlib import Path

from flask import Flask

from database import init_app
from routes import bp


def create_app(test_config=None):
    """Construit l'application et configure ses composants."""
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY") or os.urandom(32),
        ADMIN_PASSWORD=os.environ.get("ADMIN_PASSWORD"),
        SMTP_CREDENTIALS_KEY=os.environ.get("SMTP_CREDENTIALS_KEY"),
        PASSWORD_RESET_BASE_URL=os.environ.get("PASSWORD_RESET_BASE_URL"),
        SMTP_TIMEOUT=10,
        DATABASE=str(Path(app.instance_path) / "rdv.sqlite"),
        DATABASE_DIRECTORY=str(Path(app.instance_path) / "databases"),
        DATABASE_BACKUP_DIRECTORY=str(Path(app.instance_path) / "backups"),
        ACTIVE_DATABASE_POINTER=str(Path(app.instance_path) / "active_database.txt"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE") == "1",
    )

    if test_config is not None:
        app.config.update(test_config)
        if "DATABASE" in test_config and "ACTIVE_DATABASE_POINTER" not in test_config:
            app.config["ACTIVE_DATABASE_POINTER"] = None

    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    init_app(app)
    app.register_blueprint(bp)
    return app


app = create_app()


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
