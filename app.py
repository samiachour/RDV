"""Application Flask de gestion des rendez-vous."""

import os
from pathlib import Path

from flask import Flask

from database import init_app
from routes import bp


def read_secret_file(environment_variable):
    """Lit un secret depuis le fichier indiqué par une variable d'environnement."""
    secret_path = os.environ.get(environment_variable)
    if not secret_path:
        return None

    try:
        secret = Path(secret_path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None

    secret = secret.rstrip("\r\n")
    return secret or None


def create_app(test_config=None):
    """Construit l'application et configure ses composants."""
    app = Flask(__name__, instance_relative_config=True)
    admin_password = read_secret_file("ADMIN_PASSWORD_FILE")
    if admin_password is None:
        admin_password = os.environ.get("ADMIN_PASSWORD")

    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY") or os.urandom(32),
        ADMIN_PASSWORD=admin_password,
        ADMIN_RECOVERY_EMAIL=(
            os.environ.get("ADMIN_RECOVERY_EMAIL") or "sami.achour.tn@gmail.com"
        ),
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
