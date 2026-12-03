"""Accès et initialisation de la base SQLite."""

import os
import re
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import click
from flask import current_app, g
from werkzeug.security import generate_password_hash

DATABASE_FILENAME_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\.sqlite")


def get_database_path():
    """Returns the active SQLite file, following the persisted switch pointer."""
    pointer_path = current_app.config.get("ACTIVE_DATABASE_POINTER")
    if pointer_path:
        pointer = Path(pointer_path)
        if pointer.exists():
            filename = pointer.read_text(encoding="ascii").strip()
            if not DATABASE_FILENAME_PATTERN.fullmatch(filename):
                raise RuntimeError("Le pointeur de base de données est invalide.")
            return Path(current_app.config["DATABASE_DIRECTORY"]) / filename
    return Path(current_app.config["DATABASE"])


def get_db():
    """Retourne la connexion SQLite associée à la requête."""
    if "db" not in g:
        g.db = sqlite3.connect(get_database_path())
        g.db.row_factory = sqlite3.Row
        # Les clés étrangères et les attentes de verrouillage sont explicites.
        g.db.execute("PRAGMA foreign_keys = ON")
        g.db.execute("PRAGMA busy_timeout = 5000")
    return g.db


def close_db(_error=None):
    """Ferme la connexion à la fin de la requête."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def _ensure_schema_columns(connection):
    """Ajoute les colonnes manquantes et protège le rôle admin principal."""
    existing_cols = {
        row[1]
        for row in connection.execute("PRAGMA table_info(clients)").fetchall()
    }
    altered = False
    if "derniere_connexion" not in existing_cols:
        connection.execute(
            "ALTER TABLE clients ADD COLUMN derniere_connexion TEXT NOT NULL DEFAULT ''"
        )
        altered = True
    if "peut_imprimer" not in existing_cols:
        connection.execute(
            "ALTER TABLE clients ADD COLUMN peut_imprimer INTEGER NOT NULL DEFAULT 0 "
            "CHECK (peut_imprimer IN (0, 1))"
        )
        altered = True
    if "est_admin" not in existing_cols:
        connection.execute(
            "ALTER TABLE clients ADD COLUMN est_admin INTEGER NOT NULL DEFAULT 0 "
            "CHECK (est_admin IN (0, 1))"
        )
        altered = True

    base_admin_email = (
        os.environ.get("ADMIN_RECOVERY_EMAIL") or "sami.achour.tn@gmail.com"
    ).strip().lower()
    if base_admin_email:
        updated = connection.execute(
            "UPDATE clients SET est_admin = 1 WHERE lower(email) = ? AND est_admin = 0",
            (base_admin_email,),
        ).rowcount
        if updated:
            altered = True

    if altered:
        connection.commit()


def init_db():
    """Crée les tables à partir du schéma versionné avec le projet."""
    schema_path = Path(current_app.root_path) / "schema.sql"
    db = get_db()
    with schema_path.open(encoding="utf-8") as schema_file:
        db.executescript(schema_file.read())
    _ensure_schema_columns(db)


def initialize_database_file(database_path):
    """Initializes a standalone SQLite database using the application schema."""
    schema_path = Path(current_app.root_path) / "schema.sql"
    with schema_path.open(encoding="utf-8") as schema_file:
        schema = schema_file.read()

    connection = sqlite3.connect(database_path)
    try:
        connection.executescript(schema)
        _ensure_schema_columns(connection)
    finally:
        connection.close()


def create_database_backup(source_path, backup_path):
    """Creates a consistent SQLite backup without copying live WAL files."""
    source_path = Path(source_path)
    backup_path = Path(backup_path)
    if not source_path.is_file():
        raise FileNotFoundError(f"Base de données introuvable : {source_path}")

    backup_path.parent.mkdir(parents=True, exist_ok=True)
    with backup_path.open("xb"):
        pass

    try:
        source = sqlite3.connect(source_path, timeout=5)
        try:
            destination = sqlite3.connect(backup_path, timeout=5)
            try:
                source.backup(destination)
            finally:
                destination.close()
        finally:
            source.close()
    except (OSError, sqlite3.Error):
        backup_path.unlink(missing_ok=True)
        raise


def set_active_database(filename):
    """Atomically switches future requests to a database in the database folder."""
    if not DATABASE_FILENAME_PATTERN.fullmatch(filename):
        raise ValueError("Nom de fichier de base de données invalide.")

    database_path = Path(current_app.config["DATABASE_DIRECTORY"]) / filename
    if not database_path.is_file():
        raise FileNotFoundError(f"Base de données introuvable : {database_path}")

    pointer_path = current_app.config.get("ACTIVE_DATABASE_POINTER")
    if pointer_path:
        pointer = Path(pointer_path)
        pointer.parent.mkdir(parents=True, exist_ok=True)
        temporary_pointer = pointer.with_name(
            f".{pointer.name}.{secrets.token_hex(8)}.tmp"
        )
        try:
            with temporary_pointer.open("x", encoding="ascii") as pointer_file:
                pointer_file.write(filename)
            os.replace(temporary_pointer, pointer)
        finally:
            temporary_pointer.unlink(missing_ok=True)

    current_app.config["DATABASE"] = str(database_path)


def init_app(app):
    """Enregistre le nettoyage de connexion et les commandes CLI."""
    app.teardown_appcontext(close_db)
    app.cli.add_command(init_db_command)
    app.cli.add_command(set_admin_password_command)


@click.command("init-db")
def init_db_command():
    """Initialise la base configurée dans l'application."""
    init_db()
    click.echo("Base de données initialisée.")


@click.command("set-admin-password")
@click.option("--password", prompt=True, hide_input=True, confirmation_prompt=True)
def set_admin_password_command(password):
    """Définit et stocke le mot de passe administrateur haché en base."""
    if len(password) < 10 or len(password) > 128:
        raise click.ClickException(
            "Le mot de passe doit contenir entre 10 et 128 caractères."
        )
    init_db()
    db = get_db()
    db.execute(
        """
        UPDATE admin_auth
        SET password_hash = ?, updated_at = ?
        WHERE id = 1
        """,
        (
            generate_password_hash(password),
            datetime.now(timezone.utc).isoformat(timespec="seconds"),
        ),
    )
    db.commit()
    click.echo("Mot de passe administrateur enregistré en base de données.")
