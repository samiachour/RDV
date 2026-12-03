"""SMTP email delivery and encrypted SMTP credential handling."""

import smtplib
import ssl
from email.message import EmailMessage

from cryptography.fernet import Fernet, InvalidToken
from flask import current_app

from database import get_db


class MailDeliveryError(RuntimeError):
    """Raised when SMTP settings are invalid or an email cannot be sent."""


def _fernet():
    """Builds the encryption helper from the key kept outside the database."""
    key = current_app.config.get("SMTP_CREDENTIALS_KEY")
    if not key:
        raise MailDeliveryError(
            "La clé SMTP_CREDENTIALS_KEY n'est pas configurée."
        )
    try:
        return Fernet(key.encode("ascii"))
    except (UnicodeEncodeError, ValueError) as error:
        raise MailDeliveryError("La clé de chiffrement SMTP est invalide.") from error


def encrypt_smtp_password(password):
    """Encrypts an SMTP password before it is stored in SQLite."""
    return _fernet().encrypt(password.encode("utf-8")).decode("ascii")


def _decrypt_smtp_password(encrypted_password):
    try:
        return _fernet().decrypt(encrypted_password.encode("ascii")).decode("utf-8")
    except (InvalidToken, UnicodeDecodeError, UnicodeEncodeError) as error:
        raise MailDeliveryError(
            "Impossible de déchiffrer le mot de passe SMTP."
        ) from error


def _send_message(message):
    """Delivers an email with the SMTP settings configured by the administrator."""
    settings = get_db().execute(
        """
        SELECT smtp_host, smtp_port, smtp_username, smtp_password_chiffre, mail_from
        FROM parametres_mailing
        WHERE id = 1
        """
    ).fetchone()
    if settings is None or not settings["smtp_host"] or not settings["mail_from"]:
        raise MailDeliveryError("Les paramètres de messagerie ne sont pas configurés.")

    username = settings["smtp_username"]
    encrypted_password = settings["smtp_password_chiffre"]
    if bool(username) != bool(encrypted_password):
        raise MailDeliveryError(
            "Le nom d'utilisateur et le mot de passe SMTP doivent être configurés ensemble."
        )
    password = (
        _decrypt_smtp_password(encrypted_password) if encrypted_password else None
    )

    message["From"] = settings["mail_from"]
    try:
        with smtplib.SMTP(
            settings["smtp_host"],
            settings["smtp_port"],
            timeout=current_app.config["SMTP_TIMEOUT"],
        ) as server:
            server.ehlo()
            server.starttls(context=ssl.create_default_context())
            server.ehlo()
            if username:
                server.login(username, password)
            refused_recipients = server.send_message(message)
            if refused_recipients:
                raise MailDeliveryError(
                    "Le serveur SMTP a refusé le destinataire du message."
                )
    except (OSError, smtplib.SMTPException, ValueError) as error:
        raise MailDeliveryError("L'envoi du message par SMTP a échoué.") from error


def send_confirmation_email(recipient, client_name, slot_date, start_time, end_time):
    """Sends a plain-text booking confirmation."""
    message = EmailMessage()
    message["Subject"] = "Confirmation de votre créneau de tirage des examens"
    message["To"] = recipient
    message.set_content(
        f"Bonjour {client_name},\n\n"
        "Votre créneau de tirage des examens est confirmé :\n"
        f"Date : {slot_date}\n"
        f"Horaire : {start_time} - {end_time}\n\n"
        "Merci."
    )
    _send_message(message)


def send_password_reset_email(recipient, reset_url):
    """Sends a password-reset link to a registered teacher."""
    message = EmailMessage()
    message["Subject"] = "Réinitialisation de votre mot de passe"
    message["To"] = recipient
    message.set_content(
        "Une demande de réinitialisation du mot de passe de votre compte "
        "enseignant a été reçue.\n\n"
        "Pour choisir un nouveau mot de passe, ouvrez ce lien (valable une "
        "heure) :\n"
        f"{reset_url}\n\n"
        "Si vous n'êtes pas à l'origine de cette demande, ignorez ce message."
    )
    _send_message(message)


def send_admin_password_reset_email(recipient, reset_url):
    """Sends a one-time password-reset link to the administrator recovery email."""
    message = EmailMessage()
    message["Subject"] = "Réinitialisation du mot de passe administrateur"
    message["To"] = recipient
    message.set_content(
        "Une demande de réinitialisation du mot de passe administrateur "
        "de l'application RDV a été reçue.\n\n"
        "Pour choisir un nouveau mot de passe administrateur, ouvrez ce lien "
        "(valable une heure) :\n"
        f"{reset_url}\n\n"
        "Si vous n'êtes pas à l'origine de cette demande, ignorez ce message."
    )
    _send_message(message)
