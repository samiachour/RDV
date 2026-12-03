"""Tests fonctionnels des parcours essentiels de l'application."""

import os
import re
import sqlite3
import tempfile
import unittest
from datetime import date, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from app import create_app
from cryptography.fernet import Fernet
from database import get_database_path, get_db, init_db
from mailer import (
    MailDeliveryError,
    encrypt_smtp_password,
    send_confirmation_email,
    send_password_reset_email,
)


class RDVApplicationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temp_dir.name) / "test.sqlite"
        self.encryption_key = Fernet.generate_key().decode("ascii")
        self.app = create_app(
            {
                "TESTING": True,
                "DATABASE": str(self.database_path),
                "DATABASE_DIRECTORY": str(Path(self.temp_dir.name) / "databases"),
                "DATABASE_BACKUP_DIRECTORY": str(
                    Path(self.temp_dir.name) / "backups"
                ),
                "ACTIVE_DATABASE_POINTER": str(
                    Path(self.temp_dir.name) / "active_database.txt"
                ),
                "ADMIN_PASSWORD": "Mot-de-passe-éprouvé",
                "SECRET_KEY": "test-key",
                "SMTP_CREDENTIALS_KEY": self.encryption_key,
            }
        )
        with self.app.app_context():
            init_db()
        self.client = self.app.test_client()
        self.customer_clients = {}

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_admin_password_is_loaded_from_secret_file(self):
        secret_file = Path(self.temp_dir.name) / "admin_password"
        secret_file.write_text("Mot-depuis-le-fichier\n", encoding="utf-8")

        with patch.dict(
            os.environ,
            {
                "ADMIN_PASSWORD": "Mot-depuis-l-environnement",
                "ADMIN_PASSWORD_FILE": str(secret_file),
            },
            clear=False,
        ):
            app = create_app({"TESTING": True, "SECRET_KEY": "test-key"})

        self.assertEqual(app.config["ADMIN_PASSWORD"], "Mot-depuis-le-fichier")

    def test_admin_password_falls_back_to_environment_when_file_is_missing(self):
        missing_file = Path(self.temp_dir.name) / "missing_admin_password"

        with patch.dict(
            os.environ,
            {
                "ADMIN_PASSWORD": "Mot-depuis-l-environnement",
                "ADMIN_PASSWORD_FILE": str(missing_file),
            },
            clear=False,
        ):
            app = create_app({"TESTING": True, "SECRET_KEY": "test-key"})

        self.assertEqual(
            app.config["ADMIN_PASSWORD"], "Mot-depuis-l-environnement"
        )

    def _csrf_token(self, response):
        match = re.search(rb'name="_csrf_token" value="([^"]+)"', response.data)
        self.assertIsNotNone(match)
        return match.group(1).decode("ascii")

    def _login_admin(self):
        page = self.client.get("/admin")
        response = self.client.post(
            "/admin",
            data={
                "_csrf_token": self._csrf_token(page),
                "password": "Mot-de-passe-éprouvé",
            },
        )
        self.assertEqual(response.status_code, 302)

    def _create_slot(self, start="09:00", day_offset=10):
        page = self.client.get("/admin/tableau-de-bord")
        return self.client.post(
            "/admin/creneaux",
            data={
                "_csrf_token": self._csrf_token(page),
                "date": (date.today() + timedelta(days=day_offset)).isoformat(),
                "heure_debut": start,
            },
            follow_redirects=True,
        )

    def _reserve(self, slot_id, email):
        customer = self.customer_clients.get(email.lower())
        if customer is None:
            customer = self._register_client(email)

        form_page = customer.get(f"/reserver/{slot_id}")
        with patch("routes.send_confirmation_email"):
            return customer.post(
                f"/reserver/{slot_id}",
                data={"_csrf_token": self._csrf_token(form_page)},
            )

    def _register_client(self, email, password="Mot-de-passe-client"):
        customer = self.app.test_client()
        page = customer.get("/inscription")
        response = customer.post(
            "/inscription",
            data={
                "_csrf_token": self._csrf_token(page),
                "nom": "Dupont",
                "prenom": "Camille",
                "email": email,
                "password": password,
                "password_confirmation": password,
            },
        )
        self.assertEqual(response.status_code, 302)
        self.customer_clients[email.lower()] = customer
        return customer

    def _update_settings(self, max_reservations, duration):
        page = self.client.get("/admin/tableau-de-bord")
        return self.client.post(
            "/admin/parametres",
            data={
                "_csrf_token": self._csrf_token(page),
                "reservations_max_par_email": str(max_reservations),
                "duree_creneau_minutes": str(duration),
            },
            follow_redirects=True,
        )

    def _update_mail_settings(self, **overrides):
        page = self.client.get("/admin/tableau-de-bord")
        data = {
            "_csrf_token": self._csrf_token(page),
            "smtp_host": "smtp.example.test",
            "smtp_port": "587",
            "smtp_username": "mailer",
            "smtp_password": "smtp-password",
            "mail_from": "rdv@example.test",
        }
        data.update(overrides)
        return self.client.post(
            "/admin/parametres/mailing",
            data=data,
            follow_redirects=True,
        )

    def test_booking_removes_slot_from_public_availability(self):
        self._login_admin()
        self._create_slot()

        page = self.client.get("/")
        self.assertIn(b"09:00", page.data)
        result = self._reserve(1, "camille@example.com")
        self.assertIn(
            "Votre créneau de tirage des examens est confirmé".encode(),
            result.data,
        )
        self.assertNotIn(b"09:00", self.client.get("/").data)

    def test_booking_sends_confirmation_email(self):
        self._login_admin()
        self._create_slot()
        customer = self._register_client("camille@example.com")
        form_page = customer.get("/reserver/1")

        with patch("routes.send_confirmation_email") as send_email:
            response = customer.post(
                "/reserver/1",
                data={"_csrf_token": self._csrf_token(form_page)},
            )

        self.assertIn("e-mail de confirmation a été envoyé".encode(), response.data)
        send_email.assert_called_once_with(
            "camille@example.com",
            "Camille Dupont",
            (date.today() + timedelta(days=10)).isoformat(),
            "09:00",
            "09:30",
        )

    def test_email_failure_is_visible_without_losing_reservation(self):
        self._login_admin()
        self._create_slot()
        customer = self._register_client("camille@example.com")
        form_page = customer.get("/reserver/1")

        with patch(
            "routes.send_confirmation_email",
            side_effect=MailDeliveryError("SMTP unavailable"),
        ):
            response = customer.post(
                "/reserver/1",
                data={"_csrf_token": self._csrf_token(form_page)},
            )

        self.assertIn(b"l'e-mail n'a pas pu \xc3\xaatre envoy\xc3\xa9", response.data)
        with self.app.app_context():
            self.assertEqual(
                get_db().execute("SELECT COUNT(*) FROM reservations").fetchone()[0],
                1,
            )

    def test_mailer_sends_message_over_starttls(self):
        with self.app.app_context():
            get_db().execute(
                """
                UPDATE parametres_mailing
                SET smtp_host = ?, smtp_port = ?, smtp_username = ?,
                    smtp_password_chiffre = ?, mail_from = ?
                WHERE id = 1
                """,
                (
                    "smtp.example.test",
                    587,
                    "mailer",
                    encrypt_smtp_password("secret"),
                    "rdv@example.test",
                ),
            )
            get_db().commit()
            with patch("mailer.smtplib.SMTP") as smtp_factory:
                server = smtp_factory.return_value.__enter__.return_value
                server.send_message.return_value = {}

                send_confirmation_email(
                    "camille@example.com",
                    "Camille Dupont",
                    "2026-12-01",
                    "09:00",
                    "09:30",
                )

                smtp_factory.assert_called_once_with(
                    "smtp.example.test", 587, timeout=10
                )
                server.starttls.assert_called_once()
                message = server.send_message.call_args.args[0]
                self.assertEqual(message["To"], "camille@example.com")
                self.assertIn("Camille Dupont", message.get_content())
                self.assertIn("09:00 - 09:30", message.get_content())

    def test_mailer_sends_password_reset_link_over_starttls(self):
        reset_url = "https://rdv.example.test/reinitialiser-mot-de-passe/random-token"
        with self.app.app_context():
            get_db().execute(
                """
                UPDATE parametres_mailing
                SET smtp_host = ?, smtp_port = ?, smtp_username = ?,
                    smtp_password_chiffre = ?, mail_from = ?
                WHERE id = 1
                """,
                (
                    "smtp.example.test",
                    587,
                    "mailer",
                    encrypt_smtp_password("secret"),
                    "rdv@example.test",
                ),
            )
            get_db().commit()
            with patch("mailer.smtplib.SMTP") as smtp_factory:
                server = smtp_factory.return_value.__enter__.return_value
                server.send_message.return_value = {}

                send_password_reset_email("enseignant@example.test", reset_url)

                message = server.send_message.call_args.args[0]
                self.assertEqual(message["To"], "enseignant@example.test")
                self.assertIn("réinitialisation", message["Subject"].lower())
                self.assertIn(reset_url, message.get_content())
                server.starttls.assert_called_once()

    def test_admin_can_save_encrypted_mail_settings(self):
        self._login_admin()

        response = self._update_mail_settings()

        self.assertIn(b"param\xc3\xa8tres de messagerie ont \xc3\xa9t\xc3\xa9 enregistr\xc3\xa9s", response.data)
        self.assertNotIn(b"smtp-password", response.data)
        with self.app.app_context():
            settings = get_db().execute(
                "SELECT smtp_host, smtp_port, smtp_username, "
                "smtp_password_chiffre, mail_from FROM parametres_mailing "
                "WHERE id = 1"
            ).fetchone()
            self.assertEqual(settings["smtp_host"], "smtp.example.test")
            self.assertEqual(settings["smtp_port"], 587)
            self.assertNotEqual(settings["smtp_password_chiffre"], "smtp-password")
            decrypted = Fernet(self.encryption_key.encode("ascii")).decrypt(
                settings["smtp_password_chiffre"].encode("ascii")
            )
            self.assertEqual(decrypted.decode("utf-8"), "smtp-password")

    def test_client_area_shows_only_logged_in_clients_reservations(self):
        self._login_admin()
        self._update_settings(max_reservations=2, duration=30)
        self._create_slot(day_offset=10)
        self._create_slot(day_offset=11)
        self._reserve(1, "camille@example.com")
        self._reserve(2, "alex@example.com")

        customer = self.customer_clients["camille@example.com"]
        response = customer.get("/mes-reservations")

        first_date = (date.today() + timedelta(days=10)).isoformat().encode()
        other_date = (date.today() + timedelta(days=11)).isoformat().encode()
        self.assertEqual(response.status_code, 200)
        self.assertIn(first_date, response.data)
        self.assertNotIn(other_date, response.data)
        self.assertNotIn(b"alex@example.com", response.data)
        self.assertNotIn(b'name="email"', response.data)
        self.assertIn(b'href="/"', response.data)
        self.assertIn(b"Voir les cr\xc3\xa9neaux de tirage disponibles", response.data)

    def test_teacher_can_change_booking_when_more_than_72_hours_remain(self):
        self._login_admin()
        self._create_slot(day_offset=10)
        self._create_slot(start="10:00", day_offset=11)
        teacher = self._register_client("enseignant@example.com")
        self._reserve(1, "enseignant@example.com")
        page = teacher.get("/mes-reservations")

        with patch("routes.send_confirmation_email") as send_email:
            response = teacher.post(
                "/mes-reservations/1/modifier",
                data={
                    "_csrf_token": self._csrf_token(page),
                    "slot_id": "2",
                },
                follow_redirects=True,
            )

        self.assertIn(b"Votre r\xc3\xa9servation a \xc3\xa9t\xc3\xa9 d\xc3\xa9plac\xc3\xa9e", response.data)
        send_email.assert_called_once()
        with self.app.app_context():
            reservation = get_db().execute(
                "SELECT creneau_id FROM reservations WHERE lower(contact) = ?",
                ("enseignant@example.com",),
            ).fetchone()
            statuses = get_db().execute(
                "SELECT statut FROM creneaux ORDER BY id"
            ).fetchall()
            self.assertEqual(reservation["creneau_id"], 2)
            self.assertEqual([row["statut"] for row in statuses], [
                "disponible",
                "reserve",
            ])

    def test_teacher_cannot_change_booking_with_less_than_72_hours_remaining(self):
        self._login_admin()
        soon_start = (datetime.now() + timedelta(days=1, minutes=10)).strftime("%H:%M")
        self._create_slot(start=soon_start, day_offset=1)
        self._create_slot(start="10:00", day_offset=10)
        teacher = self._register_client("enseignant@example.com")
        self._reserve(1, "enseignant@example.com")
        page = teacher.get("/mes-reservations")
        self.assertIn(b"Modification ferm\xc3\xa9e : moins de 72 heures", page.data)

        response = teacher.post(
            "/mes-reservations/1/modifier",
            data={
                "_csrf_token": self._csrf_token(page),
                "slot_id": "2",
            },
            follow_redirects=True,
        )

        self.assertIn(b"72 heures ou plus", response.data)
        with self.app.app_context():
            reservation = get_db().execute(
                "SELECT creneau_id FROM reservations WHERE lower(contact) = ?",
                ("enseignant@example.com",),
            ).fetchone()
            self.assertEqual(reservation["creneau_id"], 1)

    def test_client_reservations_require_login(self):
        public_client = self.app.test_client()
        response = public_client.get("/mes-reservations")

        self.assertEqual(response.status_code, 302)
        self.assertIn("/connexion?next=/mes-reservations", response.headers["Location"])

    def test_my_reservations_are_in_authenticated_teacher_menu(self):
        public_page = self.client.get("/")
        self.assertNotIn(b"Espace enseignant", public_page.data)
        self.assertNotIn(b'href="/mes-reservations"', public_page.data)

        teacher = self._register_client("enseignant@example.com")
        teacher_page = teacher.get("/")

        self.assertIn(b"Espace enseignant", teacher_page.data)
        self.assertIn(b'href="/mes-reservations"', teacher_page.data)
        self.assertIn(b"Mes rendez-vous", teacher_page.data)
        self.assertIn("Déconnexion".encode("utf-8"), teacher_page.data)
        self.assertNotIn(b"Connexion enseignant", teacher_page.data)
        self.assertNotIn(b"Inscription enseignant", teacher_page.data)

    def test_registration_creates_hashed_account_and_allows_booking(self):
        self._login_admin()
        self._create_slot()
        customer = self._register_client("CAMILLE@example.com")

        reservation_page = customer.get("/reserver/1")

        self.assertEqual(reservation_page.status_code, 200)
        self.assertIn(b"camille@example.com", reservation_page.data)
        with self.app.app_context():
            account = get_db().execute(
                "SELECT email, password_hash FROM clients WHERE email = ?",
                ("camille@example.com",),
            ).fetchone()
            self.assertEqual(account["email"], "camille@example.com")
            self.assertNotEqual(account["password_hash"], "Mot-de-passe-client")

    def test_password_reset_link_changes_password_and_is_single_use(self):
        self._register_client("enseignant@example.com")
        request_page = self.client.get("/mot-de-passe-oublie")
        with patch("routes.send_password_reset_email") as send_reset_email:
            response = self.client.post(
                "/mot-de-passe-oublie",
                data={
                    "_csrf_token": self._csrf_token(request_page),
                    "email": "enseignant@example.com",
                },
                follow_redirects=True,
            )

        generic_message = (
            "Si cette adresse est associée à un compte enseignant".encode()
        )
        self.assertIn(generic_message, response.data)
        send_reset_email.assert_called_once()
        recipient, reset_url = send_reset_email.call_args.args
        self.assertEqual(recipient, "enseignant@example.com")
        token = reset_url.rsplit("/", 1)[-1]

        with self.app.app_context():
            saved_token_hash = get_db().execute(
                "SELECT token_hash FROM reinitialisations_mot_de_passe"
            ).fetchone()["token_hash"]
        self.assertNotEqual(saved_token_hash, token)

        reset_path = f"/reinitialiser-mot-de-passe/{token}"
        reset_page = self.client.get(reset_path)
        self.assertEqual(reset_page.status_code, 200)
        self.assertIn(b"Choisir un nouveau mot de passe", reset_page.data)
        changed = self.client.post(
            reset_path,
            data={
                "_csrf_token": self._csrf_token(reset_page),
                "password": "Nouveau-mot-de-passe",
                "password_confirmation": "Nouveau-mot-de-passe",
            },
            follow_redirects=True,
        )
        self.assertIn(
            "Votre mot de passe a été modifié".encode("utf-8"),
            changed.data,
        )
        with self.app.app_context():
            self.assertEqual(
                get_db().execute(
                    "SELECT COUNT(*) FROM reinitialisations_mot_de_passe"
                ).fetchone()[0],
                0,
            )

        reused_link = self.client.get(reset_path)
        self.assertIn(b"Ce lien est invalide ou a expir\xc3\xa9", reused_link.data)

        login_page = self.client.get("/connexion")
        login_response = self.client.post(
            "/connexion",
            data={
                "_csrf_token": self._csrf_token(login_page),
                "email": "enseignant@example.com",
                "password": "Nouveau-mot-de-passe",
            },
        )
        self.assertEqual(login_response.status_code, 302)

    def test_forgot_password_does_not_reveal_unknown_email(self):
        page = self.client.get("/mot-de-passe-oublie")
        with patch("routes.send_password_reset_email") as send_reset_email:
            response = self.client.post(
                "/mot-de-passe-oublie",
                data={
                    "_csrf_token": self._csrf_token(page),
                    "email": "inconnu@example.com",
                },
                follow_redirects=True,
            )

        self.assertIn(
            "Si cette adresse est associée à un compte enseignant".encode("utf-8"),
            response.data,
        )
        send_reset_email.assert_not_called()

    def test_password_reset_link_expires(self):
        self._register_client("enseignant@example.com")
        request_page = self.client.get("/mot-de-passe-oublie")
        with patch("routes.send_password_reset_email") as send_reset_email:
            self.client.post(
                "/mot-de-passe-oublie",
                data={
                    "_csrf_token": self._csrf_token(request_page),
                    "email": "enseignant@example.com",
                },
            )
        reset_url = send_reset_email.call_args.args[1]
        token = reset_url.rsplit("/", 1)[-1]

        with self.app.app_context():
            get_db().execute(
                "UPDATE reinitialisations_mot_de_passe "
                "SET expires_at = ?",
                ("2000-01-01T00:00:00+00:00",),
            )
            get_db().commit()

        response = self.client.get(f"/reinitialiser-mot-de-passe/{token}")
        self.assertIn(b"Ce lien est invalide ou a expir", response.data)
        self.assertNotIn(b'name="password"', response.data)

    def test_registration_rejects_duplicate_email_case_insensitively(self):
        self._register_client("camille@example.com")
        second_client = self.app.test_client()
        page = second_client.get("/inscription")

        response = second_client.post(
            "/inscription",
            data={
                "_csrf_token": self._csrf_token(page),
                "nom": "Autre",
                "prenom": "Personne",
                "email": "CAMILLE@example.com",
                "password": "Mot-de-passe-client",
                "password_confirmation": "Mot-de-passe-client",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"utilise d\xc3\xa9j\xc3\xa0 cette adresse e-mail", response.data)

    def test_reservation_requires_client_login(self):
        self._login_admin()
        self._create_slot()
        public_client = self.app.test_client()

        response = public_client.get("/reserver/1")

        self.assertEqual(response.status_code, 302)
        self.assertIn("/connexion", response.headers["Location"])
        self.assertIn("next=/reserver/1", response.headers["Location"])

    def test_client_can_log_in_and_return_to_requested_reservation(self):
        self._login_admin()
        self._create_slot()
        self._register_client("camille@example.com")
        login_client = self.app.test_client()

        reservation_redirect = login_client.get("/reserver/1")
        login_page = login_client.get(reservation_redirect.headers["Location"])
        response = login_client.post(
            "/connexion",
            data={
                "_csrf_token": self._csrf_token(login_page),
                "email": "CAMILLE@example.com",
                "password": "Mot-de-passe-client",
                "next": "/reserver/1",
            },
        )

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/reserver/1")
        self.assertEqual(login_client.get("/reserver/1").status_code, 200)

    def test_overlapping_slot_is_rejected(self):
        self._login_admin()
        self._create_slot("09:00")
        response = self._create_slot("09:15")
        self.assertIn("chevauche".encode(), response.data)
        self.assertEqual(response.data.count(b"09:00"), 1)

    def test_admin_dashboard_requires_login(self):
        admin_pages = (
            "/admin/tableau-de-bord",
            "/admin/parametres/reservations",
            "/admin/parametres/messagerie",
            "/admin/parametres/base-de-donnees",
            "/admin/reservations",
        )
        for path in admin_pages:
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 302)
                self.assertIn("/admin", response.headers["Location"])

    def test_admin_menu_links_to_separate_pages_and_slots_are_side_by_side(self):
        self._login_admin()

        response = self.client.get("/admin/tableau-de-bord")

        self.assertIn(b"Param\xc3\xa9trages", response.data)
        for path in (
            b"/admin/parametres/reservations",
            b"/admin/parametres/messagerie",
            b"/admin/parametres/base-de-donnees",
            b"/admin/reservations",
        ):
            self.assertIn(f'href="{path.decode()}"'.encode(), response.data)
        self.assertNotIn(b'href="#', response.data)
        self.assertLess(
            response.data.index(b"Ajouter un cr\xc3\xa9neau"),
            response.data.index(b"Cr\xc3\xa9neaux cr\xc3\xa9\xc3\xa9s"),
        )

    def test_admin_settings_pages_load(self):
        self._login_admin()
        pages = (
            (
                "/admin/parametres/reservations",
                b"Param\xc3\xa8tres des r\xc3\xa9servations",
            ),
            ("/admin/parametres/messagerie", b"Param\xc3\xa8tres de messagerie"),
            (
                "/admin/parametres/base-de-donnees",
                b"Param\xc3\xa8tres de la base de donn",
            ),
            (
                "/admin/reservations",
                b"R\xc3\xa9servations du tirage des examens",
            ),
        )
        for path, heading in pages:
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertIn(heading, response.data)

    def test_admin_can_view_reservation_details(self):
        self._login_admin()
        self._create_slot()
        self._reserve(1, "camille@example.com")

        response = self.client.get("/admin/reservations")
        self.assertIn(b"R\xc3\xa9servations du tirage des examens", response.data)
        self.assertIn(b"Camille", response.data)
        self.assertIn(b"Dupont", response.data)
        self.assertIn(b"camille@example.com", response.data)

    def test_admin_can_export_daily_reservations_as_pdf(self):
        self._login_admin()
        self._create_slot()
        self._reserve(1, "camille@example.com")
        selected_date = (date.today() + timedelta(days=10)).isoformat()

        response = self.client.get(
            "/admin/export-pdf", query_string={"date": selected_date}
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "application/pdf")
        self.assertTrue(response.data.startswith(b"%PDF-"))
        self.assertIn(
            f"tirage-examens-{selected_date}.pdf",
            response.headers["Content-Disposition"],
        )

    def test_daily_pdf_export_requires_admin(self):
        response = self.client.get(
            "/admin/export-pdf", query_string={"date": date.today().isoformat()}
        )

        self.assertEqual(response.status_code, 302)
        self.assertIn("/admin", response.headers["Location"])

    def test_daily_pdf_export_rejects_invalid_date(self):
        self._login_admin()

        response = self.client.get(
            "/admin/export-pdf", query_string={"date": "not-a-date"}
        )

        self.assertEqual(response.status_code, 400)

    def test_admin_can_download_database_backup(self):
        self._login_admin()
        self._create_slot()
        self._reserve(1, "camille@example.com")

        response = self.client.get("/admin/base-de-donnees/sauvegarder")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "application/vnd.sqlite3")
        backup = sqlite3.connect(":memory:")
        try:
            backup.deserialize(response.data)
            self.assertEqual(
                backup.execute("SELECT COUNT(*) FROM reservations").fetchone()[0],
                1,
            )
        finally:
            backup.close()
            response.close()

    def test_database_backup_requires_admin(self):
        response = self.client.get("/admin/base-de-donnees/sauvegarder")

        self.assertEqual(response.status_code, 302)
        self.assertIn("/admin", response.headers["Location"])

    def test_new_database_is_backed_up_before_switch(self):
        self._login_admin()
        self._create_slot()
        self._reserve(1, "camille@example.com")
        dashboard = self.client.get("/admin/tableau-de-bord")

        response = self.client.post(
            "/admin/base-de-donnees/nouvelle",
            data={
                "_csrf_token": self._csrf_token(dashboard),
                "database_name": "nouvelle-2026",
                "confirm_switch": "yes",
            },
            follow_redirects=True,
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"nouvelle-2026.sqlite", response.data)
        self.assertNotIn(b"camille@example.com", response.data)
        pointer = Path(self.app.config["ACTIVE_DATABASE_POINTER"])
        self.assertEqual(pointer.read_text(encoding="ascii"), "nouvelle-2026.sqlite")

        new_database = Path(self.app.config["DATABASE_DIRECTORY"]) / pointer.read_text(
            encoding="ascii"
        )
        connection = sqlite3.connect(new_database)
        try:
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM reservations").fetchone()[0],
                0,
            )
            self.assertEqual(
                connection.execute(
                    "SELECT reservations_max_par_email, duree_creneau_minutes "
                    "FROM parametres"
                ).fetchone(),
                (1, 30),
            )
        finally:
            connection.close()

        restarted_app = create_app(
            {
                "TESTING": True,
                "DATABASE": str(self.database_path),
                "DATABASE_DIRECTORY": self.app.config["DATABASE_DIRECTORY"],
                "DATABASE_BACKUP_DIRECTORY": self.app.config[
                    "DATABASE_BACKUP_DIRECTORY"
                ],
                "ACTIVE_DATABASE_POINTER": str(pointer),
                "ADMIN_PASSWORD": "Mot-de-passe-éprouvé",
                "SECRET_KEY": "test-key",
            }
        )
        with restarted_app.app_context():
            self.assertEqual(get_database_path(), new_database)

        backups = list(Path(self.app.config["DATABASE_BACKUP_DIRECTORY"]).glob("*.sqlite"))
        self.assertEqual(len(backups), 1)
        connection = sqlite3.connect(backups[0])
        try:
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM reservations").fetchone()[0],
                1,
            )
        finally:
            connection.close()

    def test_invalid_new_database_name_does_not_switch_database(self):
        self._login_admin()
        dashboard = self.client.get("/admin/tableau-de-bord")

        response = self.client.post(
            "/admin/base-de-donnees/nouvelle",
            data={
                "_csrf_token": self._csrf_token(dashboard),
                "database_name": "..\\outside",
                "confirm_switch": "yes",
            },
            follow_redirects=True,
        )

        self.assertIn(b"Utilisez 1", response.data)
        self.assertFalse(Path(self.app.config["ACTIVE_DATABASE_POINTER"]).exists())
        self.assertFalse(
            (Path(self.app.config["DATABASE_DIRECTORY"]) / "outside.sqlite").exists()
        )

    def test_admin_settings_determine_slot_end_time(self):
        self._login_admin()
        self._update_settings(max_reservations=3, duration=45)

        dashboard = self._create_slot()

        self.assertIn(b"09:00 - 09:45", dashboard.data)

    def test_reservation_limit_is_per_case_insensitive_email(self):
        self._login_admin()
        self._create_slot(day_offset=10)
        self._create_slot(day_offset=11)

        first = self._reserve(1, "camille@example.com")
        self.assertIn(
            "Votre créneau de tirage des examens est confirmé".encode(),
            first.data,
        )
        customer = self.customer_clients["camille@example.com"]
        second_form = customer.get("/reserver/2")
        second = customer.post(
            "/reserver/2",
            data={
                "_csrf_token": self._csrf_token(second_form),
            },
            follow_redirects=True,
        )

        self.assertIn("limite de réservations".encode(), second.data)
        self.assertIn(b"09:00", second.data)

    def test_slot_cannot_cross_midnight(self):
        self._login_admin()
        self._update_settings(max_reservations=1, duration=60)

        response = self._create_slot(start="23:30")

        self.assertIn(b"avant minuit", response.data)

    def test_post_without_csrf_token_is_rejected(self):
        response = self.client.post("/admin", data={"password": "anything"})
        self.assertEqual(response.status_code, 400)

    def test_admin_login_requires_configured_password(self):
        self.app.config["ADMIN_PASSWORD"] = None
        page = self.client.get("/admin")
        response = self.client.post(
            "/admin",
            data={
                "_csrf_token": self._csrf_token(page),
                "password": "anything",
            },
        )
        self.assertEqual(response.status_code, 503)

    def test_admin_can_change_password_and_login_without_env_var(self):
        self._login_admin()
        page = self.client.get("/admin/parametres/mot-de-passe")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"sami.achour.tn@gmail.com", page.data)

        updated = self.client.post(
            "/admin/parametres/mot-de-passe",
            data={
                "_csrf_token": self._csrf_token(page),
                "current_password": "Mot-de-passe-éprouvé",
                "new_password": "Nouveau-mot-de-passe-admin",
                "password_confirmation": "Nouveau-mot-de-passe-admin",
            },
            follow_redirects=True,
        )
        self.assertEqual(updated.status_code, 200)
        self.assertIn(b"enregistr", updated.data)

        self.app.config["ADMIN_PASSWORD"] = None
        logout_page = self.client.get("/admin/tableau-de-bord")
        self.client.post(
            "/admin/deconnexion",
            data={"_csrf_token": self._csrf_token(logout_page)},
        )

        old_attempt = self.client.post(
            "/admin",
            data={
                "_csrf_token": self._csrf_token(self.client.get("/admin")),
                "password": "Mot-de-passe-éprouvé",
            },
            follow_redirects=True,
        )
        self.assertIn(b"Mot de passe incorrect", old_attempt.data)

        new_attempt = self.client.post(
            "/admin",
            data={
                "_csrf_token": self._csrf_token(self.client.get("/admin")),
                "password": "Nouveau-mot-de-passe-admin",
            },
        )
        self.assertEqual(new_attempt.status_code, 302)
        self.assertTrue(new_attempt.headers["Location"].endswith("/admin/tableau-de-bord"))

    def test_admin_password_reset_via_static_recovery_email(self):
        forgot_page = self.client.get("/admin/mot-de-passe-oublie")
        self.assertEqual(forgot_page.status_code, 200)

        with patch("routes.send_admin_password_reset_email") as send_reset:
            response = self.client.post(
                "/admin/mot-de-passe-oublie",
                data={"_csrf_token": self._csrf_token(forgot_page)},
                follow_redirects=True,
            )

        self.assertEqual(response.status_code, 200)
        send_reset.assert_called_once()
        recipient, reset_url = send_reset.call_args.args
        self.assertEqual(recipient, "sami.achour.tn@gmail.com")
        reset_path = reset_url.split("://", 1)[1].split("/", 1)[1]
        reset_path = "/" + reset_path

        reset_page = self.client.get(reset_path)
        self.assertEqual(reset_page.status_code, 200)

        saved = self.client.post(
            reset_path,
            data={
                "_csrf_token": self._csrf_token(reset_page),
                "password": "Admin-recupere-2026!",
                "password_confirmation": "Admin-recupere-2026!",
            },
            follow_redirects=True,
        )
        self.assertEqual(saved.status_code, 200)

        self.app.config["ADMIN_PASSWORD"] = None
        login_page = self.client.get("/admin")
        login_resp = self.client.post(
            "/admin",
            data={
                "_csrf_token": self._csrf_token(login_page),
                "password": "Admin-recupere-2026!",
            },
        )
        self.assertEqual(login_resp.status_code, 302)

        reused = self.client.get(reset_path)
        self.assertIn(b"invalide ou a expir", reused.data)

    def test_admin_stored_password_persists_across_new_database_switch(self):
        self._login_admin()
        page = self.client.get("/admin/parametres/mot-de-passe")
        self.client.post(
            "/admin/parametres/mot-de-passe",
            data={
                "_csrf_token": self._csrf_token(page),
                "current_password": "Mot-de-passe-éprouvé",
                "new_password": "Mot-persistant-2026!",
                "password_confirmation": "Mot-persistant-2026!",
            },
        )

        db_page = self.client.get("/admin/parametres/base-de-donnees")
        switch_resp = self.client.post(
            "/admin/base-de-donnees/nouvelle",
            data={
                "_csrf_token": self._csrf_token(db_page),
                "database_name": "nouvelle-admin-2026",
                "confirm_switch": "yes",
            },
            follow_redirects=True,
        )
        self.assertEqual(switch_resp.status_code, 200)

        self.app.config["ADMIN_PASSWORD"] = None
        logout_page = self.client.get("/admin/tableau-de-bord")
        self.client.post(
            "/admin/deconnexion",
            data={"_csrf_token": self._csrf_token(logout_page)},
        )
        login_resp = self.client.post(
            "/admin",
            data={
                "_csrf_token": self._csrf_token(self.client.get("/admin")),
                "password": "Mot-persistant-2026!",
            },
        )
        self.assertEqual(login_resp.status_code, 302)

    def test_teacher_accounts_persist_across_new_database_switch(self):
        self._login_admin()
        self._create_slot(day_offset=10)
        self._reserve(1, "camille@example.com")

        db_page = self.client.get("/admin/parametres/base-de-donnees")
        switch_resp = self.client.post(
            "/admin/base-de-donnees/nouvelle",
            data={
                "_csrf_token": self._csrf_token(db_page),
                "database_name": "nouvelle-enseignants-2026",
                "confirm_switch": "yes",
            },
            follow_redirects=True,
        )
        self.assertEqual(switch_resp.status_code, 200)

        teacher = self.app.test_client()
        login_page = teacher.get("/connexion")
        login_resp = teacher.post(
            "/connexion",
            data={
                "_csrf_token": self._csrf_token(login_page),
                "email": "camille@example.com",
                "password": "Mot-de-passe-client",
            },
        )
        self.assertEqual(login_resp.status_code, 302)

        my_res = teacher.get("/mes-reservations")
        self.assertEqual(my_res.status_code, 200)
        self.assertIn(b"pas encore de rendez-vous", my_res.data)

    def test_admin_can_create_slot_range(self):
        self._login_admin()
        page = self.client.get("/admin/tableau-de-bord")
        slot_date = (date.today() + timedelta(days=12)).isoformat()
        response = self.client.post(
            "/admin/creneaux/plage",
            data={
                "_csrf_token": self._csrf_token(page),
                "date": slot_date,
                "heure_debut": "09:00",
                "heure_fin": "10:45",
            },
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"3 cr", response.data)
        self.assertIn(b"09:00 - 09:30", response.data)
        self.assertIn(b"09:30 - 10:00", response.data)
        self.assertIn(b"10:00 - 10:30", response.data)
        self.assertNotIn(b"10:30 - 11:00", response.data)

    def test_admin_slot_range_skips_overlapping_slots(self):
        self._login_admin()
        self._create_slot(start="09:30", day_offset=12)

        page = self.client.get("/admin/tableau-de-bord")
        slot_date = (date.today() + timedelta(days=12)).isoformat()
        response = self.client.post(
            "/admin/creneaux/plage",
            data={
                "_csrf_token": self._csrf_token(page),
                "date": slot_date,
                "heure_debut": "09:00",
                "heure_fin": "10:30",
            },
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"2 cr", response.data)
        self.assertIn(b"1 ignor", response.data)
        self.assertIn(b"09:00 - 09:30", response.data)
        self.assertIn(b"10:00 - 10:30", response.data)

    def test_admin_slot_range_rejects_invalid_bounds(self):
        self._login_admin()
        page = self.client.get("/admin/tableau-de-bord")
        slot_date = (date.today() + timedelta(days=12)).isoformat()

        reversed_resp = self.client.post(
            "/admin/creneaux/plage",
            data={
                "_csrf_token": self._csrf_token(page),
                "date": slot_date,
                "heure_debut": "11:00",
                "heure_fin": "10:00",
            },
            follow_redirects=True,
        )
        self.assertIn(b"post\xc3\xa9rieure", reversed_resp.data)

        short_resp = self.client.post(
            "/admin/creneaux/plage",
            data={
                "_csrf_token": self._csrf_token(reversed_resp),
                "date": slot_date,
                "heure_debut": "09:00",
                "heure_fin": "09:20",
            },
            follow_redirects=True,
        )
        self.assertIn(b"trop courte", short_resp.data)

    def test_admin_teachers_page_shows_last_login_and_reservation_counts(self):
        self._login_admin()
        self._create_slot(day_offset=10)
        self._reserve(1, "alice@example.com")
        self._register_client("bob@example.com")

        page = self.client.get("/admin/enseignants")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"alice@example.com", page.data)
        self.assertIn(b"bob@example.com", page.data)
        with self.app.app_context():
            alice = get_db().execute(
                "SELECT derniere_connexion FROM clients WHERE email = ?",
                ("alice@example.com",),
            ).fetchone()
            self.assertTrue(alice["derniere_connexion"])

    def test_teacher_can_delete_own_reservation_and_frees_slot(self):
        self._login_admin()
        self._create_slot(day_offset=10)
        self._reserve(1, "camille@example.com")
        other = self._register_client("other@example.com")

        forbidden_attempt = other.post(
            "/mes-reservations/1/supprimer",
            data={"_csrf_token": self._csrf_token(other.get("/mes-reservations"))},
            follow_redirects=True,
        )
        self.assertIn(b"introuvable", forbidden_attempt.data)

        customer = self.customer_clients["camille@example.com"]
        my_page = customer.get("/mes-reservations")
        deleted = customer.post(
            "/mes-reservations/1/supprimer",
            data={"_csrf_token": self._csrf_token(my_page)},
            follow_redirects=True,
        )
        self.assertEqual(deleted.status_code, 200)
        self.assertIn(b"de nouveau disponible", deleted.data)
        self.assertIn(b"09:00", self.client.get("/").data)

    def test_admin_can_delete_teacher_reservation_and_frees_slot(self):
        self._login_admin()
        self._create_slot(day_offset=10)
        self._reserve(1, "camille@example.com")

        res_page = self.client.get("/admin/reservations")
        self.assertIn(b"camille@example.com", res_page.data)
        deleted = self.client.post(
            "/admin/reservations/1/supprimer",
            data={"_csrf_token": self._csrf_token(res_page)},
            follow_redirects=True,
        )
        self.assertEqual(deleted.status_code, 200)
        self.assertIn(b"de nouveau disponible", deleted.data)
        self.assertIn(b"09:00", self.client.get("/").data)

    def test_admin_print_privilege_for_teacher_view_and_pdf_export(self):
        self._login_admin()
        self._create_slot(day_offset=10)
        self._reserve(1, "camille@example.com")
        customer = self.customer_clients["camille@example.com"]

        # Without privilege -> 403
        self.assertEqual(customer.get("/impression/reservations").status_code, 403)
        slot_date = (date.today() + timedelta(days=10)).isoformat()
        self.assertEqual(
            customer.get(f"/impression/export-pdf?date={slot_date}").status_code,
            403,
        )

        # Admin grants print privilege
        teachers_page = self.client.get("/admin/enseignants")
        grant = self.client.post(
            "/admin/enseignants/1/privilege-impression",
            data={"_csrf_token": self._csrf_token(teachers_page)},
            follow_redirects=True,
        )
        self.assertEqual(grant.status_code, 200)
        self.assertIn(b"accord", grant.data)

        # Privileged teacher can view and export PDF
        view = customer.get("/impression/reservations")
        self.assertEqual(view.status_code, 200)
        self.assertIn(b"camille@example.com", view.data)

        pdf = customer.get(f"/impression/export-pdf?date={slot_date}")
        self.assertEqual(pdf.status_code, 200)
        self.assertEqual(pdf.mimetype, "application/pdf")
        self.assertTrue(pdf.data.startswith(b"%PDF-"))

        # Admin revokes print privilege -> 403 again
        revoke = self.client.post(
            "/admin/enseignants/1/privilege-impression",
            data={"_csrf_token": self._csrf_token(grant)},
            follow_redirects=True,
        )
        self.assertEqual(revoke.status_code, 200)
        self.assertEqual(customer.get("/impression/reservations").status_code, 403)

    def test_index_calendar_filters_slots_by_date_and_clears_filter(self):
        self._login_admin()
        self._create_slot(start="09:00", day_offset=10)
        self._create_slot(start="11:00", day_offset=11)

        date_one = (date.today() + timedelta(days=10)).isoformat()
        date_two = (date.today() + timedelta(days=11)).isoformat()

        unfiltered = self.client.get("/")
        self.assertEqual(unfiltered.status_code, 200)
        self.assertIn(date_one.encode(), unfiltered.data)
        self.assertIn(date_two.encode(), unfiltered.data)
        self.assertIn(b"Tous les cr", unfiltered.data)

        filtered = self.client.get(f"/?date={date_one}")
        self.assertEqual(filtered.status_code, 200)
        self.assertIn(b"09:00 - 09:30", filtered.data)
        self.assertNotIn(b"11:00 - 11:30", filtered.data)

        invalid_filter = self.client.get("/?date=invalid-date")
        self.assertEqual(invalid_filter.status_code, 200)
        self.assertIn(b"09:00 - 09:30", invalid_filter.data)
        self.assertIn(b"11:00 - 11:30", invalid_filter.data)

    def test_navbar_hides_public_admin_button_and_protects_base_admin_role(self):
        # 1. Public navbar must NOT show the Administration button
        public_home = self.client.get("/")
        self.assertNotIn(b'href="/admin"', public_home.data)

        # 2. Register base admin (sami.achour.tn@gmail.com) and a simple user
        base_admin = self._register_client("sami.achour.tn@gmail.com")
        simple_user = self._register_client("simple@example.com")

        # Base admin sees Administration in authenticated menu and accesses /admin/tableau-de-bord
        self.assertIn(b'href="/admin/tableau-de-bord"', base_admin.get("/").data)
        self.assertEqual(base_admin.get("/admin/tableau-de-bord").status_code, 200)

        # Simple user does NOT see Administration and gets 403 on /admin/tableau-de-bord
        self.assertNotIn(b'href="/admin/tableau-de-bord"', simple_user.get("/").data)
        self.assertEqual(simple_user.get("/admin/tableau-de-bord").status_code, 403)

        # 3. Base admin promotes simple user to admin
        teachers_page = base_admin.get("/admin/enseignants")
        self.assertIn(b"Admin principal", teachers_page.data)
        promote = base_admin.post(
            "/admin/enseignants/2/role-admin",
            data={"_csrf_token": self._csrf_token(teachers_page)},
            follow_redirects=True,
        )
        self.assertEqual(promote.status_code, 200)
        self.assertEqual(simple_user.get("/admin/tableau-de-bord").status_code, 200)

        # 4. Promoted admin CANNOT demote the base admin (sami.achour.tn@gmail.com) or self
        promoted_teachers = simple_user.get("/admin/enseignants")
        demote_base = simple_user.post(
            "/admin/enseignants/1/role-admin",
            data={"_csrf_token": self._csrf_token(promoted_teachers)},
            follow_redirects=True,
        )
        self.assertIn(b"administrateur principal ne peut pas", demote_base.data)
        self.assertEqual(base_admin.get("/admin/tableau-de-bord").status_code, 200)

        demote_self = simple_user.post(
            "/admin/enseignants/2/role-admin",
            data={"_csrf_token": self._csrf_token(demote_base)},
            follow_redirects=True,
        )
        self.assertIn(b"propre droit administrateur", demote_self.data)

        # 5. Base admin CAN demote the second admin back to simple user
        demote_other = base_admin.post(
            "/admin/enseignants/2/role-admin",
            data={"_csrf_token": self._csrf_token(base_admin.get("/admin/enseignants"))},
            follow_redirects=True,
        )
        self.assertEqual(demote_other.status_code, 200)
        self.assertEqual(simple_user.get("/admin/tableau-de-bord").status_code, 403)


if __name__ == "__main__":
    unittest.main()
