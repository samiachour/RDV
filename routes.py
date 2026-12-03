"""Routes publiques et administration du tirage des examens."""

import calendar
import hashlib
import hmac
import re
import secrets
import sqlite3
from datetime import date, datetime, timedelta, timezone
from functools import wraps
from io import BytesIO
from pathlib import Path
from xml.sax.saxutils import escape

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from database import (
    create_database_backup,
    get_database_path,
    get_db,
    initialize_database_file,
    set_active_database,
)
from mailer import (
    MailDeliveryError,
    encrypt_smtp_password,
    send_admin_password_reset_email,
    send_confirmation_email,
    send_password_reset_email,
)

bp = Blueprint("rdv", __name__)

JOURS_FR = (
    "lundi",
    "mardi",
    "mercredi",
    "jeudi",
    "vendredi",
    "samedi",
    "dimanche",
)


@bp.before_app_request
def protect_post_requests():
    """Vérifie le jeton CSRF de tous les formulaires POST."""
    if request.method == "POST":
        supplied_token = request.form.get("_csrf_token", "")
        session_token = session.get("_csrf_token", "")
        if not session_token or not hmac.compare_digest(
            supplied_token, session_token
        ):
            abort(400, description="Jeton de formulaire invalide ou expiré.")


def _get_base_admin_email():
    """Returns the protected primary administrator email address."""
    return (
        current_app.config.get("ADMIN_RECOVERY_EMAIL") or "sami.achour.tn@gmail.com"
    ).strip().lower()


@bp.app_context_processor
def inject_csrf_token():
    """Rend disponibles le jeton CSRF et les droits utilisateur dans les templates."""
    def csrf_token():
        if "_csrf_token" not in session:
            session["_csrf_token"] = secrets.token_urlsafe(32)
        return session["_csrf_token"]

    client_can_print = False
    client_is_admin = bool(session.get("admin_authenticated"))
    client_id = session.get("client_id")
    if isinstance(client_id, int):
        try:
            row = get_db().execute(
                "SELECT peut_imprimer, est_admin FROM clients WHERE id = ?",
                (client_id,),
            ).fetchone()
            if row is not None:
                client_can_print = bool(row["peut_imprimer"] or row["est_admin"])
                client_is_admin = bool(client_is_admin or row["est_admin"])
        except sqlite3.Error:
            client_can_print = False

    return {
        "csrf_token": csrf_token,
        "client_can_print": client_can_print,
        "client_is_admin": client_is_admin,
    }


def admin_required(view):
    """Réserve une route à un administrateur authentifié."""
    @wraps(view)
    def wrapped_view(**kwargs):
        if session.get("admin_authenticated"):
            return view(**kwargs)

        client_id = session.get("client_id")
        if isinstance(client_id, int):
            client = get_db().execute(
                "SELECT id, nom, prenom, email, peut_imprimer, est_admin "
                "FROM clients WHERE id = ?",
                (client_id,),
            ).fetchone()
            if client is None:
                session.pop("client_id", None)
                return redirect(url_for("rdv.admin_login"))
            if not client["est_admin"]:
                abort(403, description="Accès réservé aux administrateurs.")
            g.client = client
            return view(**kwargs)

        return redirect(url_for("rdv.admin_login"))

    return wrapped_view


def client_required(view):
    """Requires an authenticated client account."""
    @wraps(view)
    def wrapped_view(**kwargs):
        client_id = session.get("client_id")
        if not isinstance(client_id, int):
            return redirect(url_for("rdv.client_login", next=request.path))

        client = get_db().execute(
            "SELECT id, nom, prenom, email, peut_imprimer, est_admin "
            "FROM clients WHERE id = ?",
            (client_id,),
        ).fetchone()
        if client is None:
            session.pop("client_id", None)
            return redirect(url_for("rdv.client_login", next=request.path))

        g.client = client
        return view(**kwargs)

    return wrapped_view


def print_privilege_required(view):
    """Réserve une route aux enseignants autorisés à imprimer (ou administrateurs)."""
    @client_required
    @wraps(view)
    def wrapped_view(**kwargs):
        if not (g.client["peut_imprimer"] or g.client["est_admin"]):
            abort(
                403,
                description="Vous n'avez pas l'autorisation de consulter ou d'imprimer les créneaux réservés.",
            )
        return view(**kwargs)

    return wrapped_view


def _safe_client_redirect(target):
    """Only allow internal booking, client reservation, and print pages after login."""
    if target and re.fullmatch(
        r"/(?:reserver/\d+|mes-reservations|impression/reservations)",
        target,
    ):
        return target
    return url_for("rdv.index")


def _find_password_reset_token(token):
    """Returns a valid reset request for its one-time random token."""
    if not token or len(token) > 128:
        return None
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    reset = get_db().execute(
        """
        SELECT client_id, expires_at
        FROM reinitialisations_mot_de_passe
        WHERE token_hash = ?
        """,
        (token_hash,),
    ).fetchone()
    if reset is None:
        return None
    if datetime.fromisoformat(reset["expires_at"]) <= datetime.now(timezone.utc):
        return None
    return reset


def _build_external_reset_url(endpoint, token):
    """Builds the public URL used in password-reset emails."""
    reset_path = url_for(endpoint, token=token)
    public_base_url = current_app.config.get("PASSWORD_RESET_BASE_URL")
    if public_base_url:
        return f"{public_base_url.rstrip('/')}{reset_path}"
    return url_for(endpoint, token=token, _external=True)


def _get_admin_auth():
    """Returns the persisted admin authentication row when present."""
    try:
        return get_db().execute(
            "SELECT password_hash, recovery_email, updated_at FROM admin_auth WHERE id = 1"
        ).fetchone()
    except sqlite3.OperationalError:
        return None


def _get_admin_recovery_email():
    """Returns the static administrator recovery email address."""
    configured = current_app.config.get("ADMIN_RECOVERY_EMAIL")
    if configured:
        return configured
    row = _get_admin_auth()
    if row and row["recovery_email"]:
        return row["recovery_email"]
    return "sami.achour.tn@gmail.com"


def _mask_email(email):
    """Masks an email address for display on unauthenticated pages."""
    local_part, _, domain = email.partition("@")
    if not domain:
        return "***"
    prefix = local_part[:2] if len(local_part) > 2 else local_part[:1]
    return f"{prefix}***@{domain}"


def _verify_admin_password(password):
    """Checks the password against the stored hash, falling back to bootstrap config."""
    row = _get_admin_auth()
    stored_hash = row["password_hash"] if row is not None else ""
    if stored_hash:
        return check_password_hash(stored_hash, password)

    configured_password = current_app.config.get("ADMIN_PASSWORD")
    if not configured_password:
        return None
    return hmac.compare_digest(
        password.encode("utf-8"), str(configured_password).encode("utf-8")
    )


def _find_admin_password_reset_token(token):
    """Returns a valid admin reset token row when active and unexpired."""
    if not token or len(token) > 128:
        return None
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    reset = get_db().execute(
        """
        SELECT id, expires_at
        FROM admin_password_resets
        WHERE token_hash = ?
        """,
        (token_hash,),
    ).fetchone()
    if reset is None:
        return None
    if datetime.fromisoformat(reset["expires_at"]) <= datetime.now(timezone.utc):
        return None
    return reset


def _parse_slot_date_and_duration():
    """Valide la date commune d'un créneau et lit la durée configurée."""
    raw_date = request.form.get("date", "").strip()
    try:
        slot_date = datetime.strptime(raw_date, "%Y-%m-%d").date()
    except ValueError:
        return None, None, "Veuillez saisir une date valide."

    if slot_date < date.today():
        return None, None, "La date du créneau ne peut pas être dans le passé."

    duration = get_db().execute(
        "SELECT duree_creneau_minutes FROM parametres WHERE id = 1"
    ).fetchone()["duree_creneau_minutes"]
    return slot_date, duration, None


def _build_slot_entry(slot_date, start_dt, end_dt):
    """Construit la représentation normalisée d'un créneau."""
    return {
        "date": slot_date.isoformat(),
        "jour": JOURS_FR[slot_date.weekday()],
        "heure_debut": start_dt.strftime("%H:%M"),
        "heure_fin": end_dt.strftime("%H:%M"),
    }


def _read_slot_form():
    """Valide la date et l'heure de début, puis calcule la fin du créneau."""
    start = request.form.get("heure_debut", "").strip()
    slot_date, duration, error = _parse_slot_date_and_duration()
    if error:
        if "date valide" in error:
            return None, "Veuillez saisir une date et une heure de début valides."
        return None, error

    try:
        start_time = datetime.strptime(start, "%H:%M").time()
    except ValueError:
        return None, "Veuillez saisir une date et une heure de début valides."

    start_datetime = datetime.combine(slot_date, start_time)
    end_datetime = start_datetime + timedelta(minutes=duration)
    if end_datetime.date() != slot_date:
        return None, "Le créneau doit se terminer avant minuit."

    return _build_slot_entry(slot_date, start_datetime, end_datetime), None


def _read_slot_range_form():
    """Valide une plage horaire et génère tous les créneaux successifs."""
    start = request.form.get("heure_debut", "").strip()
    end = request.form.get("heure_fin", "").strip()
    slot_date, duration, error = _parse_slot_date_and_duration()
    if error:
        if "date valide" in error:
            return None, "Veuillez saisir une date, une heure de début et une heure de fin valides."
        return None, error

    try:
        start_time = datetime.strptime(start, "%H:%M").time()
        end_time = datetime.strptime(end, "%H:%M").time()
    except ValueError:
        return None, "Veuillez saisir une date, une heure de début et une heure de fin valides."

    if end_time <= start_time:
        return None, "L'heure de fin doit être postérieure à l'heure de début."

    delta = timedelta(minutes=duration)
    cursor = datetime.combine(slot_date, start_time)
    range_end = datetime.combine(slot_date, end_time)
    slots = []
    while cursor + delta <= range_end:
        slot_end = cursor + delta
        slots.append(_build_slot_entry(slot_date, cursor, slot_end))
        cursor = slot_end

    if not slots:
        return None, (
            f"La plage horaire est trop courte pour la durée configurée "
            f"({duration} minute(s))."
        )
    return slots, None


MOIS_FR = (
    "",
    "Janvier",
    "Février",
    "Mars",
    "Avril",
    "Mai",
    "Juin",
    "Juillet",
    "Août",
    "Septembre",
    "Octobre",
    "Novembre",
    "Décembre",
)


def _build_index_calendar(all_slots, selected_date, requested_month):
    """Construit la grille mensuelle et les compteurs pour le filtrage par date."""
    counts_by_date = {}
    for slot in all_slots:
        counts_by_date[slot["date"]] = counts_by_date.get(slot["date"], 0) + 1

    sorted_dates = sorted(counts_by_date)
    slot_months = sorted({d[:7] for d in sorted_dates})

    target_month = None
    if selected_date:
        target_month = selected_date[:7]
    elif requested_month and re.fullmatch(r"\d{4}-\d{2}", requested_month):
        try:
            datetime.strptime(requested_month + "-01", "%Y-%m-%d")
            target_month = requested_month
        except ValueError:
            target_month = None

    if not target_month:
        target_month = slot_months[0] if slot_months else date.today().strftime("%Y-%m")

    year, month = map(int, target_month.split("-"))
    cal = calendar.Calendar(firstweekday=0)
    weeks = []
    for week in cal.monthdatescalendar(year, month):
        week_cells = []
        for day_date in week:
            iso = day_date.isoformat()
            count = counts_by_date.get(iso, 0)
            week_cells.append({
                "day": day_date.day,
                "iso": iso,
                "in_month": day_date.month == month,
                "count": count,
                "is_selected": iso == selected_date,
            })
        weeks.append(week_cells)

    prev_month_date = date(year, month, 1) - timedelta(days=1)
    next_month_date = (date(year, month, 28) + timedelta(days=4)).replace(day=1)

    return {
        "month_label": f"{MOIS_FR[month]} {year}",
        "month_key": target_month,
        "prev_month": prev_month_date.strftime("%Y-%m"),
        "next_month": next_month_date.strftime("%Y-%m"),
        "weeks": weeks,
        "slot_months": [
            {
                "key": m,
                "label": f"{MOIS_FR[int(m[5:7])]} {m[:4]}",
                "active": m == target_month,
            }
            for m in slot_months
        ],
    }


@bp.get("/")
def index():
    """Affiche les créneaux futurs encore disponibles avec filtrage par calendrier."""
    all_slots = get_db().execute(
        """
        SELECT id, date, jour, heure_debut, heure_fin
        FROM creneaux
        WHERE statut = 'disponible' AND date >= date('now', 'localtime')
        ORDER BY date, heure_debut
        """
    ).fetchall()

    raw_date = request.args.get("date", "").strip()
    selected_date = None
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw_date):
        try:
            datetime.strptime(raw_date, "%Y-%m-%d")
            selected_date = raw_date
        except ValueError:
            selected_date = None

    filtered_slots = (
        [slot for slot in all_slots if slot["date"] == selected_date]
        if selected_date
        else all_slots
    )
    calendar_data = _build_index_calendar(
        all_slots,
        selected_date,
        request.args.get("month", "").strip(),
    )
    return render_template(
        "index.html",
        slots=filtered_slots,
        total_slots=len(all_slots),
        selected_date=selected_date,
        calendar_data=calendar_data,
    )


@bp.get("/mes-reservations")
@client_required
def my_reservations():
    """Shows reservations for the authenticated client account."""
    db = get_db()
    reservations = db.execute(
        """
        SELECT r.id, c.id AS creneau_id, c.date, c.jour,
               c.heure_debut, c.heure_fin, r.date_reservation
        FROM reservations AS r
        JOIN creneaux AS c ON c.id = r.creneau_id
        WHERE lower(r.contact) = ?
        ORDER BY c.date, c.heure_debut
        """,
        (g.client["email"],),
    ).fetchall()
    can_change_after = datetime.now() + timedelta(hours=72)
    reservations = [dict(reservation) for reservation in reservations]
    for reservation in reservations:
        start = datetime.fromisoformat(
            f"{reservation['date']}T{reservation['heure_debut']}"
        )
        reservation["can_change"] = start >= can_change_after

    available_slots = db.execute(
        """
        SELECT id, date, jour, heure_debut, heure_fin
        FROM creneaux
        WHERE statut = 'disponible'
          AND (
              date > date('now', 'localtime')
              OR (
                  date = date('now', 'localtime')
                  AND heure_debut > time('now', 'localtime')
              )
          )
        ORDER BY date, heure_debut
        """
    ).fetchall()

    return render_template(
        "my_reservations.html",
        reservations=reservations,
        available_slots=available_slots,
        client=g.client,
    )


@bp.post("/mes-reservations/<int:reservation_id>/modifier")
@client_required
def change_reservation_slot(reservation_id):
    """Moves a teacher's booking if its current start is at least 72 hours away."""
    db = get_db()
    new_slot_id = request.form.get("slot_id", type=int)
    if new_slot_id is None:
        flash("Veuillez choisir un nouveau créneau.", "danger")
        return redirect(url_for("rdv.my_reservations"))

    try:
        db.execute("BEGIN IMMEDIATE")
        reservation = db.execute(
            """
            SELECT r.id, r.nom, r.prenom, r.contact,
                   c.id AS creneau_id, c.date, c.heure_debut, c.statut
            FROM reservations AS r
            JOIN creneaux AS c ON c.id = r.creneau_id
            WHERE r.id = ? AND lower(r.contact) = ?
            """,
            (reservation_id, g.client["email"]),
        ).fetchone()
        if reservation is None or reservation["statut"] != "reserve":
            db.rollback()
            flash("Cette réservation est introuvable.", "warning")
            return redirect(url_for("rdv.my_reservations"))

        now = datetime.now()
        current_start = datetime.fromisoformat(
            f"{reservation['date']}T{reservation['heure_debut']}"
        )
        if current_start - now < timedelta(hours=72):
            db.rollback()
            flash(
                "Un créneau ne peut être modifié que 72 heures ou plus "
                "avant son début.",
                "warning",
            )
            return redirect(url_for("rdv.my_reservations"))

        new_slot = db.execute(
            """
            SELECT id, date, jour, heure_debut, heure_fin
            FROM creneaux
            WHERE id = ? AND statut = 'disponible'
            """,
            (new_slot_id,),
        ).fetchone()
        if new_slot is None:
            db.rollback()
            flash("Le nouveau créneau n'est plus disponible.", "warning")
            return redirect(url_for("rdv.my_reservations"))
        new_start = datetime.fromisoformat(
            f"{new_slot['date']}T{new_slot['heure_debut']}"
        )
        if new_start <= now:
            db.rollback()
            flash("Veuillez choisir un créneau futur.", "warning")
            return redirect(url_for("rdv.my_reservations"))

        db.execute(
            "UPDATE reservations SET creneau_id = ? WHERE id = ?",
            (new_slot["id"], reservation["id"]),
        )
        old_slot_update = db.execute(
            """
            UPDATE creneaux SET statut = 'disponible'
            WHERE id = ? AND statut = 'reserve'
            """,
            (reservation["creneau_id"],),
        )
        new_slot_update = db.execute(
            """
            UPDATE creneaux SET statut = 'reserve'
            WHERE id = ? AND statut = 'disponible'
            """,
            (new_slot["id"],),
        )
        if old_slot_update.rowcount != 1 or new_slot_update.rowcount != 1:
            db.rollback()
            flash("Le créneau a changé d'état. Veuillez réessayer.", "warning")
            return redirect(url_for("rdv.my_reservations"))
        db.commit()
    except sqlite3.IntegrityError:
        db.rollback()
        flash("Le nouveau créneau n'est plus disponible.", "warning")
        return redirect(url_for("rdv.my_reservations"))
    except sqlite3.Error:
        db.rollback()
        current_app.logger.exception("Échec du changement de créneau réservé.")
        abort(500)

    try:
        send_confirmation_email(
            reservation["contact"],
            f"{reservation['prenom']} {reservation['nom']}",
            new_slot["date"],
            new_slot["heure_debut"],
            new_slot["heure_fin"],
        )
    except MailDeliveryError:
        current_app.logger.exception(
            "Créneau modifié, mais l'e-mail de confirmation n'a pas pu être envoyé."
        )
        flash(
            "Le créneau a été modifié, mais le courriel de confirmation n'a "
            "pas pu être envoyé.",
            "warning",
        )
    else:
        flash("Votre réservation a été déplacée vers le nouveau créneau.", "success")
    return redirect(url_for("rdv.my_reservations"))


def _cancel_reservation(reservation_id, client_email=None):
    """Deletes a reservation and releases its slot atomically."""
    db = get_db()
    try:
        db.execute("BEGIN IMMEDIATE")
        if client_email is not None:
            reservation = db.execute(
                """
                SELECT id, creneau_id
                FROM reservations
                WHERE id = ? AND lower(contact) = lower(?)
                """,
                (reservation_id, client_email),
            ).fetchone()
        else:
            reservation = db.execute(
                "SELECT id, creneau_id FROM reservations WHERE id = ?",
                (reservation_id,),
            ).fetchone()

        if reservation is None:
            db.rollback()
            return False

        deleted = db.execute(
            "DELETE FROM reservations WHERE id = ?",
            (reservation["id"],),
        ).rowcount
        released = db.execute(
            "UPDATE creneaux SET statut = 'disponible' WHERE id = ? AND statut = 'reserve'",
            (reservation["creneau_id"],),
        ).rowcount
        if deleted != 1 or released != 1:
            db.rollback()
            return False
        db.commit()
        return True
    except sqlite3.Error:
        db.rollback()
        current_app.logger.exception("Échec de la suppression de la réservation.")
        abort(500)


@bp.post("/mes-reservations/<int:reservation_id>/supprimer")
@client_required
def cancel_my_reservation(reservation_id):
    """Permet à un enseignant d'annuler/supprimer sa propre réservation."""
    if _cancel_reservation(reservation_id, client_email=g.client["email"]):
        flash(
            "Votre réservation a été supprimée. Le créneau est de nouveau disponible.",
            "success",
        )
    else:
        flash("Réservation introuvable.", "warning")
    return redirect(url_for("rdv.my_reservations"))


@bp.route("/inscription", methods=("GET", "POST"))
def client_register():
    """Creates a client account and signs the new client in."""
    if session.get("client_id"):
        return redirect(url_for("rdv.index"))

    error = None
    values = {"nom": "", "prenom": "", "email": ""}
    next_url = request.args.get("next", "")
    if request.method == "POST":
        values = {
            "nom": request.form.get("nom", "").strip(),
            "prenom": request.form.get("prenom", "").strip(),
            "email": request.form.get("email", "").strip().lower(),
        }
        password = request.form.get("password", "")
        password_confirmation = request.form.get("password_confirmation", "")
        next_url = request.form.get("next", "")

        if not all(values.values()):
            error = "Tous les champs sont obligatoires."
        elif any(len(value) > 200 for value in values.values()):
            error = "Chaque champ doit contenir au maximum 200 caractères."
        elif not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", values["email"]):
            error = "Veuillez saisir une adresse e-mail valide."
        elif len(password) < 10 or len(password) > 128:
            error = "Le mot de passe doit contenir entre 10 et 128 caractères."
        elif password != password_confirmation:
            error = "Les mots de passe ne correspondent pas."
        else:
            db = get_db()
            try:
                db.execute("BEGIN IMMEDIATE")
                now = datetime.now().isoformat(timespec="seconds")
                is_base_admin = int(values["email"] == _get_base_admin_email())
                cursor = db.execute(
                    """
                    INSERT INTO clients (
                        nom, prenom, email, password_hash, date_inscription,
                        derniere_connexion, est_admin
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        values["nom"],
                        values["prenom"],
                        values["email"],
                        generate_password_hash(password),
                        now,
                        now,
                        is_base_admin,
                    ),
                )
                db.commit()
            except sqlite3.IntegrityError:
                db.rollback()
                error = "Un compte utilise déjà cette adresse e-mail."
            except sqlite3.Error:
                db.rollback()
                current_app.logger.exception("Échec de la création du compte client.")
                abort(500)
            else:
                session.clear()
                session["client_id"] = cursor.lastrowid
                if is_base_admin and not next_url:
                    return redirect(url_for("rdv.admin_dashboard"))
                return redirect(_safe_client_redirect(next_url))

    return render_template(
        "client_register.html",
        error=error,
        values=values,
        next_url=next_url,
    )


@bp.route("/connexion", methods=("GET", "POST"))
def client_login():
    """Authenticates a client with their email and password."""
    if session.get("client_id"):
        return redirect(url_for("rdv.index"))

    error = None
    email = ""
    next_url = request.args.get("next", "")
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        next_url = request.form.get("next", "")

        client = get_db().execute(
            "SELECT id, email, password_hash, est_admin FROM clients WHERE email = ?",
            (email,),
        ).fetchone()
        if (
            client is not None
            and len(password) <= 128
            and check_password_hash(client["password_hash"], password)
        ):
            is_admin = bool(client["est_admin"] or email == _get_base_admin_email())
            try:
                db = get_db()
                db.execute(
                    "UPDATE clients SET derniere_connexion = ?, est_admin = ? WHERE id = ?",
                    (
                        datetime.now().isoformat(timespec="seconds"),
                        int(is_admin),
                        client["id"],
                    ),
                )
                db.commit()
            except sqlite3.Error:
                current_app.logger.exception(
                    "Impossible de mettre à jour la dernière connexion enseignant."
                )
            session.clear()
            session["client_id"] = client["id"]
            if next_url:
                return redirect(_safe_client_redirect(next_url))
            if is_admin:
                return redirect(url_for("rdv.admin_dashboard"))
            return redirect(url_for("rdv.index"))
        error = "Adresse e-mail ou mot de passe incorrect."

    return render_template(
        "client_login.html",
        error=error,
        email=email,
        next_url=next_url,
    )


@bp.route("/mot-de-passe-oublie", methods=("GET", "POST"))
def forgot_password():
    """Sends a short-lived reset link without revealing whether an email exists."""
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        if (
            len(email) <= 200
            and re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email)
        ):
            client = get_db().execute(
                "SELECT id, email FROM clients WHERE email = ?",
                (email,),
            ).fetchone()
            if client is not None:
                token = secrets.token_urlsafe(32)
                token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
                now = datetime.now(timezone.utc)
                db = get_db()
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    "DELETE FROM reinitialisations_mot_de_passe WHERE client_id = ?",
                    (client["id"],),
                )
                db.execute(
                    """
                    INSERT INTO reinitialisations_mot_de_passe
                        (client_id, token_hash, created_at, expires_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        client["id"],
                        token_hash,
                        now.isoformat(timespec="seconds"),
                        (now + timedelta(hours=1)).isoformat(timespec="seconds"),
                    ),
                )
                db.commit()
                reset_url = _build_external_reset_url("rdv.reset_password", token)
                try:
                    send_password_reset_email(client["email"], reset_url)
                except MailDeliveryError:
                    current_app.logger.exception(
                        "Échec de l'envoi du lien de réinitialisation."
                    )

        flash(
            "Si cette adresse est associée à un compte enseignant, "
            "un lien de réinitialisation sera envoyé.",
            "info",
        )
        return redirect(url_for("rdv.forgot_password"))

    return render_template("forgot_password.html")


@bp.route("/reinitialiser-mot-de-passe/<token>", methods=("GET", "POST"))
def reset_password(token):
    """Changes the password once when the emailed token is still valid."""
    reset = _find_password_reset_token(token)
    error = None

    if request.method == "POST":
        password = request.form.get("password", "")
        password_confirmation = request.form.get("password_confirmation", "")
        if reset is None:
            flash(
                "Ce lien est invalide ou expiré. Demandez un nouveau lien.",
                "warning",
            )
            return redirect(url_for("rdv.forgot_password"))
        if len(password) < 10 or len(password) > 128:
            error = "Le mot de passe doit contenir entre 10 et 128 caractères."
        elif password != password_confirmation:
            error = "Les mots de passe ne correspondent pas."
        else:
            db = get_db()
            password_hash = generate_password_hash(password)
            try:
                db.execute("BEGIN IMMEDIATE")
                reset = _find_password_reset_token(token)
                if reset is None:
                    db.rollback()
                    flash(
                        "Ce lien est invalide ou expiré. Demandez un nouveau lien.",
                        "warning",
                    )
                    return redirect(url_for("rdv.forgot_password"))
                db.execute(
                    "UPDATE clients SET password_hash = ? WHERE id = ?",
                    (password_hash, reset["client_id"]),
                )
                db.execute(
                    "DELETE FROM reinitialisations_mot_de_passe WHERE client_id = ?",
                    (reset["client_id"],),
                )
                db.commit()
            except sqlite3.Error:
                db.rollback()
                current_app.logger.exception(
                    "Échec de la réinitialisation du mot de passe enseignant."
                )
                abort(500)

            session.clear()
            flash(
                "Votre mot de passe a été modifié. Vous pouvez vous connecter.",
                "success",
            )
            return redirect(url_for("rdv.client_login"))

    return render_template(
        "reset_password.html",
        error=error,
        token=token,
        valid_token=reset is not None,
    )


@bp.post("/deconnexion")
@client_required
def client_logout():
    """Ends the current client session."""
    session.clear()
    flash("Vous êtes déconnecté(e).", "success")
    return redirect(url_for("rdv.index"))


@bp.route("/reserver/<int:slot_id>", methods=("GET", "POST"))
@client_required
def reserve(slot_id):
    """Reserves an available slot for the authenticated client."""
    db = get_db()
    slot = db.execute(
        "SELECT id, date, heure_debut, heure_fin "
        "FROM creneaux WHERE id = ? AND statut = 'disponible'",
        (slot_id,),
    ).fetchone()
    if slot is None:
        flash("Ce créneau n'est plus disponible.", "warning")
        return redirect(url_for("rdv.index"))

    if request.method == "POST":
        nom = g.client["nom"]
        prenom = g.client["prenom"]
        email = g.client["email"]
        try:
            # Ce verrou applique le plafond utilisateur même en cas de requêtes simultanées.
            db.execute("BEGIN IMMEDIATE")
            max_reservations = db.execute(
                "SELECT reservations_max_par_email "
                "FROM parametres WHERE id = 1"
            ).fetchone()["reservations_max_par_email"]
            reservation_count = db.execute(
                "SELECT COUNT(*) FROM reservations WHERE lower(contact) = ?",
                (email,),
            ).fetchone()[0]
            if reservation_count >= max_reservations:
                db.rollback()
                flash(
                    "Vous avez atteint la limite de réservations "
                    "pour cette adresse e-mail.",
                    "warning",
                )
                return redirect(url_for("rdv.index"))

            changed = db.execute(
                "UPDATE creneaux SET statut = 'reserve' "
                "WHERE id = ? AND statut = 'disponible'",
                (slot_id,),
            ).rowcount
            if changed != 1:
                db.rollback()
                flash("Ce créneau vient d'être réservé.", "warning")
                return redirect(url_for("rdv.index"))

            db.execute(
                """
                INSERT INTO reservations
                    (creneau_id, nom, prenom, contact, date_reservation)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    slot_id,
                    nom,
                    prenom,
                    email,
                    datetime.now().isoformat(timespec="seconds"),
                ),
            )
            db.commit()
        except sqlite3.Error:
            db.rollback()
            current_app.logger.exception("Échec de l'enregistrement de la réservation.")
            abort(500)

        email_sent = True
        try:
            send_confirmation_email(
                email,
                f"{prenom} {nom}",
                slot["date"],
                slot["heure_debut"],
                slot["heure_fin"],
            )
        except MailDeliveryError:
            current_app.logger.exception(
                "La réservation est confirmée, mais l'e-mail de confirmation "
                "n'a pas pu être envoyé."
            )
            email_sent = False

        return render_template(
            "reservation_success.html",
            slot=slot,
            email=email,
            email_sent=email_sent,
        )

    return render_template("reserve.html", slot=slot, client=g.client)


@bp.route("/admin", methods=("GET", "POST"))
def admin_login():
    """Authentifie l'administrateur avec le mot de passe stocké ou configuré."""
    if session.get("admin_authenticated"):
        return redirect(url_for("rdv.admin_dashboard"))

    if request.method == "POST":
        password = request.form.get("password", "")
        verified = _verify_admin_password(password)
        if verified is None:
            current_app.logger.error(
                "Aucun mot de passe administrateur n'est configuré."
            )
            abort(503, description="L'accès administrateur n'est pas configuré.")

        if verified:
            session.clear()
            session["admin_authenticated"] = True
            return redirect(url_for("rdv.admin_dashboard"))
        flash("Mot de passe incorrect.", "danger")

    return render_template("admin_login.html")


@bp.route("/admin/mot-de-passe-oublie", methods=("GET", "POST"))
def admin_forgot_password():
    """Envoie un lien de réinitialisation vers l'e-mail administrateur statique."""
    if session.get("admin_authenticated"):
        return redirect(url_for("rdv.admin_password_settings"))

    recovery_email = _get_admin_recovery_email()
    if request.method == "POST":
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        now = datetime.now(timezone.utc)
        db = get_db()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM admin_password_resets")
            db.execute(
                """
                INSERT INTO admin_password_resets (id, token_hash, created_at, expires_at)
                VALUES (1, ?, ?, ?)
                """,
                (
                    token_hash,
                    now.isoformat(timespec="seconds"),
                    (now + timedelta(hours=1)).isoformat(timespec="seconds"),
                ),
            )
            db.commit()
        except sqlite3.Error:
            db.rollback()
            current_app.logger.exception(
                "Échec de la création du jeton de réinitialisation administrateur."
            )
            abort(500)

        reset_url = _build_external_reset_url("rdv.admin_reset_password", token)
        try:
            send_admin_password_reset_email(recovery_email, reset_url)
        except MailDeliveryError:
            current_app.logger.exception(
                "Échec de l'envoi du lien de réinitialisation administrateur."
            )
            flash(
                "Impossible d'envoyer l'e-mail de réinitialisation pour le moment. "
                "Vérifiez les paramètres SMTP.",
                "danger",
            )
            return redirect(url_for("rdv.admin_forgot_password"))

        flash(
            "Un lien de réinitialisation vient d'être envoyé à l'adresse "
            f"administrateur configurée ({_mask_email(recovery_email)}).",
            "info",
        )
        return redirect(url_for("rdv.admin_login"))

    return render_template(
        "admin_forgot_password.html",
        masked_recovery_email=_mask_email(recovery_email),
    )


@bp.route("/admin/reinitialiser-mot-de-passe/<token>", methods=("GET", "POST"))
def admin_reset_password(token):
    """Réinitialise le mot de passe administrateur stocké via le jeton reçu."""
    reset = _find_admin_password_reset_token(token)
    error = None

    if request.method == "POST":
        password = request.form.get("password", "")
        password_confirmation = request.form.get("password_confirmation", "")
        if reset is None:
            flash(
                "Ce lien est invalide ou expiré. Demandez un nouveau lien.",
                "warning",
            )
            return redirect(url_for("rdv.admin_forgot_password"))
        if len(password) < 10 or len(password) > 128:
            error = "Le mot de passe doit contenir entre 10 et 128 caractères."
        elif password != password_confirmation:
            error = "Les mots de passe ne correspondent pas."
        else:
            db = get_db()
            password_hash = generate_password_hash(password)
            now = datetime.now(timezone.utc).isoformat(timespec="seconds")
            try:
                db.execute("BEGIN IMMEDIATE")
                reset = _find_admin_password_reset_token(token)
                if reset is None:
                    db.rollback()
                    flash(
                        "Ce lien est invalide ou expiré. Demandez un nouveau lien.",
                        "warning",
                    )
                    return redirect(url_for("rdv.admin_forgot_password"))
                db.execute(
                    """
                    UPDATE admin_auth
                    SET password_hash = ?, updated_at = ?
                    WHERE id = 1
                    """,
                    (password_hash, now),
                )
                db.execute("DELETE FROM admin_password_resets")
                db.commit()
            except sqlite3.Error:
                db.rollback()
                current_app.logger.exception(
                    "Échec de la réinitialisation du mot de passe administrateur."
                )
                abort(500)

            session.clear()
            flash(
                "Le mot de passe administrateur a été modifié. Vous pouvez vous connecter.",
                "success",
            )
            return redirect(url_for("rdv.admin_login"))

    return render_template(
        "admin_reset_password.html",
        error=error,
        token=token,
        valid_token=reset is not None,
    )


@bp.get("/admin/tableau-de-bord")
@admin_required
def admin_dashboard():
    """Affiche la création et la liste des créneaux."""
    db = get_db()
    slots = db.execute(
        """
        SELECT id, date, jour, heure_debut, heure_fin, statut
        FROM creneaux
        ORDER BY date DESC, heure_debut
        """
    ).fetchall()
    duration = db.execute(
        "SELECT duree_creneau_minutes FROM parametres WHERE id = 1"
    ).fetchone()["duree_creneau_minutes"]
    return render_template(
        "admin_dashboard.html",
        slots=slots,
        slot_duration=duration,
    )


@bp.get("/admin/parametres/reservations")
@admin_required
def admin_reservation_settings():
    """Affiche les limites et la durée des créneaux."""
    settings = get_db().execute(
        "SELECT reservations_max_par_email, duree_creneau_minutes "
        "FROM parametres WHERE id = 1"
    ).fetchone()
    return render_template("admin_reservation_settings.html", settings=settings)


@bp.get("/admin/parametres/messagerie")
@admin_required
def admin_mail_settings():
    """Affiche les paramètres SMTP."""
    db = get_db()
    return render_template(
        "admin_mail_settings.html",
        mail_settings=db.execute(
            """
            SELECT smtp_host, smtp_port, smtp_username, mail_from,
                   smtp_password_chiffre != '' AS password_configured
            FROM parametres_mailing
            WHERE id = 1
            """
        ).fetchone(),
        mail_encryption_key_configured=bool(
            current_app.config.get("SMTP_CREDENTIALS_KEY")
        ),
    )


@bp.get("/admin/parametres/base-de-donnees")
@admin_required
def admin_database_settings():
    """Affiche les actions de sauvegarde et de remplacement de la base."""
    return render_template(
        "admin_database_settings.html",
        active_database=get_database_path().name,
    )


@bp.route("/admin/parametres/mot-de-passe", methods=("GET", "POST"))
@admin_required
def admin_password_settings():
    """Permet de modifier et stocker le mot de passe administrateur en base."""
    auth_row = _get_admin_auth()
    has_stored_password = bool(auth_row and auth_row["password_hash"])
    recovery_email = _get_admin_recovery_email()
    error = None

    if request.method == "POST":
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        password_confirmation = request.form.get("password_confirmation", "")

        if not _verify_admin_password(current_password):
            error = "Le mot de passe actuel est incorrect."
        elif len(new_password) < 10 or len(new_password) > 128:
            error = "Le nouveau mot de passe doit contenir entre 10 et 128 caractères."
        elif new_password != password_confirmation:
            error = "Les nouveaux mots de passe ne correspondent pas."
        else:
            db = get_db()
            now = datetime.now(timezone.utc).isoformat(timespec="seconds")
            try:
                db.execute(
                    """
                    UPDATE admin_auth
                    SET password_hash = ?, updated_at = ?
                    WHERE id = 1
                    """,
                    (generate_password_hash(new_password), now),
                )
                db.execute("DELETE FROM admin_password_resets")
                db.commit()
            except sqlite3.Error:
                db.rollback()
                current_app.logger.exception(
                    "Échec de la mise à jour du mot de passe administrateur."
                )
                abort(500)

            flash(
                "Le mot de passe administrateur a été enregistré en base de données.",
                "success",
            )
            return redirect(url_for("rdv.admin_password_settings"))

    return render_template(
        "admin_password_settings.html",
        has_stored_password=has_stored_password,
        updated_at=auth_row["updated_at"] if auth_row else "",
        recovery_email=recovery_email,
        error=error,
    )


def _fetch_all_reservations():
    """Returns all booked slots ordered chronologically."""
    return get_db().execute(
        """
        SELECT r.id, r.nom, r.prenom, r.contact, r.date_reservation,
               c.date, c.jour, c.heure_debut, c.heure_fin
        FROM reservations AS r
        JOIN creneaux AS c ON c.id = r.creneau_id
        ORDER BY c.date, c.heure_debut
        """
    ).fetchall()


@bp.get("/admin/reservations")
@admin_required
def admin_reservations():
    """Affiche les réservations reçues."""
    return render_template(
        "admin_reservations.html",
        reservations=_fetch_all_reservations(),
        today=date.today().isoformat(),
    )


@bp.post("/admin/reservations/<int:reservation_id>/supprimer")
@admin_required
def admin_delete_reservation(reservation_id):
    """Permet à l'administrateur de supprimer une réservation et libérer le créneau."""
    if _cancel_reservation(reservation_id):
        flash(
            "La réservation a été supprimée et le créneau est de nouveau disponible.",
            "success",
        )
    else:
        flash("Réservation introuvable.", "warning")
    return redirect(url_for("rdv.admin_reservations"))


@bp.get("/admin/enseignants")
@admin_required
def admin_teachers():
    """Affiche les comptes enseignants, leur rôle, dernière connexion et réservations."""
    base_admin_email = _get_base_admin_email()
    rows = get_db().execute(
        """
        SELECT c.id, c.nom, c.prenom, c.email, c.date_inscription,
               c.derniere_connexion, c.peut_imprimer, c.est_admin,
               COUNT(r.id) AS reservations_count
        FROM clients AS c
        LEFT JOIN reservations AS r ON lower(r.contact) = lower(c.email)
        GROUP BY c.id
        ORDER BY c.est_admin DESC, c.nom, c.prenom, c.email
        """
    ).fetchall()
    teachers = [
        {
            **dict(row),
            "is_base_admin": row["email"].strip().lower() == base_admin_email,
        }
        for row in rows
    ]
    return render_template(
        "admin_teachers.html",
        teachers=teachers,
        current_client_id=session.get("client_id"),
    )


@bp.post("/admin/enseignants/<int:client_id>/role-admin")
@admin_required
def toggle_teacher_admin_role(client_id):
    """Promeut ou rétrograde un compte entre simple utilisateur et administrateur."""
    db = get_db()
    teacher = db.execute(
        "SELECT id, prenom, nom, email, est_admin FROM clients WHERE id = ?",
        (client_id,),
    ).fetchone()
    if teacher is None:
        flash("Compte introuvable.", "warning")
        return redirect(url_for("rdv.admin_teachers"))

    base_admin_email = _get_base_admin_email()
    if teacher["est_admin"]:
        if teacher["email"].strip().lower() == base_admin_email:
            flash(
                "Le compte administrateur principal ne peut pas perdre son droit d'administrateur.",
                "danger",
            )
            return redirect(url_for("rdv.admin_teachers"))
        if session.get("client_id") == teacher["id"]:
            flash(
                "Vous ne pouvez pas retirer votre propre droit administrateur.",
                "danger",
            )
            return redirect(url_for("rdv.admin_teachers"))
        admin_count = db.execute(
            "SELECT COUNT(*) FROM clients WHERE est_admin = 1"
        ).fetchone()[0]
        if admin_count <= 1:
            flash(
                "Impossible de retirer le droit au dernier administrateur.",
                "danger",
            )
            return redirect(url_for("rdv.admin_teachers"))
        new_value = 0
    else:
        new_value = 1

    try:
        db.execute(
            "UPDATE clients SET est_admin = ? WHERE id = ?",
            (new_value, client_id),
        )
        db.commit()
    except sqlite3.Error:
        db.rollback()
        current_app.logger.exception(
            "Échec de la modification du rôle administrateur."
        )
        abort(500)

    if new_value:
        flash(
            f"{teacher['prenom']} {teacher['nom']} dispose désormais des droits d'administrateur.",
            "success",
        )
    else:
        flash(
            f"{teacher['prenom']} {teacher['nom']} est repassé en simple utilisateur.",
            "info",
        )
    return redirect(url_for("rdv.admin_teachers"))


@bp.post("/admin/enseignants/<int:client_id>/privilege-impression")
@admin_required
def toggle_teacher_print_privilege(client_id):
    """Accorde ou retire le privilège de consultation et d'impression d'un enseignant."""
    db = get_db()
    teacher = db.execute(
        "SELECT id, prenom, nom, peut_imprimer FROM clients WHERE id = ?",
        (client_id,),
    ).fetchone()
    if teacher is None:
        flash("Compte enseignant introuvable.", "warning")
        return redirect(url_for("rdv.admin_teachers"))

    new_value = 0 if teacher["peut_imprimer"] else 1
    try:
        db.execute(
            "UPDATE clients SET peut_imprimer = ? WHERE id = ?",
            (new_value, client_id),
        )
        db.commit()
    except sqlite3.Error:
        db.rollback()
        current_app.logger.exception(
            "Échec de la mise à jour du privilège d'impression enseignant."
        )
        abort(500)

    if new_value:
        flash(
            f"Le privilège d'impression a été accordé à "
            f"{teacher['prenom']} {teacher['nom']}.",
            "success",
        )
    else:
        flash(
            f"Le privilège d'impression a été retiré à "
            f"{teacher['prenom']} {teacher['nom']}.",
            "info",
        )
    return redirect(url_for("rdv.admin_teachers"))


@bp.get("/impression/reservations")
@print_privilege_required
def teacher_print_reservations():
    """Permet à un enseignant autorisé de consulter et d'imprimer les créneaux réservés."""
    return render_template(
        "print_reservations.html",
        reservations=_fetch_all_reservations(),
        today=date.today().isoformat(),
        client=g.client,
    )


def _create_current_database_backup():
    """Stores a consistent backup of the currently active SQLite database."""
    source_path = get_database_path()
    backup_directory = Path(current_app.config["DATABASE_BACKUP_DIRECTORY"])
    backup_name = (
        f"{source_path.stem}-backup-"
        f"{datetime.now().strftime('%Y%m%d-%H%M%S')}-"
        f"{secrets.token_hex(4)}.sqlite"
    )
    backup_path = backup_directory / backup_name
    create_database_backup(source_path, backup_path)
    return backup_path


@bp.get("/admin/base-de-donnees/sauvegarder")
@admin_required
def download_database_backup():
    """Creates and downloads a SQLite backup of the active database."""
    try:
        backup_path = _create_current_database_backup()
    except (OSError, sqlite3.Error):
        current_app.logger.exception("Échec de la sauvegarde de la base de données.")
        abort(500)

    return send_file(
        backup_path,
        mimetype="application/vnd.sqlite3",
        as_attachment=True,
        download_name=backup_path.name,
    )


@bp.post("/admin/base-de-donnees/nouvelle")
@admin_required
def create_new_database():
    """Backs up the active database, creates a named empty one, then switches to it."""
    name = request.form.get("database_name", "").strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", name):
        flash(
            "Utilisez 1 à 64 lettres non accentuées, chiffres, tirets ou underscores.",
            "danger",
        )
        return redirect(url_for("rdv.admin_database_settings"))
    if request.form.get("confirm_switch") != "yes":
        flash("Confirmez le basculement avant de créer la nouvelle base.", "danger")
        return redirect(url_for("rdv.admin_database_settings"))

    database_directory = Path(current_app.config["DATABASE_DIRECTORY"])
    new_database_path = database_directory / f"{name}.sqlite"
    database_directory.mkdir(parents=True, exist_ok=True)
    if new_database_path.exists():
        flash("Une base porte déjà ce nom. Choisissez un autre nom.", "danger")
        return redirect(url_for("rdv.admin_database_settings"))

    current_db = get_db()
    current_admin_auth = _get_admin_auth()
    current_clients = current_db.execute(
        """
        SELECT id, nom, prenom, email, password_hash, date_inscription,
               derniere_connexion, peut_imprimer, est_admin
        FROM clients
        ORDER BY id
        """
    ).fetchall()
    current_mailing = current_db.execute(
        """
        SELECT smtp_host, smtp_port, smtp_username, smtp_password_chiffre, mail_from
        FROM parametres_mailing
        WHERE id = 1
        """
    ).fetchone()
    database_created = False
    database_activated = False
    try:
        with new_database_path.open("xb"):
            pass
        database_created = True
        initialize_database_file(new_database_path)
        if (
            (current_admin_auth is not None and current_admin_auth["password_hash"])
            or current_clients
            or (current_mailing is not None and current_mailing["smtp_host"])
        ):
            new_connection = sqlite3.connect(new_database_path)
            try:
                if current_admin_auth is not None and current_admin_auth["password_hash"]:
                    new_connection.execute(
                        """
                        UPDATE admin_auth
                        SET password_hash = ?, recovery_email = ?, updated_at = ?
                        WHERE id = 1
                        """,
                        (
                            current_admin_auth["password_hash"],
                            current_admin_auth["recovery_email"],
                            current_admin_auth["updated_at"],
                        ),
                    )
                if current_mailing is not None and current_mailing["smtp_host"]:
                    new_connection.execute(
                        """
                        UPDATE parametres_mailing
                        SET smtp_host = ?, smtp_port = ?, smtp_username = ?,
                            smtp_password_chiffre = ?, mail_from = ?
                        WHERE id = 1
                        """,
                        (
                            current_mailing["smtp_host"],
                            current_mailing["smtp_port"],
                            current_mailing["smtp_username"],
                            current_mailing["smtp_password_chiffre"],
                            current_mailing["mail_from"],
                        ),
                    )
                if current_clients:
                    new_connection.executemany(
                        """
                        INSERT INTO clients (
                            id, nom, prenom, email, password_hash, date_inscription,
                            derniere_connexion, peut_imprimer, est_admin
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        [
                            (
                                row["id"],
                                row["nom"],
                                row["prenom"],
                                row["email"],
                                row["password_hash"],
                                row["date_inscription"],
                                row["derniere_connexion"],
                                row["peut_imprimer"],
                                row["est_admin"],
                            )
                            for row in current_clients
                        ],
                    )
                new_connection.commit()
            finally:
                new_connection.close()
        backup_path = _create_current_database_backup()
        set_active_database(new_database_path.name)
        database_activated = True
    except FileExistsError:
        flash("Une base porte déjà ce nom. Choisissez un autre nom.", "danger")
        return redirect(url_for("rdv.admin_database_settings"))
    except (OSError, sqlite3.Error, RuntimeError, ValueError):
        current_app.logger.exception(
            "Échec de la création ou de l'activation d'une nouvelle base."
        )
        abort(500)
    finally:
        if database_created and not database_activated:
            new_database_path.unlink(missing_ok=True)

    flash(
        f"La base « {new_database_path.name} » est active. "
        f"L'ancienne base a été sauvegardée sous « {backup_path.name} » "
        "dans le dossier instance/backups.",
        "success",
    )
    return redirect(url_for("rdv.admin_database_settings"))


def _send_daily_pdf_response():
    """Construit et envoie le PDF des réservations d'une journée."""
    raw_date = request.args.get("date", "")
    try:
        selected_date = date.fromisoformat(raw_date)
    except ValueError:
        abort(400, description="Veuillez sélectionner une date valide.")

    reservations = get_db().execute(
        """
        SELECT r.nom, r.prenom, r.contact, r.date_reservation,
               c.heure_debut, c.heure_fin
        FROM reservations AS r
        JOIN creneaux AS c ON c.id = r.creneau_id
        WHERE c.date = ?
        ORDER BY c.heure_debut
        """,
        (selected_date.isoformat(),),
    ).fetchall()

    output = BytesIO()
    document = SimpleDocTemplate(
        output,
        pagesize=landscape(A4),
        rightMargin=0.4 * inch,
        leftMargin=0.4 * inch,
        topMargin=0.45 * inch,
        bottomMargin=0.45 * inch,
        title=f"Tirage des examens du {selected_date.isoformat()}",
    )
    styles = getSampleStyleSheet()
    header_style = ParagraphStyle(
        "TableHeader",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=9,
        textColor=colors.white,
    )
    cell_style = ParagraphStyle(
        "TableCell",
        parent=styles["Normal"],
        fontSize=9,
        leading=12,
    )
    content = [
        Paragraph(
            f"Créneaux réservés pour le tirage des examens - "
            f"{selected_date.strftime('%d/%m/%Y')}",
            styles["Title"],
        ),
        Spacer(1, 0.2 * inch),
    ]

    if reservations:
        rows = [[
            Paragraph(label, header_style)
            for label in ("Horaire", "Nom", "Prénom", "E-mail", "Réservé le")
        ]]
        for reservation in reservations:
            rows.append([
                Paragraph(
                    f"{escape(reservation['heure_debut'])} - "
                    f"{escape(reservation['heure_fin'])}",
                    cell_style,
                ),
                Paragraph(escape(reservation["nom"]), cell_style),
                Paragraph(escape(reservation["prenom"]), cell_style),
                Paragraph(escape(reservation["contact"]), cell_style),
                Paragraph(escape(reservation["date_reservation"]), cell_style),
            ])

        table = Table(
            rows,
            colWidths=[1.35 * inch, 1.5 * inch, 1.5 * inch, 3.8 * inch, 2 * inch],
            repeatRows=1,
        )
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#244a73")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
                colors.white,
                colors.HexColor("#f1f5f9"),
            ]),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        content.extend([
            Paragraph(f"{len(reservations)} créneau(x) réservé(s)", styles["Normal"]),
            Spacer(1, 0.12 * inch),
            table,
        ])
    else:
        content.append(
            Paragraph("Aucun créneau réservé pour cette journée.", styles["Normal"])
        )

    document.build(content)
    output.seek(0)
    return send_file(
        output,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"tirage-examens-{selected_date.isoformat()}.pdf",
    )


@bp.get("/admin/export-pdf")
@admin_required
def export_daily_pdf():
    """Télécharge les réservations d'une journée au format PDF."""
    return _send_daily_pdf_response()


@bp.get("/impression/export-pdf")
@print_privilege_required
def teacher_export_daily_pdf():
    """Télécharge les réservations d'une journée au format PDF (enseignant autorisé)."""
    return _send_daily_pdf_response()


@bp.post("/admin/parametres")
@admin_required
def update_settings():
    """Enregistre le plafond par e-mail et la durée des créneaux."""
    try:
        max_reservations = int(request.form.get("reservations_max_par_email", ""))
        duration = int(request.form.get("duree_creneau_minutes", ""))
    except ValueError:
        flash("Veuillez saisir des nombres entiers valides.", "danger")
        return redirect(url_for("rdv.admin_reservation_settings"))

    if max_reservations < 1:
        flash(
            "Le nombre maximal de réservations doit être au moins égal à 1.",
            "danger",
        )
        return redirect(url_for("rdv.admin_reservation_settings"))
    if not 1 <= duration <= 1440:
        flash("La durée doit être comprise entre 1 et 1440 minutes.", "danger")
        return redirect(url_for("rdv.admin_reservation_settings"))

    db = get_db()
    try:
        db.execute(
            """
            UPDATE parametres
            SET reservations_max_par_email = ?, duree_creneau_minutes = ?
            WHERE id = 1
            """,
            (max_reservations, duration),
        )
        db.commit()
    except sqlite3.Error:
        db.rollback()
        current_app.logger.exception("Échec de la mise à jour des paramètres.")
        abort(500)

    flash("Les paramètres ont été enregistrés.", "success")
    return redirect(url_for("rdv.admin_reservation_settings"))


@bp.post("/admin/parametres/mailing")
@admin_required
def update_mail_settings():
    """Validates SMTP settings and encrypts any newly supplied password."""
    host = request.form.get("smtp_host", "").strip()
    username = request.form.get("smtp_username", "").strip()
    sender = request.form.get("mail_from", "").strip()
    password = request.form.get("smtp_password", "")
    clear_password = request.form.get("clear_smtp_password") == "yes"

    try:
        port = int(request.form.get("smtp_port", ""))
    except ValueError:
        flash("Le port SMTP doit être un nombre entier.", "danger")
        return redirect(url_for("rdv.admin_mail_settings"))

    if not 1 <= port <= 65535:
        flash("Le port SMTP doit être compris entre 1 et 65535.", "danger")
        return redirect(url_for("rdv.admin_mail_settings"))
    if any(len(value) > limit for value, limit in (
        (host, 255),
        (username, 200),
        (sender, 200),
        (password, 1024),
    )):
        flash("Un paramètre de messagerie dépasse la longueur autorisée.", "danger")
        return redirect(url_for("rdv.admin_mail_settings"))
    if bool(host) != bool(sender):
        flash("L'hôte SMTP et l'adresse expéditeur doivent être définis ensemble.", "danger")
        return redirect(url_for("rdv.admin_mail_settings"))
    if sender and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", sender):
        flash("Veuillez saisir une adresse expéditeur valide.", "danger")
        return redirect(url_for("rdv.admin_mail_settings"))
    if password and clear_password:
        flash(
            "Saisissez un nouveau mot de passe ou cochez sa suppression, pas les deux.",
            "danger",
        )
        return redirect(url_for("rdv.admin_mail_settings"))

    db = get_db()
    current_password = db.execute(
        "SELECT smtp_password_chiffre FROM parametres_mailing WHERE id = 1"
    ).fetchone()["smtp_password_chiffre"]
    encrypted_password = "" if clear_password else current_password
    if password:
        try:
            encrypted_password = encrypt_smtp_password(password)
        except MailDeliveryError:
            current_app.logger.exception("Échec du chiffrement du mot de passe SMTP.")
            flash(
                "La clé de chiffrement SMTP n'est pas valide ou configurée.",
                "danger",
            )
            return redirect(url_for("rdv.admin_mail_settings"))

    if bool(username) != bool(encrypted_password):
        flash(
            "Le nom d'utilisateur et le mot de passe SMTP doivent être définis ensemble.",
            "danger",
        )
        return redirect(url_for("rdv.admin_mail_settings"))
    if (username or encrypted_password) and not host:
        flash("Configurez l'hôte SMTP avant les identifiants.", "danger")
        return redirect(url_for("rdv.admin_mail_settings"))

    try:
        db.execute(
            """
            UPDATE parametres_mailing
            SET smtp_host = ?, smtp_port = ?, smtp_username = ?,
                smtp_password_chiffre = ?, mail_from = ?
            WHERE id = 1
            """,
            (host, port, username, encrypted_password, sender),
        )
        db.commit()
    except sqlite3.Error:
        db.rollback()
        current_app.logger.exception("Échec de l'enregistrement des paramètres SMTP.")
        abort(500)

    flash("Les paramètres de messagerie ont été enregistrés.", "success")
    return redirect(url_for("rdv.admin_mail_settings"))


@bp.post("/admin/creneaux")
@admin_required
def create_slot():
    """Ajoute un créneau, sauf s'il chevauche un créneau existant."""
    slot, error = _read_slot_form()
    if error:
        flash(error, "danger")
        return redirect(url_for("rdv.admin_dashboard"))

    db = get_db()
    try:
        db.execute("BEGIN IMMEDIATE")
        overlap = db.execute(
            """
            SELECT 1 FROM creneaux
            WHERE date = ? AND heure_debut < ? AND heure_fin > ?
            LIMIT 1
            """,
            (slot["date"], slot["heure_fin"], slot["heure_debut"]),
        ).fetchone()
        if overlap:
            db.rollback()
            flash("Ce créneau chevauche un créneau déjà défini.", "danger")
            return redirect(url_for("rdv.admin_dashboard"))

        db.execute(
            """
            INSERT INTO creneaux (date, jour, periode, heure_debut, heure_fin, statut)
            VALUES (?, ?, ?, ?, ?, 'disponible')
            """,
            (
                slot["date"],
                slot["jour"],
                f'{slot["heure_debut"]} - {slot["heure_fin"]}',
                slot["heure_debut"],
                slot["heure_fin"],
            ),
        )
        db.commit()
    except sqlite3.Error:
        db.rollback()
        current_app.logger.exception("Échec de la création du créneau.")
        abort(500)

    flash("Le créneau a été ajouté.", "success")
    return redirect(url_for("rdv.admin_dashboard"))


@bp.post("/admin/creneaux/plage")
@admin_required
def create_slot_range():
    """Ajoute systématiquement tous les créneaux sans chevauchement d'une plage horaire."""
    slots, error = _read_slot_range_form()
    if error:
        flash(error, "danger")
        return redirect(url_for("rdv.admin_dashboard"))

    db = get_db()
    added_count = 0
    skipped_count = 0
    try:
        db.execute("BEGIN IMMEDIATE")
        existing = db.execute(
            "SELECT heure_debut, heure_fin FROM creneaux WHERE date = ?",
            (slots[0]["date"],),
        ).fetchall()
        existing_ranges = [
            (row["heure_debut"], row["heure_fin"]) for row in existing
        ]

        to_insert = []
        for slot in slots:
            overlaps = any(
                ex_start < slot["heure_fin"] and ex_end > slot["heure_debut"]
                for ex_start, ex_end in existing_ranges
            )
            if overlaps:
                skipped_count += 1
                continue
            existing_ranges.append((slot["heure_debut"], slot["heure_fin"]))
            to_insert.append(
                (
                    slot["date"],
                    slot["jour"],
                    f'{slot["heure_debut"]} - {slot["heure_fin"]}',
                    slot["heure_debut"],
                    slot["heure_fin"],
                )
            )

        if not to_insert:
            db.rollback()
            flash(
                "Tous les créneaux de cette plage chevauchent des créneaux déjà définis.",
                "danger",
            )
            return redirect(url_for("rdv.admin_dashboard"))

        db.executemany(
            """
            INSERT INTO creneaux (date, jour, periode, heure_debut, heure_fin, statut)
            VALUES (?, ?, ?, ?, ?, 'disponible')
            """,
            to_insert,
        )
        added_count = len(to_insert)
        db.commit()
    except sqlite3.Error:
        db.rollback()
        current_app.logger.exception("Échec de la création de la plage de créneaux.")
        abort(500)

    if skipped_count:
        flash(
            f"{added_count} créneau(x) ajouté(s) "
            f"({skipped_count} ignoré(s) car en chevauchement).",
            "success",
        )
    else:
        flash(f"{added_count} créneau(x) ajouté(s).", "success")
    return redirect(url_for("rdv.admin_dashboard"))


@bp.post("/admin/creneaux/<int:slot_id>/supprimer")
@admin_required
def delete_slot(slot_id):
    """Supprime un créneau uniquement s'il n'est pas réservé."""
    cursor = get_db().execute(
        "DELETE FROM creneaux WHERE id = ? AND statut = 'disponible'",
        (slot_id,),
    )
    get_db().commit()
    if cursor.rowcount:
        flash("Le créneau a été supprimé.", "success")
    else:
        flash("Ce créneau est réservé ou n'existe plus.", "warning")
    return redirect(url_for("rdv.admin_dashboard"))


@bp.post("/admin/deconnexion")
@admin_required
def admin_logout():
    """Ferme la session d'administration."""
    session.clear()
    flash("Vous êtes déconnecté(e).", "success")
    return redirect(url_for("rdv.admin_login"))
