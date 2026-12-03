-- Schéma minimal de gestion des créneaux et des réservations.
CREATE TABLE IF NOT EXISTS creneaux (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    date TEXT NOT NULL,
    jour TEXT NOT NULL,
    periode TEXT NOT NULL,
    heure_debut TEXT NOT NULL,
    heure_fin TEXT NOT NULL,
    statut TEXT NOT NULL DEFAULT 'disponible'
        CHECK (statut IN ('disponible', 'reserve')),
    CHECK (heure_debut < heure_fin)
);

CREATE INDEX IF NOT EXISTS idx_creneaux_disponibles
    ON creneaux (statut, date, heure_debut);

CREATE TABLE IF NOT EXISTS reservations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    creneau_id INTEGER NOT NULL UNIQUE,
    nom TEXT NOT NULL,
    prenom TEXT NOT NULL,
    contact TEXT NOT NULL,
    date_reservation TEXT NOT NULL,
    FOREIGN KEY (creneau_id) REFERENCES creneaux (id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS clients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nom TEXT NOT NULL,
    prenom TEXT NOT NULL,
    email TEXT NOT NULL COLLATE NOCASE UNIQUE,
    password_hash TEXT NOT NULL,
    date_inscription TEXT NOT NULL,
    derniere_connexion TEXT NOT NULL DEFAULT '',
    peut_imprimer INTEGER NOT NULL DEFAULT 0
        CHECK (peut_imprimer IN (0, 1)),
    est_admin INTEGER NOT NULL DEFAULT 0
        CHECK (est_admin IN (0, 1))
);

CREATE TABLE IF NOT EXISTS reinitialisations_mot_de_passe (
    client_id INTEGER PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    FOREIGN KEY (client_id) REFERENCES clients (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS parametres (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    reservations_max_par_email INTEGER NOT NULL DEFAULT 1
        CHECK (reservations_max_par_email > 0),
    duree_creneau_minutes INTEGER NOT NULL DEFAULT 30
        CHECK (duree_creneau_minutes BETWEEN 1 AND 1440)
);

INSERT OR IGNORE INTO parametres (
    id, reservations_max_par_email, duree_creneau_minutes
) VALUES (1, 1, 30);

CREATE TABLE IF NOT EXISTS parametres_mailing (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    smtp_host TEXT NOT NULL DEFAULT '',
    smtp_port INTEGER NOT NULL DEFAULT 587
        CHECK (smtp_port BETWEEN 1 AND 65535),
    smtp_username TEXT NOT NULL DEFAULT '',
    smtp_password_chiffre TEXT NOT NULL DEFAULT '',
    mail_from TEXT NOT NULL DEFAULT ''
);

INSERT OR IGNORE INTO parametres_mailing (id) VALUES (1);

CREATE TABLE IF NOT EXISTS admin_auth (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    password_hash TEXT NOT NULL DEFAULT '',
    recovery_email TEXT NOT NULL DEFAULT 'sami.achour.tn@gmail.com',
    updated_at TEXT NOT NULL DEFAULT ''
);

INSERT OR IGNORE INTO admin_auth (id, recovery_email)
VALUES (1, 'sami.achour.tn@gmail.com');

CREATE TABLE IF NOT EXISTS admin_password_resets (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    token_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
