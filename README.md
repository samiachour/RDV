# Réservation des créneaux de tirage des examens

Application Flask avec SQLite permettant à un administrateur de gérer des
créneaux de tirage des examens et aux enseignants inscrits de les réserver.
L'application est réservée à cette utilisation.
L'espace administrateur sépare les créneaux, les réglages et les réservations
en pages distinctes.

## Architecture

```text
RDV/
├── app.py
├── database.py
├── mailer.py
├── routes.py
├── schema.sql
├── requirements.txt
├── instance/
│   ├── rdv.sqlite            # Base initiale
│   ├── active_database.txt   # Base activée après un basculement
│   ├── databases/            # Nouvelles bases nommées
│   └── backups/              # Sauvegardes avant basculement
├── static/
│   ├── issat-logo.png
│   └── style.css
└── templates/
    ├── base.html
    ├── index.html
    ├── client_register.html
    ├── client_login.html
    ├── forgot_password.html
    ├── reset_password.html
    ├── my_reservations.html
    ├── reserve.html
    ├── reservation_success.html
    ├── admin_login.html
    ├── admin_nav.html
    ├── admin_dashboard.html
    ├── admin_reservation_settings.html
    ├── admin_mail_settings.html
    ├── admin_database_settings.html
    └── admin_reservations.html
```

Le menu administrateur donne accès à des pages dédiées : création et liste des
créneaux, paramètres de réservation, paramètres de messagerie, gestion de la
base de données et réservations reçues. La page des réservations permet aussi
de télécharger un PDF des réservations de tirage des examens pour une journée
sélectionnée.
L'administrateur peut télécharger une sauvegarde SQLite et créer une base vide
nommée. Avant de l'activer, la base courante est sauvegardée dans
`instance/backups`; les nouvelles bases sont créées dans `instance/databases`.
La création d'un créneau est affichée à côté de la liste des créneaux existants
sur grand écran.
Les enseignants inscrits peuvent consulter leurs réservations de créneaux de
tirage depuis « Mes rendez-vous » après connexion, sans ressaisir leur adresse
e-mail. Cette page propose aussi un accès direct aux créneaux disponibles pour
effectuer une autre réservation. Ils peuvent déplacer une réservation vers un
autre créneau disponible si le créneau actuel est encore à 72 heures ou plus de
commencer ; un courriel de confirmation est envoyé après le changement. Un
compte enseignant (nom, prénom, e-mail et mot de passe) est requis pour réserver ;
les mots de passe sont stockés sous forme hachée. L'adresse e-mail n'est pas
confirmée par courriel.

## Installation et lancement (Windows PowerShell)

1. Depuis le dossier du projet, créez un environnement virtuel et installez
   les dépendances (dont ReportLab pour la génération des PDF) :

   ```powershell
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

2. Définissez les paramètres nécessaires. Choisissez des valeurs secrètes
   propres à votre environnement :

   ```powershell
   $env:SECRET_KEY = "remplacer-par-une-cle-aleatoire-longue"
   $env:ADMIN_PASSWORD = "choisir-un-mot-de-passe-fort"
   $env:PASSWORD_RESET_BASE_URL = "https://rdv.exemple.org"
   ```

   En Docker ou en Kubernetes, le mot de passe administrateur peut être lu depuis
   un fichier monté avec Docker secrets, Kubernetes Secrets ou tout autre
   volume de secrets :

   ```text
   ADMIN_PASSWORD_FILE=/run/secrets/admin_password
   ```

   Exemple Docker Compose :

   ```yaml
   services:
     rdv:
       environment:
         ADMIN_PASSWORD_FILE: /run/secrets/admin_password
       secrets:
         - admin_password

   secrets:
     admin_password:
       file: ./secrets/admin_password.txt
   ```

   Le fichier doit contenir uniquement le mot de passe. Si
   `ADMIN_PASSWORD_FILE` pointe vers un fichier absent ou illisible,
   l'application utilise `ADMIN_PASSWORD` comme solution de repli. Le fichier
   secret a priorité sur la variable d'environnement.

   `PASSWORD_RESET_BASE_URL` doit être l'URL publique de l'application et
   permet de générer des liens de récupération fiables dans les courriels.
   Pour un lancement local, cette variable peut rester non définie.

   Générez ensuite une clé de chiffrement SMTP :

   ```powershell
   .\.venv\Scripts\python.exe -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   ```

   Copiez la clé affichée et définissez-la dans le terminal qui lance Flask :

   ```powershell
   $env:SMTP_CREDENTIALS_KEY = "coller-la-cle-generee-ici"
   ```

   Ne perdez pas cette clé et ne la modifiez pas tant qu'un mot de passe SMTP
   chiffré est enregistré. Les paramètres SMTP (hôte, port, utilisateur,
   expéditeur et mot de passe) se configurent ensuite depuis l'espace admin.
   L'envoi utilise STARTTLS.

   En déploiement HTTPS, activez aussi le cookie sécurisé :

   ```powershell
   $env:COOKIE_SECURE = "1"
   ```

3. Créez la base et les tables :

   ```powershell
   flask --app app init-db
   ```

   La base est créée dans `instance/rdv.sqlite`. La commande peut être
   relancée sans supprimer les données. Après une mise à jour de l'application,
   relancez-la pour créer les nouvelles tables (`parametres`, `clients`,
   `parametres_mailing`, `reinitialisations_mot_de_passe`).

4. Lancez le serveur de développement :

   ```powershell
   flask --app app run
   ```

   Ouvrez <http://127.0.0.1:5000/> pour l'espace public et
   <http://127.0.0.1:5000/admin> pour l'administration.

## Exécution avec Docker

Docker Compose construit une image de production basée sur Gunicorn. Créez
d'abord un fichier `.env` à la racine contenant une clé `SECRET_KEY` stable et
longue, par exemple générée avec :

```powershell
python -c "import secrets; print('SECRET_KEY=' + secrets.token_urlsafe(48))"
```

Copiez la valeur affichée dans `.env`. Créez ensuite le fichier
`secrets/admin_password.txt` en UTF-8 sans BOM ; il doit contenir uniquement un
mot de passe administrateur fort. Ces fichiers sont ignorés par Git et ne sont
pas copiés dans l'image.

Depuis la racine du projet, construisez et démarrez l'application :

```powershell
docker compose up --build -d
docker compose ps
```

Ouvrez <http://127.0.0.1:5000/>. La base SQLite et ses sauvegardes sont
conservées dans le volume Docker `rdv_data` lors des redémarrages et mises à
jour de l'image. Le schéma est initialisé automatiquement au démarrage.
Configurez `PASSWORD_RESET_BASE_URL`, `COOKIE_SECURE=1` et
`SMTP_CREDENTIALS_KEY` dans `.env` lorsque nécessaire. Pour arrêter le
conteneur sans supprimer les données, utilisez `docker compose down`.

## Modèle de données

- `creneaux` contient la date, le jour calculé, la période, les heures et le
  statut (`disponible` ou `reserve`).
- `reservations` contient les coordonnées et une référence unique vers le
  créneau. La contrainte `UNIQUE` interdit plusieurs réservations pour le même
  créneau.
- La table technique `clients` conserve les profils enseignants et les mots de
  passe hachés ; chaque adresse e-mail ne peut créer qu'un compte.
- `parametres` conserve le nombre maximal de réservations par adresse e-mail et
  la durée des nouveaux créneaux (initialement 1 réservation et 30 minutes).
- `parametres_mailing` conserve les paramètres SMTP et le mot de passe chiffré
  avec une clé qui reste hors de la base de données.
- `reinitialisations_mot_de_passe` conserve uniquement le hachage du jeton
  temporaire utilisé pour la récupération de compte.

La récupération de mot de passe envoie un lien à usage unique, valable une
heure. La messagerie SMTP doit être configurée dans l'espace admin pour que les
enseignants reçoivent ce lien. La réponse affichée ne révèle pas si l'adresse
saisie correspond à un compte.

Les créneaux qui se chevauchent à une même date sont refusés. La réservation
est effectuée dans une transaction SQLite afin que deux demandes simultanées
ne puissent pas dépasser le plafond par adresse e-mail ni confirmer le même
créneau. Les adresses e-mail sont comparées sans tenir compte des majuscules.
Après confirmation de la réservation, un e-mail récapitulatif est envoyé par
SMTP. Si l'envoi échoue, la réservation reste confirmée et l'interface indique
explicitement que l'e-mail n'a pas pu être envoyé.
L'administrateur peut modifier le plafond et la durée depuis la page des
paramètres de réservation ; l'heure de fin des nouveaux créneaux est calculée à
partir de leur heure de début. Les formulaires POST sont protégés par un jeton
CSRF. Les informations de réservation sont accessibles uniquement dans l'espace
administrateur authentifié.

Pour un déploiement public, utilisez un serveur WSGI derrière HTTPS et
configurez des secrets forts via les variables d'environnement ou des fichiers
secrets montés. Le serveur `flask run` est destiné au développement.