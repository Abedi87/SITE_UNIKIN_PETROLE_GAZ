
import os
import sqlite3
import secrets
import hmac
import uuid

from functools import wraps

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    session,
    abort,
    send_from_directory
)

from werkzeug.security import check_password_hash
from werkzeug.utils import secure_filename


# ==================================================
# CONFIGURATION SECURISEE
# ==================================================

NOMS_VARIABLES = (
    "ADMIN_USERNAME",
    "ADMIN_PASSWORD_HASH",
    "SECRET_KEY"
)

if any(os.environ.get(nom) for nom in NOMS_VARIABLES):

    variables_manquantes = [
        nom for nom in NOMS_VARIABLES
        if not os.environ.get(nom)
    ]

    if variables_manquantes:
        raise RuntimeError(
            "Variables d'environnement manquantes : "
            + ", ".join(variables_manquantes)
        )

    ADMIN_USERNAME = os.environ["ADMIN_USERNAME"]
    ADMIN_PASSWORD_HASH = os.environ["ADMIN_PASSWORD_HASH"]
    SECRET_KEY = os.environ["SECRET_KEY"]

else:
    from admin_config import (
        ADMIN_USERNAME,
        ADMIN_PASSWORD_HASH,
        SECRET_KEY
    )



# ==================================================
# CONFIGURATION DE L'APPLICATION
# ==================================================

app = Flask(__name__)
app.secret_key = SECRET_KEY

app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Dossier de stockage permanent sur Render.
# En local, le dossier du projet est utilisé par défaut.
DATA_DIR = os.environ.get("DATA_DIR", BASE_DIR)

os.makedirs(DATA_DIR, exist_ok=True)

DATABASE = os.path.join(DATA_DIR, "bibliotheque.db")

DOSSIER_MEMOIRES = os.path.join(
    DATA_DIR, "memoires"
)

DOSSIER_PROFESSEURS = os.path.join(
    DATA_DIR, "professeurs"
)

DOSSIER_ACTUALITES = os.path.join(
    DATA_DIR, "actualites"
)

DOSSIER_HISTORIQUE = os.path.join(
    DATA_DIR, "historique"
)

# ==================================================
# CONNEXION A LA BASE DE DONNEES
# ==================================================

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn



# ==================================================
# INITIALISATION DE LA BIBLIOTHEQUE
# ==================================================

def initialiser_base():

    conn = get_db()

    # ==========================================
    # TABLE DES MEMOIRES (EXISTANTE)
    # ==========================================

    conn.execute("""
        CREATE TABLE IF NOT EXISTS memoires (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            etudiant TEXT NOT NULL,
            titre TEXT NOT NULL,
            directeur TEXT,
            codirecteur TEXT,
            annee TEXT,
            domaine TEXT,
            resume TEXT,
            fichier_pdf TEXT,
            valide INTEGER DEFAULT 0,
            publie INTEGER DEFAULT 0,
            date_publication TEXT
        )
    """)

    # ==========================================
    # TABLE DU CORPS PROFESSORAL (EXISTANTE)
    # ==========================================

    conn.execute("""
        CREATE TABLE IF NOT EXISTS professeurs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nom TEXT NOT NULL,
            grade TEXT NOT NULL,
            specialite TEXT,
            fonction TEXT,
            biographie TEXT,
            email TEXT,
            photo TEXT,
            ordre_affichage INTEGER DEFAULT 0,
            date_creation TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # ==========================================
    # TABLE DES ACTUALITES ET ANNONCES
    # ==========================================

    conn.execute("""
        CREATE TABLE IF NOT EXISTS actualites (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            titre TEXT NOT NULL,
            resume TEXT,
            contenu TEXT NOT NULL,
            image TEXT,
            date_creation TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            date_publication TEXT,
            publie INTEGER DEFAULT 0
        )
    """)

    # ==========================================
    # HISTORIQUE DES CHEFS DE DEPARTEMENT
    # ==========================================

    conn.execute("""
        CREATE TABLE IF NOT EXISTS chefs_departement (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nom TEXT NOT NULL,
            periode TEXT NOT NULL,
            biographie TEXT,
            photo TEXT,
            ordre_affichage INTEGER DEFAULT 0,
            date_creation TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.commit()
    conn.close()

    # ==========================================
    # DOSSIERS DE STOCKAGE
    # ==========================================

    os.makedirs(DOSSIER_MEMOIRES, exist_ok=True)
    os.makedirs(DOSSIER_PROFESSEURS, exist_ok=True)
    os.makedirs(DOSSIER_ACTUALITES, exist_ok=True)
    os.makedirs(DOSSIER_HISTORIQUE, exist_ok=True)


def initialiser_coordonnees():
    """Crée la fiche unique de contact sans effacer les coordonnées existantes."""
    conn = get_db()
    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS coordonnees (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                adresse TEXT NOT NULL DEFAULT '',
                telephone TEXT NOT NULL DEFAULT '',
                email TEXT NOT NULL DEFAULT '',
                site_web TEXT NOT NULL DEFAULT '',
                date_modification TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            INSERT OR IGNORE INTO coordonnees
                (id, adresse, telephone, email, site_web, date_modification)
            VALUES (1, '', '', '', '', datetime('now', 'localtime'))
        """)
        conn.commit()
    finally:
        conn.close()


# L'initialisation est également exécutée avec Gunicorn sur Render.
# CREATE IF NOT EXISTS et INSERT OR IGNORE préservent les données déjà saisies.
initialiser_coordonnees()


# ==================================================
# ACCES AUX FICHIERS DU STOCKAGE PERMANENT
# ==================================================

@app.route("/fichiers/professeurs/<path:nom_fichier>")
def fichier_professeur(nom_fichier):
    return send_from_directory(
        DOSSIER_PROFESSEURS,
        nom_fichier
    )


@app.route("/fichiers/actualites/<path:nom_fichier>")
def fichier_actualite(nom_fichier):
    return send_from_directory(
        DOSSIER_ACTUALITES,
        nom_fichier
    )


@app.route("/fichiers/historique/<path:nom_fichier>")
def fichier_historique(nom_fichier):
    return send_from_directory(
        DOSSIER_HISTORIQUE,
        nom_fichier
    )


# Initialisation de la base au démarrage de l'application.
# Nécessaire pour le fonctionnement avec Gunicorn sur Render.
initialiser_base()




# ==================================================
# PROTECTION CSRF
# ==================================================

def generer_csrf():

    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)

    return session["csrf_token"]


def verifier_csrf():

    token_formulaire = request.form.get("csrf_token", "")
    token_session = session.get("csrf_token", "")

    if not token_session or not hmac.compare_digest(
        token_formulaire, token_session
    ):
        abort(400)


# ==================================================
# VERIFICATION ADMINISTRATEUR
# ==================================================

def administrateur_requis(fonction):

    @wraps(fonction)
    def protection(*args, **kwargs):

        if not session.get("administrateur"):
            return redirect(url_for("admin_connexion"))

        return fonction(*args, **kwargs)

    return protection


# ==================================================
# PAGE D'ACCUEIL
# ==================================================

@app.route("/")
def accueil():
    return render_template("index.html")


# ==================================================
# PAGE DEPARTEMENT
# ==================================================

@app.route("/departement")
def departement():
    return render_template("departement.html")


# ==================================================
# HISTORIQUE DU DEPARTEMENT
# ==================================================

@app.route("/historique")
def historique():
    conn = get_db()
    try:
        chefs = conn.execute("""
            SELECT *
            FROM chefs_departement
            ORDER BY ordre_affichage ASC, id ASC
        """).fetchall()
    finally:
        conn.close()

    return render_template("historique.html", chefs=chefs)


# ==================================================
# PAGE FORMATIONS
# ==================================================

@app.route("/formations")
def formations():
    return render_template("formations.html")


# ==================================================
# BIBLIOTHEQUE PUBLIQUE
# ==================================================

@app.route("/recherche")
def recherche():

    q = request.args.get("q", "").strip()
    annee = request.args.get("annee", "").strip()
    domaine = request.args.get("domaine", "").strip()

    conn = get_db()

    try:

        sql = """
            SELECT * FROM memoires
            WHERE valide = 1 AND publie = 1
        """

        parametres = []

        if q:

            sql += """
                AND (
                    titre LIKE ?
                    OR etudiant LIKE ?
                    OR directeur LIKE ?
                )
            """

            recherche_texte = f"%{q}%"

            parametres.extend([
                recherche_texte,
                recherche_texte,
                recherche_texte
            ])

        if annee:
            sql += " AND annee = ?"
            parametres.append(annee)

        if domaine:
            sql += " AND domaine = ?"
            parametres.append(domaine)

        sql += " ORDER BY date_publication DESC, id DESC"

        memoires = conn.execute(
            sql, parametres
        ).fetchall()

        annees = conn.execute("""
            SELECT DISTINCT annee
            FROM memoires
            WHERE valide = 1 AND publie = 1
            AND annee IS NOT NULL AND annee != ''
            ORDER BY annee DESC
        """).fetchall()

        domaines = conn.execute("""
            SELECT DISTINCT domaine
            FROM memoires
            WHERE valide = 1 AND publie = 1
            AND domaine IS NOT NULL AND domaine != ''
            ORDER BY domaine
        """).fetchall()

    finally:
        conn.close()

    return render_template(
        "recherche.html",
        memoires=memoires,
        q=q,
        annee=annee,
        domaine=domaine,
        annees=annees,
        domaines=domaines
    )


# ==================================================
# PAGE ACTUALITES
# ==================================================


@app.route("/actualites")
def actualites():

    conn = get_db()

    try:
        actualites = conn.execute("""
            SELECT *
            FROM actualites
            WHERE publie = 1
            ORDER BY date_publication DESC, id DESC
        """).fetchall()

    finally:
        conn.close()

    return render_template(
        "actualites.html",
        actualites=actualites
    )



# ==================================================
# PAGE CONTACT
# ==================================================

@app.route("/contact")
def contact():

    conn = get_db()
    try:
        coordonnees = conn.execute(
            "SELECT * FROM coordonnees WHERE id = 1"
        ).fetchone()
    finally:
        conn.close()

    telephone = coordonnees["telephone"] if coordonnees else ""
    telephone_lien = "".join(
        caractere for caractere in telephone
        if caractere.isdigit() or caractere == "+"
    )

    return render_template(
        "contact.html",
        coordonnees=coordonnees,
        telephone_lien=telephone_lien
    )


# ==================================================
# CONNEXION ADMINISTRATEUR
# ==================================================

@app.route("/admin", methods=["GET", "POST"])
def admin_connexion():

    if session.get("administrateur"):
        return redirect(url_for("admin_tableau"))

    if request.method == "POST":

        verifier_csrf()

        identifiant = request.form.get(
            "identifiant", ""
        ).strip()

        mot_de_passe = request.form.get(
            "mot_de_passe", ""
        )

        if (
            identifiant == ADMIN_USERNAME
            and check_password_hash(
                ADMIN_PASSWORD_HASH, mot_de_passe
            )
        ):

            session.clear()
            session["administrateur"] = True

            return redirect(url_for("admin_tableau"))

        flash("Identifiant ou mot de passe incorrect.")

    return render_template(
        "admin/login.html",
        csrf_token=generer_csrf()
    )


# ==================================================
# GESTION DES COORDONNEES DU DEPARTEMENT
# ==================================================

@app.route("/admin/coordonnees", methods=["GET", "POST"])
@administrateur_requis
def admin_coordonnees():

    if request.method == "POST":
        verifier_csrf()

        adresse = request.form.get("adresse", "").strip()
        telephone = request.form.get("telephone", "").strip()
        email = request.form.get("email", "").strip()
        site_web = request.form.get("site_web", "").strip()

        if not telephone and not email:
            flash("Veuillez renseigner au moins un numéro de téléphone ou une adresse e-mail.")
            return redirect(url_for("admin_coordonnees"))

        if (
            len(adresse) > 300
            or len(telephone) > 50
            or len(email) > 254
            or len(site_web) > 300
        ):
            flash("Un des champs dépasse la longueur autorisée.")
            return redirect(url_for("admin_coordonnees"))

        if email:
            partie_locale, separateur, domaine = email.partition("@")
            if (
                not separateur
                or not partie_locale
                or "." not in domaine
                or domaine.startswith(".")
                or domaine.endswith(".")
            ):
                flash("Veuillez saisir une adresse e-mail valide.")
                return redirect(url_for("admin_coordonnees"))

        if site_web and not site_web.lower().startswith(("https://", "http://")):
            flash("L'adresse du site web doit commencer par https:// ou http://.")
            return redirect(url_for("admin_coordonnees"))

        conn = get_db()
        try:
            conn.execute("""
                UPDATE coordonnees
                SET adresse = ?,
                    telephone = ?,
                    email = ?,
                    site_web = ?,
                    date_modification = datetime('now', 'localtime')
                WHERE id = 1
            """, (adresse, telephone, email, site_web))

            if conn.total_changes == 0:
                conn.execute("""
                    INSERT INTO coordonnees
                        (id, adresse, telephone, email, site_web, date_modification)
                    VALUES (1, ?, ?, ?, ?, datetime('now', 'localtime'))
                """, (adresse, telephone, email, site_web))

            conn.commit()
        except Exception:
            conn.rollback()
            app.logger.exception("Erreur lors de la mise à jour des coordonnées.")
            flash("Une erreur est survenue lors de l'enregistrement des coordonnées.")
            return redirect(url_for("admin_coordonnees"))
        finally:
            conn.close()

        flash("Les coordonnées du département ont été mises à jour.")
        return redirect(url_for("admin_coordonnees"))

    conn = get_db()
    try:
        coordonnees = conn.execute(
            "SELECT * FROM coordonnees WHERE id = 1"
        ).fetchone()
    finally:
        conn.close()

    return render_template(
        "admin/contact.html",
        coordonnees=coordonnees,
        csrf_token=generer_csrf()
    )


# ==================================================
# TABLEAU DE BORD ADMINISTRATEUR
# ==================================================

@app.route("/admin/tableau-de-bord")
@administrateur_requis
def admin_tableau():

    conn = get_db()

    try:

        memoires = conn.execute("""
            SELECT * FROM memoires
            ORDER BY id DESC
        """).fetchall()

    finally:
        conn.close()

    return render_template(
        "admin/dashboard.html",
        memoires=memoires,
        csrf_token=generer_csrf()
    )

# ==================================================
# ADMINISTRATION - LISTE DES ACTUALITES
# ==================================================

@app.route("/admin/actualites")
@administrateur_requis
def admin_actualites():

    conn = get_db()

    try:
        actualites = conn.execute("""
            SELECT *
            FROM actualites
            ORDER BY id DESC
        """).fetchall()

    finally:
        conn.close()

    return render_template(
        "admin/actualites.html",
        actualites=actualites,
        csrf_token=generer_csrf()
    )

# ==================================================
# ADMINISTRATION - AJOUTER UNE ACTUALITE
# ==================================================

@app.route("/admin/actualites/ajouter", methods=["GET", "POST"])
@administrateur_requis
def ajouter_actualite():

    if request.method == "POST":

        verifier_csrf()

        titre = request.form.get("titre", "").strip()
        resume = request.form.get("resume", "").strip()
        contenu = request.form.get("contenu", "").strip()

        if not titre or not contenu:
            flash("Le titre et le contenu sont obligatoires.", "error")
            return redirect(url_for("ajouter_actualite"))

        fichier = request.files.get("image")
        nom_image = None
        chemin_image = None

        if fichier and fichier.filename:

            extension = os.path.splitext(
                secure_filename(fichier.filename)
            )[1].lower()

            extensions_autorisees = {
                ".jpg", ".jpeg", ".png", ".webp"
            }

            if extension not in extensions_autorisees:
                flash("Format d'image non autorisé.", "error")
                return redirect(url_for("ajouter_actualite"))

            image_contenu = fichier.read(5 * 1024 * 1024 + 1)

            signatures = {
                ".jpg": (b"\xff\xd8\xff",),
                ".jpeg": (b"\xff\xd8\xff",),
                ".png": (b"\x89PNG\r\n\x1a\n",),
                ".webp": (b"RIFF",)
            }

            signature_valide = any(
                image_contenu.startswith(signature)
                for signature in signatures[extension]
            )

            if (
                not signature_valide
                or len(image_contenu) > 5 * 1024 * 1024
                or (
                    extension == ".webp"
                    and image_contenu[8:12] != b"WEBP"
                )
            ):
                flash("Image invalide ou dépassant 5 Mo.", "error")
                return redirect(url_for("ajouter_actualite"))

            nom_image = uuid.uuid4().hex + extension
            chemin_image = os.path.join(
                DOSSIER_ACTUALITES, nom_image
            )

            with open(chemin_image, "wb") as image_fichier:
                image_fichier.write(image_contenu)

        try:
            conn = get_db()

            try:
                conn.execute("""
                    INSERT INTO actualites (
                        titre, resume, contenu, image, publie
                    )
                    VALUES (?, ?, ?, ?, 0)
                """, (
                    titre, resume, contenu, nom_image
                ))

                conn.commit()

            finally:
                conn.close()

        except Exception:
            if chemin_image and os.path.isfile(chemin_image):
                os.remove(chemin_image)
            raise

        flash("L'actualité a été enregistrée avec succès.", "success")

        return redirect(url_for("admin_actualites"))

    return render_template(
        "admin/ajouter_actualite.html",
        csrf_token=generer_csrf()
    )


# ==================================================
# ADMINISTRATION - MODIFIER UNE ACTUALITE
# ==================================================

@app.route(
    "/admin/actualites/<int:actualite_id>/modifier",
    methods=["GET", "POST"]
)
@administrateur_requis
def modifier_actualite(actualite_id):

    conn = get_db()

    try:
        actualite = conn.execute(
            "SELECT * FROM actualites WHERE id = ?",
            (actualite_id,)
        ).fetchone()
    finally:
        conn.close()

    if actualite is None:
        abort(404)

    if request.method == "POST":

        verifier_csrf()

        titre = request.form.get("titre", "").strip()
        resume = request.form.get("resume", "").strip()
        contenu = request.form.get("contenu", "").strip()

        if not titre or not contenu:
            flash("Le titre et le contenu sont obligatoires.", "error")
            return redirect(
                url_for("modifier_actualite", actualite_id=actualite_id)
            )

        fichier = request.files.get("image")
        nouvelle_image = None
        nouveau_chemin = None

        if fichier and fichier.filename:

            extension = os.path.splitext(
                secure_filename(fichier.filename)
            )[1].lower()

            extensions_autorisees = {
                ".jpg", ".jpeg", ".png", ".webp"
            }

            if extension not in extensions_autorisees:
                flash("Format d'image non autorisé.", "error")
                return redirect(
                    url_for("modifier_actualite", actualite_id=actualite_id)
                )

            image_contenu = fichier.read(5 * 1024 * 1024 + 1)

            signatures = {
                ".jpg": (b"\xff\xd8\xff",),
                ".jpeg": (b"\xff\xd8\xff",),
                ".png": (b"\x89PNG\r\n\x1a\n",),
                ".webp": (b"RIFF",)
            }

            signature_valide = any(
                image_contenu.startswith(signature)
                for signature in signatures[extension]
            )

            if (
                not signature_valide
                or len(image_contenu) > 5 * 1024 * 1024
                or (
                    extension == ".webp"
                    and image_contenu[8:12] != b"WEBP"
                )
            ):
                flash("Image invalide ou dépassant 5 Mo.", "error")
                return redirect(
                    url_for("modifier_actualite", actualite_id=actualite_id)
                )

            nouvelle_image = uuid.uuid4().hex + extension
            nouveau_chemin = os.path.join(
                DOSSIER_ACTUALITES, nouvelle_image
            )

            with open(nouveau_chemin, "wb") as image_fichier:
                image_fichier.write(image_contenu)

        try:
            conn = get_db()

            try:
                if nouvelle_image:
                    conn.execute("""
                        UPDATE actualites
                        SET titre = ?,
                            resume = ?,
                            contenu = ?,
                            image = ?
                        WHERE id = ?
                    """, (
                        titre,
                        resume,
                        contenu,
                        nouvelle_image,
                        actualite_id
                    ))
                else:
                    conn.execute("""
                        UPDATE actualites
                        SET titre = ?,
                            resume = ?,
                            contenu = ?
                        WHERE id = ?
                    """, (
                        titre,
                        resume,
                        contenu,
                        actualite_id
                    ))

                conn.commit()

            finally:
                conn.close()

        except Exception:
            if nouveau_chemin and os.path.isfile(nouveau_chemin):
                os.remove(nouveau_chemin)
            raise

        # Suppression de l'ancienne image après remplacement réussi
        if nouvelle_image and actualite["image"]:
            ancien_nom = os.path.basename(actualite["image"])
            ancien_chemin = os.path.join(
                DOSSIER_ACTUALITES, ancien_nom
            )

            if os.path.isfile(ancien_chemin):
                os.remove(ancien_chemin)

        flash("L'actualité a été modifiée avec succès.", "success")

        return redirect(url_for("admin_actualites"))

    return render_template(
        "admin/modifier_actualite.html",
        actualite=actualite,
        csrf_token=generer_csrf()
    )


# ==================================================
# ADMINISTRATION - PUBLICATION DES ACTUALITES
# ==================================================

@app.route(
    "/admin/actualites/<int:actualite_id>/publication",
    methods=["POST"]
)
@administrateur_requis
def changer_publication_actualite(actualite_id):

    verifier_csrf()

    conn = get_db()

    try:
        actualite = conn.execute("""
            SELECT id, publie
            FROM actualites
            WHERE id = ?
        """, (actualite_id,)).fetchone()

        if actualite is None:
            abort(404)

        nouveau_statut = 0 if actualite["publie"] else 1

        if nouveau_statut == 1:
            conn.execute("""
                UPDATE actualites
                SET publie = 1,
                    date_publication = CURRENT_TIMESTAMP
                WHERE id = ?
            """, (actualite_id,))

            message = "L'actualité a été publiée avec succès."

        else:
            conn.execute("""
                UPDATE actualites
                SET publie = 0,
                    date_publication = NULL
                WHERE id = ?
            """, (actualite_id,))

            message = "L'actualité a été retirée de la publication."

        conn.commit()

    finally:
        conn.close()

    flash(message, "success")

    return redirect(url_for("admin_actualites"))


# ==================================================
# ADMINISTRATION - SUPPRIMER UNE ACTUALITE
# ==================================================

@app.route(
    "/admin/actualites/<int:actualite_id>/supprimer",
    methods=["POST"]
)
@administrateur_requis
def supprimer_actualite(actualite_id):

    verifier_csrf()

    conn = get_db()

    try:
        actualite = conn.execute("""
            SELECT id, image
            FROM actualites
            WHERE id = ?
        """, (actualite_id,)).fetchone()

        if actualite is None:
            abort(404)

        conn.execute("""
            DELETE FROM actualites
            WHERE id = ?
        """, (actualite_id,))

        conn.commit()

    finally:
        conn.close()

    # Supprimer l'image associée, si elle existe
    if actualite["image"]:
        nom_image = os.path.basename(actualite["image"])

        chemin_image = os.path.join(
            DOSSIER_ACTUALITES,
            nom_image
        )

        if os.path.isfile(chemin_image):
            os.remove(chemin_image)

    flash("L'actualité a été supprimée avec succès.", "success")

    return redirect(url_for("admin_actualites"))






# ==================================================
# AJOUTER UN MEMOIRE
# ==================================================

@app.route(
    "/admin/memoires/ajouter",
    methods=["GET", "POST"]
)
@administrateur_requis
def ajouter_memoire():

    if request.method == "POST":

        verifier_csrf()

        etudiant = request.form.get("etudiant", "").strip()
        titre = request.form.get("titre", "").strip()
        directeur = request.form.get("directeur", "").strip()
        codirecteur = request.form.get("codirecteur", "").strip()
        annee = request.form.get("annee", "").strip()
        domaine = request.form.get("domaine", "").strip()
        resume = request.form.get("resume", "").strip()

        fichier = request.files.get("fichier_pdf")

        if not etudiant or not titre or not domaine:
            flash("Veuillez remplir tous les champs obligatoires.")
            return redirect(url_for("ajouter_memoire"))

        if (
            len(etudiant) > 200
            or len(titre) > 500
            or len(directeur) > 200
            or len(codirecteur) > 200
            or len(annee) > 20
            or len(resume) > 10000
        ):
            flash("Certains champs dépassent la longueur autorisée.")
            return redirect(url_for("ajouter_memoire"))

        if not fichier or not fichier.filename:
            flash("Veuillez sélectionner un document PDF.")
            return redirect(url_for("ajouter_memoire"))

        if not fichier.filename.lower().endswith(".pdf"):
            flash("Seuls les documents PDF sont acceptés.")
            return redirect(url_for("ajouter_memoire"))

        debut_fichier = fichier.stream.read(5)
        fichier.stream.seek(0)

        if debut_fichier != b"%PDF-":
            flash("Le fichier sélectionné n'est pas un PDF valide.")
            return redirect(url_for("ajouter_memoire"))

        os.makedirs(DOSSIER_MEMOIRES, exist_ok=True)

        nom_fichier = uuid.uuid4().hex + ".pdf"

        chemin_fichier = os.path.join(
            DOSSIER_MEMOIRES,
            nom_fichier
        )

        chemin_enregistre = False

        try:

            fichier.save(chemin_fichier)
            chemin_enregistre = True

            conn = get_db()

            try:

                conn.execute("""
                    INSERT INTO memoires (
                        etudiant,
                        titre,
                        directeur,
                        codirecteur,
                        annee,
                        domaine,
                        resume,
                        fichier_pdf,
                        valide,
                        publie
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0)
                """, (
                    etudiant,
                    titre,
                    directeur,
                    codirecteur,
                    annee,
                    domaine,
                    resume,
                    "memoires/" + nom_fichier
                ))

                conn.commit()

            finally:
                conn.close()

            flash(
                "Mémoire enregistré avec succès. "
                "Il est maintenant en attente de validation."
            )

            return redirect(url_for("admin_tableau"))

        except Exception:

            if chemin_enregistre and os.path.exists(chemin_fichier):
                os.remove(chemin_fichier)

            app.logger.exception(
                "Erreur lors de l'enregistrement du mémoire."
            )

            flash(
                "Une erreur est survenue pendant "
                "l'enregistrement du mémoire."
            )

            return redirect(url_for("ajouter_memoire"))

    return render_template(
        "admin/ajouter_memoire.html",
        csrf_token=generer_csrf()
    )


# ==================================================
# VALIDATION D'UN MEMOIRE
# ==================================================

@app.route(
    "/admin/memoires/<int:memoire_id>/valider",
    methods=["POST"]
)
@administrateur_requis
def valider_memoire(memoire_id):

    verifier_csrf()

    conn = get_db()

    try:

        curseur = conn.execute("""
            UPDATE memoires
            SET valide = 1
            WHERE id = ?
        """, (memoire_id,))

        conn.commit()

        if curseur.rowcount:
            flash("Le mémoire a été validé avec succès.")
        else:
            flash("Mémoire introuvable.")

    finally:
        conn.close()

    return redirect(url_for("admin_tableau"))


# ==================================================
# PUBLICATION D'UN MEMOIRE
# ==================================================

@app.route(
    "/admin/memoires/<int:memoire_id>/publier",
    methods=["POST"]
)
@administrateur_requis
def publier_memoire(memoire_id):

    verifier_csrf()

    conn = get_db()

    try:

        curseur = conn.execute("""
            UPDATE memoires
            SET publie = 1,
                date_publication = datetime('now', 'localtime')
            WHERE id = ?
            AND valide = 1
        """, (memoire_id,))

        conn.commit()

        if curseur.rowcount:
            flash(
                "Le mémoire est maintenant publié dans la bibliothèque."
            )
        else:
            flash("Ce mémoire doit d'abord être validé.")

    finally:
        conn.close()

    return redirect(url_for("admin_tableau"))


# ==================================================
# CONSULTER UN MEMOIRE PDF
# ==================================================

@app.route(
    "/admin/memoires/consulter/<int:memoire_id>"
)
@administrateur_requis
def consulter_memoire(memoire_id):

    conn = get_db()

    try:

        memoire = conn.execute("""
            SELECT fichier_pdf
            FROM memoires
            WHERE id = ?
        """, (memoire_id,)).fetchone()

    finally:
        conn.close()

    if memoire is None or not memoire["fichier_pdf"]:
        flash("Le fichier PDF de ce mémoire est introuvable.")
        return redirect(url_for("admin_tableau"))

    nom_fichier = os.path.basename(
        memoire["fichier_pdf"]
    )

    chemin_dossier = os.path.realpath(DOSSIER_MEMOIRES)

    chemin_fichier = os.path.realpath(
        os.path.join(chemin_dossier, nom_fichier)
    )

    if (
        os.path.commonpath([chemin_dossier, chemin_fichier])
        != chemin_dossier
        or not os.path.isfile(chemin_fichier)
    ):
        flash("Le fichier PDF demandé est introuvable.")
        return redirect(url_for("admin_tableau"))

    return send_from_directory(
        chemin_dossier,
        nom_fichier,
        as_attachment=False
    )


# ==================================================
# CONSULTATION PUBLIQUE D'UN MEMOIRE PDF
# ==================================================

@app.route("/memoires/consulter/<int:memoire_id>")
def consulter_memoire_public(memoire_id):

    conn = get_db()

    try:
        memoire = conn.execute("""
            SELECT fichier_pdf
            FROM memoires
            WHERE id = ?
            AND valide = 1
            AND publie = 1
        """, (memoire_id,)).fetchone()

    finally:
        conn.close()

    if memoire is None or not memoire["fichier_pdf"]:
        abort(404)

    nom_fichier = os.path.basename(
        memoire["fichier_pdf"]
    )

    chemin_dossier = os.path.realpath(
        DOSSIER_MEMOIRES
    )

    chemin_fichier = os.path.realpath(
        os.path.join(chemin_dossier, nom_fichier)
    )

    if (
        os.path.commonpath([chemin_dossier, chemin_fichier])
        != chemin_dossier
        or not os.path.isfile(chemin_fichier)
    ):
        abort(404)

    return send_from_directory(
        chemin_dossier,
        nom_fichier,
        as_attachment=False
    )



# ==================================================
# MODIFIER UN MEMOIRE
# ==================================================

@app.route(
    "/admin/memoires/<int:memoire_id>/modifier",
    methods=["GET", "POST"]
)
@administrateur_requis
def modifier_memoire(memoire_id):

    conn = get_db()

    try:

        memoire = conn.execute("""
            SELECT *
            FROM memoires
            WHERE id = ?
        """, (memoire_id,)).fetchone()

        if memoire is None:
            flash("Mémoire introuvable.")
            return redirect(url_for("admin_tableau"))

        if request.method == "POST":

            verifier_csrf()

            etudiant = request.form.get("etudiant", "").strip()
            titre = request.form.get("titre", "").strip()
            directeur = request.form.get("directeur", "").strip()
            codirecteur = request.form.get("codirecteur", "").strip()
            annee = request.form.get("annee", "").strip()
            domaine = request.form.get("domaine", "").strip()
            resume = request.form.get("resume", "").strip()

            if not etudiant or not titre or not domaine:
                flash("Veuillez remplir les champs obligatoires.")
                return redirect(
                    url_for("modifier_memoire", memoire_id=memoire_id)
                )

            if (
                len(etudiant) > 200
                or len(titre) > 500
                or len(directeur) > 200
                or len(codirecteur) > 200
                or len(annee) > 20
                or len(resume) > 10000
            ):
                flash("Certains champs dépassent la longueur autorisée.")
                return redirect(
                    url_for("modifier_memoire", memoire_id=memoire_id)
                )

            conn.execute("""
                UPDATE memoires
                SET etudiant = ?,
                    titre = ?,
                    directeur = ?,
                    codirecteur = ?,
                    annee = ?,
                    domaine = ?,
                    resume = ?
                WHERE id = ?
            """, (
                etudiant,
                titre,
                directeur,
                codirecteur,
                annee,
                domaine,
                resume,
                memoire_id
            ))

            conn.commit()

            flash("Les informations du mémoire ont été modifiées.")
            return redirect(url_for("admin_tableau"))

        return render_template(
            "admin/modifier_memoire.html",
            memoire=memoire,
            csrf_token=generer_csrf()
        )

    finally:
        conn.close()


# ==================================================
# SUPPRIMER UN MEMOIRE
# ==================================================

@app.route(
    "/admin/memoires/<int:memoire_id>/supprimer",
    methods=["POST"]
)
@administrateur_requis
def supprimer_memoire(memoire_id):

    verifier_csrf()

    conn = get_db()

    try:

        memoire = conn.execute("""
            SELECT fichier_pdf
            FROM memoires
            WHERE id = ?
        """, (memoire_id,)).fetchone()

        if memoire is None:
            flash("Mémoire introuvable.")
            return redirect(url_for("admin_tableau"))

        chemin_fichier = None

        if memoire["fichier_pdf"]:

            nom_fichier = os.path.basename(
                memoire["fichier_pdf"]
            )

            chemin_dossier = os.path.realpath(DOSSIER_MEMOIRES)

            chemin_fichier = os.path.realpath(
                os.path.join(chemin_dossier, nom_fichier)
            )

            if (
                os.path.commonpath([chemin_dossier, chemin_fichier])
                != chemin_dossier
            ):
                flash("Chemin du fichier non autorisé.")
                return redirect(url_for("admin_tableau"))

        conn.execute("""
            DELETE FROM memoires
            WHERE id = ?
        """, (memoire_id,))

        conn.commit()

    except Exception:

        conn.rollback()
        app.logger.exception(
            "Erreur lors de la suppression du mémoire."
        )

        flash("Une erreur est survenue pendant la suppression.")
        return redirect(url_for("admin_tableau"))

    finally:
        conn.close()

    if chemin_fichier and os.path.isfile(chemin_fichier):

        try:
            os.remove(chemin_fichier)

        except OSError:

            app.logger.exception(
                "Impossible de supprimer le fichier PDF."
            )

            flash(
                "Le mémoire a été supprimé de la base, "
                "mais son fichier PDF n'a pas pu être supprimé."
            )

            return redirect(url_for("admin_tableau"))

    flash("Le mémoire et son fichier PDF ont été supprimés.")
    return redirect(url_for("admin_tableau"))


# ==================================================
# DECONNEXION ADMINISTRATEUR
# ==================================================

@app.route(
    "/admin/deconnexion",
    methods=["POST"]
)
@administrateur_requis
def admin_deconnexion():

    verifier_csrf()

    session.clear()

    return redirect(url_for("admin_connexion"))


# ==================================================
# CORPS PROFESSORAL - AFFICHAGE PUBLIC
# ==================================================

@app.route("/professeurs")
def liste_professeurs():

    conn = get_db()

    try:
        professeurs = conn.execute("""
            SELECT *
            FROM professeurs
            ORDER BY ordre_affichage ASC, nom COLLATE NOCASE ASC
        """).fetchall()

    finally:
        conn.close()

    return render_template(
        "professeurs.html",
        professeurs=professeurs
    )


# ==================================================
# ADMINISTRATION - LISTE DES PROFESSEURS
# ==================================================

@app.route("/admin/professeurs")
@administrateur_requis
def admin_professeurs():

    conn = get_db()

    try:
        professeurs = conn.execute("""
            SELECT *
            FROM professeurs
            ORDER BY ordre_affichage ASC, nom COLLATE NOCASE ASC
        """).fetchall()

    finally:
        conn.close()

    return render_template(
        "admin/professeurs.html",
        professeurs=professeurs,
        csrf_token=generer_csrf()
    )



# ==================================================
# AJOUTER UN PROFESSEUR
# ==================================================

@app.route("/admin/professeurs/ajouter", methods=["GET", "POST"])
@administrateur_requis
def ajouter_professeur():

    if request.method == "POST":
        verifier_csrf()

        nom = request.form.get("nom", "").strip()
        grade = request.form.get("grade", "").strip()
        specialite = request.form.get("specialite", "").strip()
        fonction = request.form.get("fonction", "").strip()
        biographie = request.form.get("biographie", "").strip()
        email = request.form.get("email", "").strip()

        try:
            ordre = int(request.form.get("ordre_affichage", "0"))
        except ValueError:
            ordre = 0

        fichier = request.files.get("photo")

        if not nom or not grade:
            flash("Le nom et le grade sont obligatoires.", "error")
            return redirect(url_for("ajouter_professeur"))

        if not fichier or not fichier.filename:
            flash("Veuillez sélectionner une photo.", "error")
            return redirect(url_for("ajouter_professeur"))

        extension = os.path.splitext(
            secure_filename(fichier.filename)
        )[1].lower()

        extensions_autorisees = {".jpg", ".jpeg", ".png", ".webp"}

        if extension not in extensions_autorisees:
            flash("Format de photo non autorisé.", "error")
            return redirect(url_for("ajouter_professeur"))

        contenu = fichier.read(5 * 1024 * 1024 + 1)

        signatures = {
            ".jpg": (b"\xff\xd8\xff",),
            ".jpeg": (b"\xff\xd8\xff",),
            ".png": (b"\x89PNG\r\n\x1a\n",),
            ".webp": (b"RIFF",)
        }

        signature_valide = any(
            contenu.startswith(signature)
            for signature in signatures[extension]
        )

        if (
            not signature_valide
            or len(contenu) > 5 * 1024 * 1024
            or (
                extension == ".webp"
                and contenu[8:12] != b"WEBP"
            )
        ):
            flash("Photo invalide ou dépassant 5 Mo.", "error")
            return redirect(url_for("ajouter_professeur"))

        nom_photo = uuid.uuid4().hex + extension
        chemin_photo = os.path.join(DOSSIER_PROFESSEURS, nom_photo)

        try:
            with open(chemin_photo, "wb") as photo:
                photo.write(contenu)

            conn = get_db()
            try:
                conn.execute("""
                    INSERT INTO professeurs (
                        nom, grade, specialite, fonction,
                        biographie, email, photo, ordre_affichage
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    nom, grade, specialite, fonction,
                    biographie, email, nom_photo, ordre
                ))
                conn.commit()
            finally:
                conn.close()

        except Exception:
            if os.path.exists(chemin_photo):
                os.remove(chemin_photo)
            raise

        flash("Le professeur a été ajouté avec succès.", "success")
        return redirect(url_for("admin_professeurs"))

    return render_template(
        "admin/ajouter_professeur.html",
        csrf_token=generer_csrf()
    )


# ==================================================
# MODIFIER UN PROFESSEUR
# ==================================================

@app.route(
    "/admin/professeurs/<int:professeur_id>/modifier",
    methods=["GET", "POST"]
)
@administrateur_requis
def modifier_professeur(professeur_id):

    conn = get_db()

    try:
        professeur = conn.execute(
            "SELECT * FROM professeurs WHERE id = ?",
            (professeur_id,)
        ).fetchone()
    finally:
        conn.close()

    if professeur is None:
        abort(404)

    if request.method == "POST":
        verifier_csrf()

        nom = request.form.get("nom", "").strip()
        grade = request.form.get("grade", "").strip()
        specialite = request.form.get("specialite", "").strip()
        fonction = request.form.get("fonction", "").strip()
        biographie = request.form.get("biographie", "").strip()
        email = request.form.get("email", "").strip()

        try:
            ordre = int(request.form.get("ordre_affichage", "0"))
        except ValueError:
            ordre = 0

        if not nom or not grade:
            flash("Le nom et le grade sont obligatoires.", "error")
            return redirect(
                url_for("modifier_professeur", professeur_id=professeur_id)
            )

        nouveau_fichier = request.files.get("photo")
        nouvelle_photo = None
        nouveau_chemin = None

        if nouveau_fichier and nouveau_fichier.filename:
            extension = os.path.splitext(
                secure_filename(nouveau_fichier.filename)
            )[1].lower()

            extensions_autorisees = {".jpg", ".jpeg", ".png", ".webp"}

            if extension not in extensions_autorisees:
                flash("Format de photo non autorisé.", "error")
                return redirect(
                    url_for("modifier_professeur", professeur_id=professeur_id)
                )

            contenu = nouveau_fichier.read(5 * 1024 * 1024 + 1)

            signatures = {
                ".jpg": (b"\xff\xd8\xff",),
                ".jpeg": (b"\xff\xd8\xff",),
                ".png": (b"\x89PNG\r\n\x1a\n",),
                ".webp": (b"RIFF",)
            }

            signature_valide = any(
                contenu.startswith(signature)
                for signature in signatures[extension]
            )

            if (
                not signature_valide
                or len(contenu) > 5 * 1024 * 1024
                or (
                    extension == ".webp"
                    and contenu[8:12] != b"WEBP"
                )
            ):
                flash("Photo invalide ou dépassant 5 Mo.", "error")
                return redirect(
                    url_for("modifier_professeur", professeur_id=professeur_id)
                )

            nouvelle_photo = uuid.uuid4().hex + extension
            nouveau_chemin = os.path.join(
                DOSSIER_PROFESSEURS, nouvelle_photo
            )

            with open(nouveau_chemin, "wb") as photo:
                photo.write(contenu)

        try:
            conn = get_db()
            try:
                if nouvelle_photo:
                    conn.execute("""
                        UPDATE professeurs
                        SET nom=?, grade=?, specialite=?, fonction=?,
                            biographie=?, email=?, photo=?, ordre_affichage=?
                        WHERE id=?
                    """, (
                        nom, grade, specialite, fonction,
                        biographie, email, nouvelle_photo, ordre,
                        professeur_id
                    ))
                else:
                    conn.execute("""
                        UPDATE professeurs
                        SET nom=?, grade=?, specialite=?, fonction=?,
                            biographie=?, email=?, ordre_affichage=?
                        WHERE id=?
                    """, (
                        nom, grade, specialite, fonction,
                        biographie, email, ordre, professeur_id
                    ))

                conn.commit()
            finally:
                conn.close()

        except Exception:
            if nouveau_chemin and os.path.exists(nouveau_chemin):
                os.remove(nouveau_chemin)
            raise

        if nouvelle_photo and professeur["photo"]:
            ancien_nom = os.path.basename(professeur["photo"])
            ancien_chemin = os.path.join(
                DOSSIER_PROFESSEURS, ancien_nom
            )
            if os.path.isfile(ancien_chemin):
                os.remove(ancien_chemin)

        flash("Le profil du professeur a été modifié.", "success")
        return redirect(url_for("admin_professeurs"))

    return render_template(
        "admin/modifier_professeur.html",
        professeur=professeur,
        csrf_token=generer_csrf()
    )


# ==================================================
# SUPPRIMER UN PROFESSEUR
# ==================================================

@app.route(
    "/admin/professeurs/<int:professeur_id>/supprimer",
    methods=["POST"]
)
@administrateur_requis
def supprimer_professeur(professeur_id):

    verifier_csrf()

    conn = get_db()

    try:
        professeur = conn.execute(
            "SELECT photo FROM professeurs WHERE id = ?",
            (professeur_id,)
        ).fetchone()

        if professeur is None:
            abort(404)

        conn.execute(
            "DELETE FROM professeurs WHERE id = ?",
            (professeur_id,)
        )
        conn.commit()

    finally:
        conn.close()

    if professeur["photo"]:
        nom_photo = os.path.basename(professeur["photo"])
        chemin_photo = os.path.join(
            DOSSIER_PROFESSEURS, nom_photo
        )

        if os.path.isfile(chemin_photo):
            os.remove(chemin_photo)

    flash("Le professeur a été supprimé.", "success")
    return redirect(url_for("admin_professeurs"))


# ==================================================
# ADMINISTRATION - HISTORIQUE DES CHEFS DE DEPARTEMENT
# ==================================================

@app.route("/admin/historique")
@administrateur_requis
def admin_historique():
    conn = get_db()
    try:
        chefs = conn.execute("""
            SELECT *
            FROM chefs_departement
            ORDER BY ordre_affichage ASC, id ASC
        """).fetchall()
    finally:
        conn.close()

    return render_template(
        "admin/historique.html",
        chefs=chefs,
        csrf_token=generer_csrf()
    )


def _enregistrer_photo_historique(fichier):
    """Valide et enregistre une photographie de chef de département."""
    extension = os.path.splitext(
        secure_filename(fichier.filename)
    )[1].lower()

    extensions_autorisees = {".jpg", ".jpeg", ".png", ".webp"}
    if extension not in extensions_autorisees:
        raise ValueError("Format de photo non autorisé.")

    contenu = fichier.read(5 * 1024 * 1024 + 1)
    signatures = {
        ".jpg": (b"\xff\xd8\xff",),
        ".jpeg": (b"\xff\xd8\xff",),
        ".png": (b"\x89PNG\r\n\x1a\n",),
        ".webp": (b"RIFF",)
    }
    signature_valide = any(
        contenu.startswith(signature)
        for signature in signatures[extension]
    )

    if (
        not signature_valide
        or len(contenu) > 5 * 1024 * 1024
        or (extension == ".webp" and contenu[8:12] != b"WEBP")
    ):
        raise ValueError("Photo invalide ou dépassant 5 Mo.")

    nom_photo = uuid.uuid4().hex + extension
    chemin_photo = os.path.join(DOSSIER_HISTORIQUE, nom_photo)
    with open(chemin_photo, "wb") as photo:
        photo.write(contenu)
    return nom_photo, chemin_photo


@app.route("/admin/historique/ajouter", methods=["GET", "POST"])
@administrateur_requis
def ajouter_chef_departement():
    if request.method == "POST":
        verifier_csrf()

        nom = request.form.get("nom", "").strip()
        periode = request.form.get("periode", "").strip()
        biographie = request.form.get("biographie", "").strip()

        try:
            ordre = int(request.form.get("ordre_affichage", "0"))
        except ValueError:
            ordre = 0

        if not nom or not periode:
            flash("Le nom et la période du mandat sont obligatoires.", "error")
            return redirect(url_for("ajouter_chef_departement"))

        fichier = request.files.get("photo")
        nom_photo = None
        chemin_photo = None

        if fichier and fichier.filename:
            try:
                nom_photo, chemin_photo = _enregistrer_photo_historique(fichier)
            except ValueError as erreur:
                flash(str(erreur), "error")
                return redirect(url_for("ajouter_chef_departement"))

        try:
            conn = get_db()
            try:
                conn.execute("""
                    INSERT INTO chefs_departement
                    (nom, periode, biographie, photo, ordre_affichage)
                    VALUES (?, ?, ?, ?, ?)
                """, (nom, periode, biographie, nom_photo, ordre))
                conn.commit()
            finally:
                conn.close()
        except Exception:
            if chemin_photo and os.path.isfile(chemin_photo):
                os.remove(chemin_photo)
            raise

        flash("Le chef de département a été ajouté à l'historique.", "success")
        return redirect(url_for("admin_historique"))

    return render_template(
        "admin/ajouter_chef_historique.html",
        csrf_token=generer_csrf()
    )


@app.route(
    "/admin/historique/<int:chef_id>/modifier",
    methods=["GET", "POST"]
)
@administrateur_requis
def modifier_chef_departement(chef_id):
    conn = get_db()
    try:
        chef = conn.execute(
            "SELECT * FROM chefs_departement WHERE id = ?",
            (chef_id,)
        ).fetchone()
    finally:
        conn.close()

    if chef is None:
        abort(404)

    if request.method == "POST":
        verifier_csrf()

        nom = request.form.get("nom", "").strip()
        periode = request.form.get("periode", "").strip()
        biographie = request.form.get("biographie", "").strip()

        try:
            ordre = int(request.form.get("ordre_affichage", "0"))
        except ValueError:
            ordre = 0

        if not nom or not periode:
            flash("Le nom et la période du mandat sont obligatoires.", "error")
            return redirect(
                url_for("modifier_chef_departement", chef_id=chef_id)
            )

        fichier = request.files.get("photo")
        nouvelle_photo = None
        nouveau_chemin = None

        if fichier and fichier.filename:
            try:
                nouvelle_photo, nouveau_chemin = _enregistrer_photo_historique(fichier)
            except ValueError as erreur:
                flash(str(erreur), "error")
                return redirect(
                    url_for("modifier_chef_departement", chef_id=chef_id)
                )

        try:
            conn = get_db()
            try:
                if nouvelle_photo:
                    conn.execute("""
                        UPDATE chefs_departement
                        SET nom=?, periode=?, biographie=?, photo=?, ordre_affichage=?
                        WHERE id=?
                    """, (
                        nom, periode, biographie, nouvelle_photo,
                        ordre, chef_id
                    ))
                else:
                    conn.execute("""
                        UPDATE chefs_departement
                        SET nom=?, periode=?, biographie=?, ordre_affichage=?
                        WHERE id=?
                    """, (nom, periode, biographie, ordre, chef_id))
                conn.commit()
            finally:
                conn.close()
        except Exception:
            if nouveau_chemin and os.path.isfile(nouveau_chemin):
                os.remove(nouveau_chemin)
            raise

        if nouvelle_photo and chef["photo"]:
            ancien_nom = os.path.basename(chef["photo"])
            ancien_chemin = os.path.join(DOSSIER_HISTORIQUE, ancien_nom)
            if os.path.isfile(ancien_chemin):
                os.remove(ancien_chemin)

        flash("Les informations historiques ont été mises à jour.", "success")
        return redirect(url_for("admin_historique"))

    return render_template(
        "admin/modifier_chef_historique.html",
        chef=chef,
        csrf_token=generer_csrf()
    )


@app.route("/admin/historique/<int:chef_id>/supprimer", methods=["POST"])
@administrateur_requis
def supprimer_chef_departement(chef_id):
    verifier_csrf()

    conn = get_db()
    try:
        chef = conn.execute(
            "SELECT photo FROM chefs_departement WHERE id = ?",
            (chef_id,)
        ).fetchone()

        if chef is None:
            abort(404)

        conn.execute(
            "DELETE FROM chefs_departement WHERE id = ?",
            (chef_id,)
        )
        conn.commit()
    finally:
        conn.close()

    if chef["photo"]:
        nom_photo = os.path.basename(chef["photo"])
        chemin_photo = os.path.join(DOSSIER_HISTORIQUE, nom_photo)
        if os.path.isfile(chemin_photo):
            os.remove(chemin_photo)

    flash("L'entrée historique a été supprimée.", "success")
    return redirect(url_for("admin_historique"))



# ==================================================
# GESTION DES FICHIERS TROP VOLUMINEUX
# ==================================================

@app.errorhandler(413)
def fichier_trop_volumineux(erreur):

    return (
        "Le fichier est trop volumineux. "
        "La taille maximale autorisée est de 16 Mo.",
        413
    )



# ==================================================
# LANCEMENT DE L'APPLICATION
# ==================================================

if __name__ == "__main__":
    initialiser_base()
    app.run(debug=False, host="127.0.0.1", port=5000)
