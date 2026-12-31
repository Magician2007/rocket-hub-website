from pathlib import Path
import base64
import json
import os
import secrets
import sqlite3
import uuid
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from flask_wtf.csrf import CSRFProtect
from werkzeug.utils import secure_filename


# --------------------------------------------------
# PATHS AND STORAGE
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent

DATA_DIR = Path(
    os.getenv("ROCKET_HUB_DATA_DIR", str(BASE_DIR))
).expanduser()

DATA_DIR.mkdir(parents=True, exist_ok=True)

REPLAY_DIR = DATA_DIR / "replays"
DATABASE = DATA_DIR / "rocket_hub.db"

REPLAY_DIR.mkdir(parents=True, exist_ok=True)


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

ALLOWED_EXTENSION = ".replay"
MAX_UPLOAD_MB = 100

EPIC_AUTHORIZE_URL = "https://www.epicgames.com/id/authorize"
EPIC_TOKEN_URL = "https://api.epicgames.dev/epic/oauth/v2/token"
EPIC_USER_INFO_URL = "https://api.epicgames.dev/epic/oauth/v2/userInfo"

EPIC_SCOPE = "basic_profile"

EPIC_REDIRECT_URI = os.getenv(
    "EPIC_REDIRECT_URI",
    "http://127.0.0.1:5000/epic/callback",
)


# --------------------------------------------------
# FLASK APPLICATION
# --------------------------------------------------

app = Flask(__name__)

SECRET_KEY = os.getenv("ROCKET_HUB_SECRET_KEY")

if os.getenv("ROCKET_HUB_ENV", "").lower() == "production":
    if not SECRET_KEY:
        raise RuntimeError(
            "ROCKET_HUB_SECRET_KEY must be configured in production."
        )

app.secret_key = SECRET_KEY or secrets.token_hex(32)

app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024

# Protect POST requests against Cross-Site Request Forgery.
csrf = CSRFProtect(app)


# --------------------------------------------------
# DATABASE
# --------------------------------------------------

def connect_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    with connect_db() as db:
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS replays (
                id TEXT PRIMARY KEY,
                original_name TEXT NOT NULL,
                stored_name TEXT NOT NULL UNIQUE,
                uploaded_at TEXT NOT NULL,
                file_size INTEGER NOT NULL
            )
            """
        )

        db.execute(
            """
            CREATE TABLE IF NOT EXISTS epic_account (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                account_id TEXT NOT NULL,
                display_name TEXT NOT NULL,
                connected_at TEXT NOT NULL
            )
            """
        )

        db.commit()


def get_epic_account():
    with connect_db() as db:
        return db.execute(
            "SELECT account_id, display_name, connected_at "
            "FROM epic_account WHERE id = 1"
        ).fetchone()


# --------------------------------------------------
# EPIC GAMES AUTHENTICATION
# --------------------------------------------------

def epic_credentials_configured():
    return bool(
        os.getenv("EPIC_CLIENT_ID")
        and os.getenv("EPIC_CLIENT_SECRET")
        and os.getenv("EPIC_DEPLOYMENT_ID")
    )


def post_epic_token(code):
    client_id = os.getenv("EPIC_CLIENT_ID")
    client_secret = os.getenv("EPIC_CLIENT_SECRET")
    deployment_id = os.getenv("EPIC_DEPLOYMENT_ID")

    if not client_id or not client_secret or not deployment_id:
        raise RuntimeError(
            "Epic login is not configured. Set the required "
            "Epic environment variables."
        )

    credentials = f"{client_id}:{client_secret}".encode("utf-8")
    basic_auth = base64.b64encode(credentials).decode("ascii")

    form_data = {
        "grant_type": "authorization_code",
        "deployment_id": deployment_id,
        "scope": EPIC_SCOPE,
        "code": code,
        "redirect_uri": EPIC_REDIRECT_URI,
    }

    req = Request(
        EPIC_TOKEN_URL,
        data=urlencode(form_data).encode("utf-8"),
        headers={
            "Authorization": f"Basic {basic_auth}",
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
        method="POST",
    )

    with urlopen(req, timeout=20) as response:
        return json.loads(response.read().decode("utf-8"))


def get_epic_user_info(access_token):
    req = Request(
        EPIC_USER_INFO_URL,
        headers={
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/json",
        },
        method="GET",
    )

    with urlopen(req, timeout=20) as response:
        return json.loads(response.read().decode("utf-8"))


# --------------------------------------------------
# HOME PAGE
# --------------------------------------------------

@app.route("/")
def index():
    with connect_db() as db:
        replays = db.execute(
            "SELECT * FROM replays ORDER BY uploaded_at DESC"
        ).fetchall()

    total_size = sum(
        replay["file_size"] for replay in replays
    )

    return render_template(
        "index.html",
        replays=replays,
        replay_count=len(replays),
        total_size_mb=round(total_size / (1024 * 1024), 2),
        epic_account=get_epic_account(),
        epic_configured=epic_credentials_configured(),
    )


# --------------------------------------------------
# EPIC LOGIN
# --------------------------------------------------

@app.get("/epic/login")
def epic_login():
    client_id = os.getenv("EPIC_CLIENT_ID")

    if (
        not client_id
        or not os.getenv("EPIC_CLIENT_SECRET")
        or not os.getenv("EPIC_DEPLOYMENT_ID")
    ):
        flash(
            "Epic login needs its Developer Portal settings first. "
            "Your replay library is unaffected.",
            "error",
        )
        return redirect(url_for("index"))

    state = secrets.token_urlsafe(32)
    session["epic_oauth_state"] = state

    params = {
        "client_id": client_id,
        "response_type": "code",
        "scope": EPIC_SCOPE,
        "redirect_uri": EPIC_REDIRECT_URI,
        "state": state,
    }

    return redirect(
        f"{EPIC_AUTHORIZE_URL}?{urlencode(params)}"
    )


@app.get("/epic/callback")
def epic_callback():
    returned_state = request.args.get("state", "")
    expected_state = session.pop("epic_oauth_state", None)

    if not expected_state or not secrets.compare_digest(
        returned_state, expected_state
    ):
        flash(
            "Epic sign-in could not be verified. Please try again.",
            "error",
        )
        return redirect(url_for("index"))

    if request.args.get("error"):
        flash(
            "Epic sign-in was cancelled or declined. "
            "No account was connected.",
            "error",
        )
        return redirect(url_for("index"))

    authorization_code = request.args.get("code")

    if not authorization_code:
        flash(
            "Epic did not return an authorization code.",
            "error",
        )
        return redirect(url_for("index"))

    try:
        token_data = post_epic_token(authorization_code)
        access_token = token_data.get("access_token")

        if not access_token:
            raise RuntimeError(
                "Epic did not return an access token."
            )

        user_info = get_epic_user_info(access_token)

        account_id = (
            user_info.get("account_id")
            or token_data.get("account_id")
        )

        display_name = (
            user_info.get("displayName")
            or user_info.get("display_name")
            or user_info.get("preferred_username")
            or "Epic account"
        )

        if not account_id:
            raise RuntimeError(
                "Epic sign-in worked, but the account ID "
                "was not returned."
            )

        connected_at = datetime.now(
            timezone.utc
        ).isoformat(timespec="seconds")

        # Only the account identifier and display name
        # are saved. OAuth tokens are not stored.
        with connect_db() as db:
            db.execute(
                """
                INSERT INTO epic_account (
                    id,
                    account_id,
                    display_name,
                    connected_at
                )
                VALUES (1, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    account_id = excluded.account_id,
                    display_name = excluded.display_name,
                    connected_at = excluded.connected_at
                """,
                (
                    account_id,
                    display_name,
                    connected_at,
                ),
            )

            db.commit()

        flash(
            f"Connected Epic account: {display_name}",
            "success",
        )

    except HTTPError as error:
        flash(
            f"Epic rejected the sign-in request "
            f"(HTTP {error.code}). Check the Developer "
            "Portal settings and redirect URL.",
            "error",
        )

    except (URLError, TimeoutError):
        flash(
            "Rocket Hub could not reach Epic. "
            "Check your internet connection.",
            "error",
        )

    except (ValueError, RuntimeError):
        flash(
            "Epic sign-in could not be completed. "
            "Check the client, deployment, permissions "
            "and redirect URL settings.",
            "error",
        )

    return redirect(url_for("index"))


@app.post("/epic/logout")
def epic_logout():
    with connect_db() as db:
        db.execute(
            "DELETE FROM epic_account WHERE id = 1"
        )
        db.commit()

    flash(
        "Epic account disconnected from Rocket Hub.",
        "success",
    )

    return redirect(url_for("index"))


# --------------------------------------------------
# REPLAY UPLOAD
# --------------------------------------------------

@app.post("/upload")
def upload_replay():
    uploaded_file = request.files.get("replay_file")

    if uploaded_file is None or uploaded_file.filename == "":
        flash("Choose a replay file first.", "error")
        return redirect(url_for("index"))

    original_name = secure_filename(
        uploaded_file.filename
    )

    if not original_name.lower().endswith(ALLOWED_EXTENSION):
        flash(
            "Only .replay files are accepted.",
            "error",
        )
        return redirect(url_for("index"))

    replay_id = uuid.uuid4().hex
    stored_name = f"{replay_id}.replay"

    destination = REPLAY_DIR / stored_name
    uploaded_file.save(destination)

    if destination.stat().st_size == 0:
        destination.unlink(missing_ok=True)
        flash(
            "That file is empty, so it was not added.",
            "error",
        )
        return redirect(url_for("index"))

    uploaded_at = datetime.now(
        timezone.utc
    ).isoformat(timespec="seconds")

    with connect_db() as db:
        db.execute(
            """
            INSERT INTO replays (
                id,
                original_name,
                stored

@app.post("/upload")
def upload_replay():
    uploaded_file = request.files.get("replay_file")

    if uploaded_file is None or uploaded_file.filename == "":
        flash("Choose a replay file first.", "error")
        return redirect(url_for("index"))

    original_name = secure_filename(uploaded_file.filename)

    if not original_name.lower().endswith(ALLOWED_EXTENSION):
        flash("Only .replay files are accepted.", "error")
        return redirect(url_for("index"))

    replay_id = uuid.uuid4().hex
    stored_name = f"{replay_id}.replay"
    destination = REPLAY_DIR / stored_name

    try:
        uploaded_file.save(destination)

        file_size = destination.stat().st_size

        if file_size == 0:
            destination.unlink(missing_ok=True)
            flash("That file is empty, so it was not added.", "error")
            return redirect(url_for("index"))

        uploaded_at = datetime.now(
            timezone.utc
        ).isoformat(timespec="seconds")

        with connect_db() as db:
            db.execute(
                """
                INSERT INTO replays (
                    id,
                    original_name,
                    stored_name,
                    uploaded_at,
                    file_size
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    replay_id,
                    original_name,
                    stored_name,
                    uploaded_at,
                    file_size,
                ),
            )
            db.commit()

    except Exception:
        destination.unlink(missing_ok=True)
        raise

    flash("Replay uploaded successfully.", "success")
    return redirect(url_for("index"))


# --------------------------------------------------
# REPLAY DOWNLOAD
# --------------------------------------------------

@app.get("/download/<replay_id>")
def download_replay(replay_id):
    with connect_db() as db:
        replay = db.execute(
            "SELECT * FROM replays WHERE id = ?",
            (replay_id,),
        ).fetchone()

    if replay is None:
        abort(404)

    return send_from_directory(
        REPLAY_DIR,
        replay["stored_name"],
        as_attachment=True,
        download_name=replay["original_name"],
    )


# --------------------------------------------------
# REPLAY DELETE
# --------------------------------------------------

@app.post("/delete/<replay_id>")
def delete_replay(replay_id):
    with connect_db() as db:
        replay = db.execute(
            "SELECT * FROM replays WHERE id = ?",
            (replay_id,),
        ).fetchone()

        if replay is None:
            abort(404)

        file_path = REPLAY_DIR / replay["stored_name"]

        file_path.unlink(missing_ok=True)

        db.execute(
            "DELETE FROM replays WHERE id = ?",
            (replay_id,),
        )
        db.commit()

    flash("Replay deleted successfully.", "success")
    return redirect(url_for("index"))


# --------------------------------------------------
# UPLOAD SIZE ERROR
# --------------------------------------------------

@app.errorhandler(413)
def request_entity_too_large(error):
    flash(
        f"That upload is too large. The limit is {MAX_UPLOAD_MB} MB.",
        "error",
    )
    return redirect(url_for("index")), 303


# --------------------------------------------------
# LOCAL DEVELOPMENT
# --------------------------------------------------

if __name__ == "__main__":
    initialize_database()

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
    )
