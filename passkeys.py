"""Discoverable, user-verified WebAuthn credentials for organizers."""
from contextlib import closing
import hashlib
import json
import secrets
import sqlite3
import time
from urllib.parse import urlsplit

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse
import webauthn as wa
from webauthn.helpers import base64url_to_bytes
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor,
    ResidentKeyRequirement, UserVerificationRequirement,
)


def initialize(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS passkeys (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
            handle BLOB NOT NULL, credential BLOB UNIQUE NOT NULL,
            public_key BLOB NOT NULL, counter INTEGER NOT NULL, label TEXT NOT NULL,
            created TEXT DEFAULT CURRENT_TIMESTAMP, last_used TEXT
        );
        CREATE INDEX IF NOT EXISTS passkeys_owner ON passkeys(user_id);
        CREATE TABLE IF NOT EXISTS passkey_requests (
            token TEXT PRIMARY KEY, challenge BLOB NOT NULL, expires INTEGER NOT NULL,
            user_id INTEGER, handle BLOB, label TEXT, auth_state BLOB
        );
        CREATE INDEX IF NOT EXISTS passkey_expiry ON passkey_requests(expires);
    """)


def revoke_all(db, uid):
    db.execute("DELETE FROM passkeys WHERE user_id=?", (uid,))
    db.execute("DELETE FROM passkey_requests WHERE user_id=?", (uid,))


def auth_state(user):
    fields = ["password_hash", "mfa_enabled", "totp_enabled", "totp_secret"]
    return hashlib.sha256(json.dumps([user[k] for k in fields]).encode()).digest()


def active_user(db, uid):
    row = db.execute("SELECT * FROM users WHERE id=? AND COALESCE(is_disabled,0)=0", (uid,)).fetchone()
    if not row:
        raise HTTPException(403, "Account unavailable.")
    return row


def install(app, templates, get_db, base_url, passwords, verify_code, login):
    def keys_for(uid):
        with closing(get_db()) as db:
            return db.execute("SELECT id,label,created,last_used FROM passkeys WHERE user_id=? ORDER BY id",
                              (uid,)).fetchall()

    templates.env.globals["keys_for"] = keys_for

    @app.post("/passkeys/{action}")
    def passkey(request: Request, action: str, data: dict):
        origin = base_url()
        site = urlsplit(origin)
        if (not site.hostname or request.headers.get("origin") != origin
                or (site.scheme != "https" and site.hostname not in ("localhost", "127.0.0.1"))
                or not request.session.get("csrf_token")
                or request.headers.get("x-csrf-token") != request.session["csrf_token"]):
            raise HTTPException(403, "Refresh the page and try again.")
        uid = request.session.get("user_id")
        with closing(get_db()) as db, db:
            if action in ("add", "remove"):
                user = active_user(db, uid)
                password, code = data.get("password"), data.get("code")
                if (not isinstance(password, str) or not passwords.verify(password, user["password_hash"])
                        or (user["mfa_enabled"] and not (user["totp_enabled"] and isinstance(code, str)
                            and verify_code(user["totp_secret"], code)))):
                    raise HTTPException(403, "Check your password and any required authenticator code.")
                if action == "remove":
                    if type(data.get("id")) is not int or not db.execute(
                        "DELETE FROM passkeys WHERE id=? AND user_id=?", (data["id"], uid)
                    ).rowcount:
                        raise HTTPException(404, "Passkey unavailable.")
                    return {"ok": True}

            if action in ("add", "login"):
                registering = action == "add"
                if not registering and uid:
                    raise HTTPException(409, "Sign out first.")
                handle = label = state = None
                uv = UserVerificationRequirement.REQUIRED
                if registering:
                    label = data.get("label")
                    if not isinstance(label, str) or not 1 <= len(label.strip()) <= 60:
                        raise HTTPException(400, "Enter a passkey name (1–60 characters).")
                    keys = db.execute("SELECT handle,credential FROM passkeys WHERE user_id=?", (uid,)).fetchall()
                    handle = keys[0]["handle"] if keys else secrets.token_bytes(32)
                    state = auth_state(user)
                    options = wa.generate_registration_options(
                        rp_id=site.hostname, rp_name="Game Night Organizer", user_id=handle,
                        user_name=user["email"], user_display_name=user["name"],
                        authenticator_selection=AuthenticatorSelectionCriteria(
                            resident_key=ResidentKeyRequirement.REQUIRED, require_resident_key=True,
                            user_verification=uv),
                        exclude_credentials=[PublicKeyCredentialDescriptor(id=k["credential"]) for k in keys])
                else:
                    options = wa.generate_authentication_options(rp_id=site.hostname, user_verification=uv)
                token = secrets.token_urlsafe(32)
                db.execute("DELETE FROM passkey_requests WHERE expires<=?", (time.time(),))
                db.execute("INSERT INTO passkey_requests VALUES (?,?,?,?,?,?,?)",
                           (token, options.challenge, int(time.time())+180, uid, handle, label, state))
                request.session["passkey_token"] = token
                return JSONResponse(json.loads(wa.options_to_json(options)), headers={"Cache-Control": "no-store"})

            if action != "finish":
                raise HTTPException(404)
            pending = db.execute("DELETE FROM passkey_requests WHERE token=? RETURNING *",
                                 (request.session.pop("passkey_token", None),)).fetchone()
            db.commit()  # Consume even on verification failure, including signed cookie replay.
            if not pending or pending["expires"] <= time.time() or pending["user_id"] != uid:
                raise HTTPException(400, "Request expired. Please try again.")
            args = dict(credential=data, expected_challenge=pending["challenge"],
                        expected_origin=origin, expected_rp_id=site.hostname, require_user_verification=True)
            db.execute("BEGIN IMMEDIATE")
            try:
                if uid:
                    if auth_state(active_user(db, uid)) != pending["auth_state"]:
                        raise HTTPException(403, "Account changed. Try again.")
                    result = wa.verify_registration_response(**args)
                    db.execute("""INSERT INTO passkeys(user_id,handle,credential,public_key,counter,label)
                                  VALUES (?,?,?,?,?,?)""",
                               (uid, pending["handle"], result.credential_id, result.credential_public_key,
                                result.sign_count, pending["label"].strip()))
                else:
                    key = db.execute("SELECT * FROM passkeys WHERE credential=?",
                                     (base64url_to_bytes(data["rawId"]),)).fetchone()
                    if not key or base64url_to_bytes(data["response"]["userHandle"]) != key["handle"]:
                        raise ValueError()
                    user = active_user(db, key["user_id"])
                    result = wa.verify_authentication_response(
                        **args, credential_public_key=key["public_key"], credential_current_sign_count=key["counter"])
                    if result.credential_id != key["credential"]:
                        raise ValueError()
                    db.execute("UPDATE passkeys SET counter=?,last_used=CURRENT_TIMESTAMP WHERE id=?",
                               (result.new_sign_count, key["id"]))
                    db.commit()
                    request.session.clear()
                    login(request, user)
            except (HTTPException, sqlite3.OperationalError):
                raise
            except Exception as exc:
                raise HTTPException(400, "Passkey verification failed. Try again or use your password.") from exc
            return {"ok": True}
