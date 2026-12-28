"""Optional social sign-in. Provider tokens never enter our DB, cookies or UI."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import time
from pathlib import Path
from urllib.parse import quote, urlsplit

from authlib.integrations.flask_client import OAuth
from authlib.jose import jwt
from flask import Blueprint, current_app, jsonify, make_response, redirect, request, session

from auth import _valid_email, establish_user_session
from db import get_db
from models import (
    discard_login_attempt,
    get_user_by_id,
    get_user_session_version,
    reserve_login_attempt,
    reserve_registration_attempt,
    utc_now,
)
from utils import client_address, current_user_id, json_error, session_is_current, verify_password

bp = Blueprint("social_auth", __name__)

PROVIDER_LABELS = {
    "google": "Google",
    "github": "GitHub",
    "microsoft": "Microsoft",
    "apple": "Apple",
    "facebook": "Facebook",
    "discord": "Discord",
}
VERIFIED_EMAIL_PROVIDERS = {"google", "github", "microsoft", "apple", "discord"}
_PAIRED_PROVIDERS = ("GOOGLE", "GITHUB", "MICROSOFT", "FACEBOOK", "DISCORD")
_STATE_RE = re.compile(r"[A-Za-z0-9_-]{40,80}")
_TENANT_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _read_apple_private_key(config) -> str:
    raw = str(config.get("APPLE_PRIVATE_KEY") or "").strip()
    if raw:
        return raw.replace("\\n", "\n")
    key_file = str(config.get("APPLE_PRIVATE_KEY_FILE") or "").strip()
    if not key_file:
        return ""
    return Path(key_file).read_text(encoding="utf-8").strip()


def _build_apple_client_secret(config) -> str:
    private_key = _read_apple_private_key(config)
    now = int(time.time())
    header = {"alg": "ES256", "kid": str(config["APPLE_KEY_ID"])}
    payload = {
        "iss": str(config["APPLE_TEAM_ID"]),
        "iat": now,
        "exp": now + 300,
        "aud": "https://appleid.apple.com",
        "sub": str(config["APPLE_CLIENT_ID"]),
    }
    token = jwt.encode(header, payload, private_key)
    return token.decode("ascii") if isinstance(token, bytes) else str(token)


def init_app(app):
    oauth = OAuth(app)
    enabled = []
    base = app.config.get("OAUTH_CALLBACK_BASE", "")
    for provider in _PAIRED_PROVIDERS:
        if bool(app.config.get(f"{provider}_CLIENT_ID")) != bool(app.config.get(f"{provider}_CLIENT_SECRET")):
            raise RuntimeError(f"Configure both {provider}_CLIENT_ID and {provider}_CLIENT_SECRET.")

    apple_client_id = bool(app.config.get("APPLE_CLIENT_ID"))
    apple_team_id = bool(app.config.get("APPLE_TEAM_ID"))
    apple_key_id = bool(app.config.get("APPLE_KEY_ID"))
    apple_key_present = bool(app.config.get("APPLE_PRIVATE_KEY") or app.config.get("APPLE_PRIVATE_KEY_FILE"))
    apple_parts = (apple_client_id, apple_team_id, apple_key_id, apple_key_present)
    if any(apple_parts) and not all(apple_parts):
        raise RuntimeError(
            "Configure APPLE_CLIENT_ID, APPLE_TEAM_ID, APPLE_KEY_ID and APPLE_PRIVATE_KEY (or APPLE_PRIVATE_KEY_FILE)."
        )
    if all(apple_parts) and not app.config.get("APPLE_PRIVATE_KEY"):
        key_path = Path(str(app.config.get("APPLE_PRIVATE_KEY_FILE") or ""))
        if not key_path.is_file():
            raise RuntimeError("BACKMARS_APPLE_PRIVATE_KEY_FILE must point to a readable .p8 private key file.")
        _read_apple_private_key(app.config)

    any_configured = any(app.config.get(f"{p}_CLIENT_ID") for p in _PAIRED_PROVIDERS) or all(apple_parts)
    if any_configured:
        parsed = urlsplit(base)
        if (
            not parsed.netloc
            or parsed.query
            or parsed.fragment
            or parsed.username
            or (parsed.scheme != "https" and not (app.debug and parsed.hostname in {"localhost", "127.0.0.1"}))
        ):
            raise RuntimeError("Configure BACKMARS_OAUTH_CALLBACK_BASE with the public HTTPS API URL (ending in /api).")

    if app.config.get("GOOGLE_CLIENT_ID") and app.config.get("GOOGLE_CLIENT_SECRET"):
        oauth.register(
            "google",
            client_id=app.config["GOOGLE_CLIENT_ID"],
            client_secret=app.config["GOOGLE_CLIENT_SECRET"],
            server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
            client_kwargs={"scope": "openid email", "code_challenge_method": "S256", "timeout": 15},
        )
        enabled.append("google")

    if app.config.get("GITHUB_CLIENT_ID") and app.config.get("GITHUB_CLIENT_SECRET"):
        oauth.register(
            "github",
            client_id=app.config["GITHUB_CLIENT_ID"],
            client_secret=app.config["GITHUB_CLIENT_SECRET"],
            authorize_url="https://github.com/login/oauth/authorize",
            access_token_url="https://github.com/login/oauth/access_token",
            api_base_url="https://api.github.com/",
            client_kwargs={"scope": "read:user user:email", "timeout": 15},
        )
        enabled.append("github")

    if app.config.get("MICROSOFT_CLIENT_ID") and app.config.get("MICROSOFT_CLIENT_SECRET"):
        tenant = str(app.config.get("MICROSOFT_TENANT") or "common").strip() or "common"
        if not _TENANT_RE.fullmatch(tenant):
            raise RuntimeError("Set BACKMARS_MICROSOFT_TENANT to a valid tenant (e.g. common, consumers or a tenant ID).")
        oauth.register(
            "microsoft",
            client_id=app.config["MICROSOFT_CLIENT_ID"],
            client_secret=app.config["MICROSOFT_CLIENT_SECRET"],
            authorize_url=f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize",
            access_token_url=f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
            api_base_url="https://graph.microsoft.com/",
            client_kwargs={"scope": "openid email profile User.Read", "code_challenge_method": "S256", "timeout": 15},
        )
        enabled.append("microsoft")

    if all(apple_parts):
        oauth.register(
            "apple",
            client_id=app.config["APPLE_CLIENT_ID"],
            server_metadata_url="https://appleid.apple.com/.well-known/openid-configuration",
            client_kwargs={"scope": "email", "response_mode": "form_post", "timeout": 15},
        )
        enabled.append("apple")

    if app.config.get("FACEBOOK_CLIENT_ID") and app.config.get("FACEBOOK_CLIENT_SECRET"):
        version = app.config.get("FACEBOOK_API_VERSION", "")
        if not re.fullmatch(r"v[1-9][0-9]*\.0", version):
            raise RuntimeError("Set BACKMARS_FACEBOOK_API_VERSION to a supported version, e.g. v25.0.")
        oauth.register(
            "facebook",
            client_id=app.config["FACEBOOK_CLIENT_ID"],
            client_secret=app.config["FACEBOOK_CLIENT_SECRET"],
            authorize_url=f"https://www.facebook.com/{version}/dialog/oauth",
            access_token_url=f"https://graph.facebook.com/{version}/oauth/access_token",
            api_base_url=f"https://graph.facebook.com/{version}/",
            client_kwargs={"scope": "email", "token_endpoint_auth_method": "client_secret_post", "timeout": 15},
        )
        enabled.append("facebook")

    if app.config.get("DISCORD_CLIENT_ID") and app.config.get("DISCORD_CLIENT_SECRET"):
        oauth.register(
            "discord",
            client_id=app.config["DISCORD_CLIENT_ID"],
            client_secret=app.config["DISCORD_CLIENT_SECRET"],
            authorize_url="https://discord.com/oauth2/authorize",
            access_token_url="https://discord.com/api/oauth2/token",
            api_base_url="https://discord.com/api/v10/",
            client_kwargs={"scope": "identify email", "timeout": 15},
        )
        enabled.append("discord")

    app.extensions["social_login"] = {"oauth": oauth, "providers": enabled}
    app.register_blueprint(bp)


def _provider(name):
    ext = current_app.extensions["social_login"]
    return ext["oauth"].create_client(name) if name in ext["providers"] else None


@bp.get("/api/auth/providers")
def providers():
    connected = []
    if session_is_current():
        connected = [
            r[0]
            for r in get_db().execute(
                "SELECT provider FROM external_identities WHERE user_id=?", (current_user_id(),)
            )
        ]
    return jsonify({"providers": current_app.extensions["social_login"]["providers"], "connected": connected})


@bp.post("/api/auth/<name>/start")
def start(name):
    client = _provider(name)
    if client is None:
        return json_error("This sign-in provider is unavailable.", 404)
    # Unlike ordinary API writes, require an Origin for starting a login/link.
    from app import allowed_origins

    if request.headers.get("Origin") not in allowed_origins():
        return json_error("Origin is not allowed.", 403)
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or data.get("intent", "login") not in {"login", "link"}:
        return json_error("Invalid sign-in request.")
    link = data.get("intent") == "link"
    if link and not session_is_current():
        return json_error("Sign in to your existing account before linking a provider.", 401)
    attempt_id = reserve_login_attempt(client_address(), 900, 30)
    if attempt_id is None:
        return json_error("Too many sign-in attempts. Try again later.", 429)
    state = secrets.token_urlsafe(32)
    binding = session.setdefault("oauth_binding", secrets.token_urlsafe(32))
    db = get_db()
    db.execute("DELETE FROM oauth_flows WHERE expires_at < ?", (int(time.time()),))
    context = data.get("context", "public")
    if context not in {"public", "internal", "test"}:
        return json_error("Invalid usage context.")
    db.execute(
        "INSERT INTO oauth_flows(state,binding_hash,provider,link_user_id,session_version,expires_at,context,attempt_id) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (
            state,
            hashlib.sha256(binding.encode()).hexdigest(),
            name,
            current_user_id() if link else None,
            get_user_session_version(current_user_id()) if link else None,
            int(time.time()) + 600,
            context,
            attempt_id,
        ),
    )
    db.commit()
    callback_url = current_app.config["OAUTH_CALLBACK_BASE"] + f"/auth/{name}/callback"
    extra = {"nonce": secrets.token_urlsafe(32)} if name in {"google", "apple"} else {}
    response = client.authorize_redirect(callback_url, state=state, **extra)
    return jsonify({"url": response.location, "state": state})


def _resolve_identity(name, subject, email, verified, flow):
    """One transaction: never merge accounts merely because emails match."""
    db = get_db()
    db.execute("BEGIN IMMEDIATE")
    try:
        identity = db.execute(
            "SELECT user_id FROM external_identities WHERE provider=? AND subject=?", (name, subject)
        ).fetchone()
        link_id = flow["link_user_id"]
        if identity:
            if link_id and identity[0] != link_id:
                source = db.execute("SELECT * FROM users WHERE id=?", (identity[0],)).fetchone()
                target = db.execute("SELECT * FROM users WHERE id=?", (link_id,)).fetchone()
                # A fresh verified-provider authorization proves ownership of the source.
                # Password-based source accounts need a separate recovery flow.
                if name in VERIFIED_EMAIL_PROVIDERS and source and target and not source["password_hash"] and target["password_hash"]:
                    token = secrets.token_urlsafe(32)
                    db.execute("DELETE FROM account_merges WHERE target_id=? OR expires_at<?", (link_id, int(time.time())))
                    db.execute(
                        "INSERT INTO account_merges VALUES (?,?,?,?,?,?)",
                        (token, source["id"], link_id, source["session_version"], target["session_version"], int(time.time()) + 600),
                    )
                    db.commit()
                    session["account_merge"] = token
                    return link_id, "merge_required"
                raise ValueError("identity_conflict")
            db.commit()
            return identity[0], False
        if link_id:
            user_id = link_id
        else:
            if not _valid_email(email) or (name in VERIFIED_EMAIL_PROVIDERS and not verified):
                raise ValueError("verified_email_required")
            if db.execute("SELECT 1 FROM users WHERE lower(email)=?", (email,)).fetchone():
                raise ValueError("existing_account")
            username = "user-" + secrets.token_hex(6)
            now = utc_now()
            user_id = db.execute(
                "INSERT INTO users(username,email,password_hash,created_at,email_verified_at) VALUES (?,?,?,?,?)",
                (username, email, "", now, now if verified else None),
            ).lastrowid
        db.execute("INSERT INTO external_identities VALUES (?,?,?,?)", (name, subject, user_id, utc_now()))
        db.commit()
        return user_id, not bool(link_id)
    except Exception:
        db.rollback()
        raise


def _finish(status, provider, state):
    # The opener verifies /api/me before accepting success. No credentials here.
    origin_parts = urlsplit(current_app.config["WEBMARS_PUBLIC_URL"])
    origin = f"{origin_parts.scheme}://{origin_parts.netloc}"
    nonce = secrets.token_urlsafe(24)
    payload = json.dumps(
        {"type": "webmars-social-auth", "status": status, "provider": provider, "state": state}
    ).replace("<", "\\u003c")
    response = make_response(
        f'<!doctype html><html lang="en"><meta charset="utf-8"><title>webMARS Cloud</title>'
        f'<p>Return to webMARS to continue. You can close this window.</p>'
        f'<script nonce="{nonce}">if(window.opener)window.opener.postMessage({payload},{json.dumps(origin)});window.close();</script></html>'
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        f"default-src 'none'; script-src 'nonce-{nonce}'; frame-ancestors 'none'; base-uri 'none'"
    )
    return response


def _fetch_provider_identity(name, client, token, flow):
    if name == "google":
        info = token.get("userinfo", {})  # Authlib verifies signature, issuer, audience, expiry and nonce.
        return info.get("sub"), str(info.get("email", "")).strip().lower(), info.get("email_verified") is True

    if name == "apple":
        info = token.get("userinfo", {})
        verified = info.get("email_verified") in (True, "true", "True")
        return info.get("sub"), str(info.get("email", "")).strip().lower(), verified

    if name == "github":
        headers = {"Accept": "application/vnd.github+json"}
        res = client.get("user", token=token, headers=headers)
        res.raise_for_status()
        info = res.json()
        subject = str(info.get("id") or "")
        emails_res = client.get("user/emails", token=token, headers=headers)
        emails_res.raise_for_status()
        emails_list = emails_res.json()
        chosen = ""
        if isinstance(emails_list, list):
            primary_verified = next(
                (
                    str(item.get("email", "")).strip().lower()
                    for item in emails_list
                    if isinstance(item, dict) and item.get("primary") is True and item.get("verified") is True and item.get("email")
                ),
                "",
            )
            any_verified = next(
                (
                    str(item.get("email", "")).strip().lower()
                    for item in emails_list
                    if isinstance(item, dict) and item.get("verified") is True and item.get("email")
                ),
                "",
            )
            chosen = primary_verified or any_verified
        return subject, chosen, bool(_valid_email(chosen))

    if name == "microsoft":
        subject = ""
        email = ""
        oidc_res = client.get("oidc/userinfo", token=token)
        if getattr(oidc_res, "status_code", 0) == 200:
            info = oidc_res.json()
            subject = str(info.get("sub") or "")
            email = str(info.get("email") or "").strip().lower()
        if not subject or not _valid_email(email):
            me_res = client.get("v1.0/me", token=token)
            me_res.raise_for_status()
            me = me_res.json()
            subject = subject or str(me.get("id") or "")
            if not _valid_email(email):
                mail = str(me.get("mail") or "").strip()
                upn = str(me.get("userPrincipalName") or "").strip()
                candidate = mail or (upn if "#EXT#" not in upn else "")
                email = candidate.lower()
        return subject, email, bool(_valid_email(email))

    if name == "discord":
        res = client.get("users/@me", token=token)
        res.raise_for_status()
        info = res.json()
        subject = str(info.get("id") or "")
        email = str(info.get("email") or "").strip().lower()
        return subject, email, info.get("verified") is True

    # Facebook: email is not treated as proof of ownership. Existing local
    # accounts can link it; first-time Facebook users verify email.
    proof = hmac.new(
        current_app.config["FACEBOOK_CLIENT_SECRET"].encode(),
        token["access_token"].encode(),
        hashlib.sha256,
    ).hexdigest()
    res = client.get("me", token=token, params={"fields": "id,email", "appsecret_proof": proof})
    res.raise_for_status()
    info = res.json()
    return info.get("id"), str(info.get("email", "")).strip().lower(), False


@bp.post("/api/auth/<name>/callback")
def callback_post(name):
    """Bridge Apple's cross-site form_post onto a top-level GET so SameSite=Lax cookies apply."""
    if name != "apple" or _provider(name) is None:
        return json_error("Not found.", 404)
    state = str(request.form.get("state") or "")
    if not _STATE_RE.fullmatch(state):
        return _finish("invalid_state", name, "")
    db = get_db()
    flow = db.execute(
        "SELECT state FROM oauth_flows WHERE state=? AND provider='apple' AND consumed=0 AND expires_at>=?",
        (state, int(time.time())),
    ).fetchone()
    if not flow:
        return _finish("invalid_state", name, state)
    base = current_app.config["OAUTH_CALLBACK_BASE"]
    if request.form.get("error"):
        return redirect(f"{base}/auth/apple/callback?state={quote(state, safe='')}&error=denied", code=303)
    code = str(request.form.get("code") or "").strip()
    if not code or len(code) > 2048:
        return redirect(f"{base}/auth/apple/callback?state={quote(state, safe='')}&error=missing_code", code=303)
    db.execute(
        "UPDATE oauth_flows SET pending_code=? WHERE state=? AND provider='apple' AND consumed=0 AND pending_code IS NULL",
        (code, state),
    )
    db.commit()
    return redirect(f"{base}/auth/apple/callback?state={quote(state, safe='')}", code=303)


@bp.get("/api/auth/<name>/callback")
def callback(name):
    state = request.args.get("state", "")
    client = _provider(name)
    if client is None or not _STATE_RE.fullmatch(state):
        return _finish("invalid_state", name, "")
    db = get_db()
    flow = db.execute("SELECT * FROM oauth_flows WHERE state=?", (state,)).fetchone()
    binding = hashlib.sha256(str(session.get("oauth_binding", "")).encode()).hexdigest()
    if not flow or flow["provider"] != name or flow["binding_hash"] != binding or flow["expires_at"] < time.time() or flow["consumed"]:
        return _finish("invalid_state", name, state)
    if flow["link_user_id"] and (
        not session_is_current()
        or current_user_id() != flow["link_user_id"]
        or get_user_session_version(current_user_id()) != flow["session_version"]
    ):
        return _finish("invalid_state", name, state)
    pending_code = flow["pending_code"] if "pending_code" in flow.keys() else None
    # Atomic consumption also stops callback replay with an old signed cookie.
    consumed = db.execute("UPDATE oauth_flows SET consumed=1, pending_code=NULL WHERE state=? AND consumed=0", (state,)).rowcount
    db.commit()
    if not consumed:
        return _finish("invalid_state", name, state)
    if request.args.get("error"):
        return _finish("sign_in_failed", name, state)
    try:
        if name == "apple":
            apple_secret = _build_apple_client_secret(current_app.config)
            token_kwargs = {"client_secret": apple_secret}
            if pending_code:
                token_kwargs["code"] = pending_code
            token = client.authorize_access_token(**token_kwargs)
        else:
            token = client.authorize_access_token()
        subject, email, verified = _fetch_provider_identity(name, client, token, flow)
        if not isinstance(subject, str) or not 1 <= len(subject) <= 255:
            raise ValueError("invalid_identity")
        known = db.execute("SELECT 1 FROM external_identities WHERE provider=? AND subject=?", (name, subject)).fetchone()
        if not flow["link_user_id"] and not known and reserve_registration_attempt(client_address(), 3600, 20) is None:
            raise ValueError("rate_limited")
        user_id, created = _resolve_identity(name, subject, email, verified, flow)
        if created == "merge_required":
            if flow["attempt_id"]:
                discard_login_attempt(flow["attempt_id"])
            return _finish("merge_required", name, state)
        if flow["attempt_id"]:
            discard_login_attempt(flow["attempt_id"])
        establish_user_session(user_id)
        from account_statistics import record_account_event

        try:
            if created:
                record_account_event("account_created", name, flow["context"])
            record_account_event("account_linked" if flow["link_user_id"] else "login_success", name, flow["context"])
        except sqlite3.Error:
            current_app.logger.warning("Account statistics unavailable")
        if created and name == "facebook":
            from auth import EMAIL_VERIFICATION_PURPOSE, _issue_account_code
            from mailer import mail_is_configured

            if mail_is_configured():
                try:
                    _issue_account_code(get_user_by_id(user_id), EMAIL_VERIFICATION_PURPOSE, client_address())
                except Exception:
                    current_app.logger.warning("Verification email could not be issued")
        return _finish("linked" if flow["link_user_id"] else ("created" if created else "success"), name, state)
    except (ValueError, sqlite3.IntegrityError) as error:
        status = (
            str(error)
            if str(error) in {"existing_account", "verified_email_required", "identity_conflict", "rate_limited"}
            else "sign_in_failed"
        )
        return _finish(status, name, state)
    except Exception:
        # Provider errors can contain tokens/authorization codes. Never log them.
        return _finish("sign_in_failed", name, state)


def _pending_merge():
    if not session_is_current():
        return None
    row = get_db().execute(
        """SELECT m.*, s.username AS source_username, s.email AS source_email,
        t.username AS target_username, t.password_hash AS target_password
        FROM account_merges m JOIN users s ON s.id=m.source_id JOIN users t ON t.id=m.target_id
        WHERE m.token=? AND m.target_id=? AND m.expires_at>?
        AND m.source_version=s.session_version AND m.target_version=t.session_version
        AND s.password_hash=''""",
        (session.get("account_merge", ""), current_user_id(), int(time.time())),
    ).fetchone()
    return row


@bp.get("/api/auth/merge")
def merge_preview():
    row = _pending_merge()
    if not row:
        return json_error("Account merge expired. Link the provider again.", 409)
    db = get_db()
    response = jsonify(
        {
            "source": {"username": row["source_username"], "email": row["source_email"]},
            "target": row["target_username"],
            "projects": db.execute("SELECT COUNT(*) FROM projects WHERE user_id=?", (row["source_id"],)).fetchone()[0],
            "publications": db.execute("SELECT COUNT(*) FROM publications WHERE owner_id=?", (row["source_id"],)).fetchone()[0],
        }
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@bp.post("/api/auth/merge")
def merge_accounts():
    from app import allowed_origins

    if request.headers.get("Origin") not in allowed_origins():
        return json_error("Origin is not allowed.", 403)
    row = _pending_merge()
    if not row:
        return json_error("Account merge expired. Link the provider again.", 409)
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or data.get("confirm") is not True:
        return json_error("Confirm the account merge.")
    password = data.get("password")
    if not isinstance(password, str) or not password or len(password) > current_app.config["PASSWORD_MAX_LENGTH"]:
        return json_error("Invalid credentials.", 401)
    attempt = reserve_login_attempt(client_address(), 900, 10)
    if attempt is None:
        return json_error("Too many sign-in attempts. Try again later.", 429)
    if not verify_password(password, row["target_password"]):
        return json_error("Invalid credentials.", 401)
    db = get_db()
    db.execute("BEGIN IMMEDIATE")
    source_provider = "google"
    try:
        # Revalidate both accounts under the write lock; no replay or revoked proof.
        row = _pending_merge()
        if not row:
            raise ValueError("expired")
        source, target = row["source_id"], row["target_id"]
        prov_row = db.execute(
            "SELECT provider FROM external_identities WHERE user_id=? ORDER BY created_at ASC LIMIT 1",
            (source,),
        ).fetchone()
        if prov_row and prov_row[0]:
            source_provider = str(prov_row[0])
        suffix_label = PROVIDER_LABELS.get(source_provider, "Cloud")
        conflict = db.execute(
            """SELECT 1 FROM external_identities a JOIN external_identities b
            ON a.provider=b.provider WHERE a.user_id=? AND b.user_id=?""",
            (source, target),
        ).fetchone()
        if conflict:
            raise ValueError("provider_conflict")
        for project in db.execute("SELECT id,name FROM projects WHERE user_id=? ORDER BY id", (source,)).fetchall():
            name = project["name"]
            suffix = 1
            while db.execute(
                "SELECT 1 FROM projects WHERE user_id=? AND name=? COLLATE NOCASE", (target, name)
            ).fetchone():
                name = f"{project['name']} ({suffix_label}{'' if suffix == 1 else ' ' + str(suffix)})"
                suffix += 1
            db.execute("UPDATE projects SET user_id=?,name=? WHERE id=?", (target, name, project["id"]))
        db.execute("UPDATE publications SET owner_id=? WHERE owner_id=?", (target, source))
        db.execute("UPDATE external_identities SET user_id=? WHERE user_id=?", (target, source))
        db.execute(
            "INSERT OR IGNORE INTO account_visits SELECT bucket,?,context FROM account_visits WHERE user_id=?",
            (target, source),
        )
        db.execute("DELETE FROM account_codes WHERE user_id=?", (target,))
        db.execute("DELETE FROM oauth_flows WHERE link_user_id IN (?,?)", (source, target))
        db.execute("DELETE FROM users WHERE id=?", (source,))
        db.execute("UPDATE users SET session_version=session_version+1 WHERE id=?", (target,))
        db.commit()
    except ValueError:
        db.rollback()
        return json_error("Accounts could not be merged. Link the provider again.", 409)
    except Exception:
        db.rollback()
        raise
    discard_login_attempt(attempt)
    establish_user_session(target)
    try:
        from account_statistics import record_account_event

        record_account_event("account_linked", source_provider)
    except sqlite3.Error:
        current_app.logger.warning("Account statistics unavailable")
    return jsonify({"user": get_user_by_id(target), "merged": True})
