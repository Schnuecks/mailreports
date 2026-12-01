# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Schnuecks
"""Single sign-on through an OpenID Connect provider (authorization code with PKCE).

The provider checks password and second factor; mailreports maps the person to an account.
The ID token comes directly and over TLS from the token endpoint, so according to OpenID
Connect Core 3.1.3.7 it is enough to check issuer, audience, expiry and nonce without
verifying the signature.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import secrets
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

from .accounts import create_user, now, token_hash
from .config import Settings
from .i18n import N_  # noqa: E402

log = logging.getLogger(__name__)

FLOW_SECONDS = 300
DISCOVERY_SECONDS = 3600
HTTP_TIMEOUT = 10
MAX_HTTP_BYTES = 1024 * 1024
SCOPES = "openid profile email groups"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def http_error_302(self, req, fp, code, msg, headers):
        raise OidcError(FAILED)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


_OPENER = urllib.request.build_opener(_NoRedirect())


class OidcError(Exception):
    """Errors shown to the person (German text = translation key)."""


FAILED = N_("Die Anmeldung beim Anbieter ist fehlgeschlagen. Bitte erneut versuchen.")
EXPIRED = N_("Die Anmeldung ist abgelaufen. Bitte erneut anmelden.")
NO_ACCOUNT = N_("Für diese Anmeldung besteht kein Konto. Ein Konto kann über die Administration angelegt werden.")
DISABLED = N_("Dieses Konto ist deaktiviert.")
TAKEN = N_("Diese Anmeldung beim Anbieter ist bereits mit einem anderen Konto verknüpft.")
MESSAGES = (FAILED, EXPIRED, NO_ACCOUNT, DISABLED, TAKEN)


def public_message(exc: OidcError) -> str:
    text = str(exc)
    return text if text in MESSAGES else FAILED


def _http_json(url: str, data: dict[str, str] | None = None, token: str = "") -> dict:
    """GET (without data) or POST as a form; answer as JSON. Replaced in tests."""
    if not url.startswith("https://"):
        log.warning("OIDC endpoint %s does not use HTTPS", url)
        raise OidcError(FAILED)
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, headers={"Accept": "application/json"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with _OPENER.open(req, timeout=HTTP_TIMEOUT) as resp:  # noqa: S310 - https only, redirects disabled
            data = json.loads(resp.read(MAX_HTTP_BYTES).decode())
            if not isinstance(data, dict):
                raise OidcError(FAILED)
            return data
    except (urllib.error.URLError, ValueError, TimeoutError) as exc:
        log.warning("OIDC request to %s failed: %s", url, exc)
        raise OidcError(FAILED) from exc


_discovery: dict[str, tuple[float, dict]] = {}
_discovery_lock = threading.Lock()


def discovery(issuer: str) -> dict:
    with _discovery_lock:
        cached = _discovery.get(issuer)
        if cached and cached[0] > time.time():
            return cached[1]
    doc = _http_json(f"{issuer}/.well-known/openid-configuration")
    for key in ("issuer", "authorization_endpoint", "token_endpoint"):
        if not isinstance(doc.get(key), str):
            raise OidcError(FAILED)
    if doc["issuer"].rstrip("/") != issuer.rstrip("/"):
        log.warning("OIDC discovery issuer mismatch: expected %s, got %s", issuer, doc["issuer"])
        raise OidcError(FAILED)
    if not doc["authorization_endpoint"].startswith("https://") or not doc["token_endpoint"].startswith("https://"):
        log.warning("OIDC endpoints must use HTTPS")
        raise OidcError(FAILED)
    with _discovery_lock:
        _discovery[issuer] = (time.time() + DISCOVERY_SECONDS, doc)
    return doc


def redirect_uri(cfg: Settings, base_url: str) -> str:
    return (cfg.public_url or base_url.rstrip("/")) + "/oidc/callback"


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    return verifier, challenge


def start_flow(conn: sqlite3.Connection, cfg: Settings, base_url: str, next_url: str,
               link_user_id: int | None = None) -> tuple[str, str]:
    """Creates a sign-in (or, with link_user_id, links the provider account to that user).
    Returns (address at the provider, state)."""
    doc = discovery(cfg.oidc_issuer)
    state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
    verifier, challenge = _pkce()
    conn.execute("DELETE FROM oidc_flows WHERE expires_at < ?", (now(),))
    conn.execute("INSERT INTO oidc_flows (state_hash, nonce, verifier, next, link_user_id, expires_at)"
                 " VALUES (?, ?, ?, ?, ?, ?)",
                 (token_hash(state), nonce, verifier, next_url, link_user_id, now() + FLOW_SECONDS))
    params = {"response_type": "code", "client_id": cfg.oidc_client_id, "redirect_uri": redirect_uri(cfg, base_url),
              "scope": SCOPES, "state": state, "nonce": nonce, "code_challenge": challenge,
              "code_challenge_method": "S256"}
    sep = "&" if "?" in doc["authorization_endpoint"] else "?"
    return doc["authorization_endpoint"] + sep + urllib.parse.urlencode(params), state


def take_flow(conn: sqlite3.Connection, state: str) -> sqlite3.Row | None:
    row = conn.execute("DELETE FROM oidc_flows WHERE state_hash = ? RETURNING *", (token_hash(state),)).fetchone()
    if row is None:
        return None
    return row if row["expires_at"] >= now() else None


def _jwt_payload(token: str) -> dict:
    try:
        payload = token.split(".")[1]
        data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        if not isinstance(data, dict):
            raise OidcError(FAILED)
        return data
    except (IndexError, ValueError) as exc:
        raise OidcError(FAILED) from exc


def exchange(cfg: Settings, base_url: str, flow: sqlite3.Row, code: str) -> dict[str, Any]:
    """Redeems the code at the provider and returns the claims about the person."""
    doc = discovery(cfg.oidc_issuer)
    tokens = _http_json(doc["token_endpoint"], {
        "grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri(cfg, base_url),
        "client_id": cfg.oidc_client_id, "client_secret": cfg.oidc_client_secret, "code_verifier": flow["verifier"]})
    id_token = tokens.get("id_token")
    if not isinstance(id_token, str):
        raise OidcError(FAILED)
    claims = _jwt_payload(id_token)
    aud = claims.get("aud")
    audiences = aud if isinstance(aud, list) else [aud]
    azp_ok = len(audiences) <= 1 or claims.get("azp") == cfg.oidc_client_id
    if (claims.get("iss") != doc["issuer"] or cfg.oidc_client_id not in audiences or not azp_ok
            or not isinstance(claims.get("exp"), int | float) or claims["exp"] < time.time()
            or not secrets.compare_digest(str(claims.get("nonce", "")), flow["nonce"]) or not claims.get("sub")):
        log.warning("OIDC id_token rejected (issuer, audience, expiry or nonce)")
        raise OidcError(FAILED)
    access = tokens.get("access_token")
    if doc.get("userinfo_endpoint") and isinstance(access, str):
        info = _http_json(doc["userinfo_endpoint"], token=access)
        if info.get("sub") == claims["sub"]:
            claims = {**claims, **info}
    return claims


@dataclass(frozen=True)
class Person:
    sub: str
    username: str
    email: str
    email_verified: bool
    name: str
    groups: tuple[str, ...]


def person(claims: dict[str, Any]) -> Person:
    groups = claims.get("groups")
    email = str(claims.get("email") or "")
    username = str(claims.get("preferred_username") or email.split("@")[0] or "")
    return Person(sub=str(claims["sub"]), username=re.sub(r"[^\w.@-]", "", username)[:64], email=email[:200],
                  email_verified=claims.get("email_verified") is True, name=str(claims.get("name") or "")[:100],
                  groups=tuple(str(g) for g in groups if str(g)) if isinstance(groups, list) else ())


def user_for(conn: sqlite3.Connection, cfg: Settings, who: Person) -> sqlite3.Row:
    """Account of the person: by the permanent link, else by verified email (or, if allowed,
    by username) and then link it, else create one if allowed.

    Administrator accounts are never matched automatically: a provider that lets people pick
    their own name or address could otherwise hand out an admin account. Admins link their
    provider account themselves on the account page."""
    in_allowed = cfg.oidc_allowed_group in who.groups
    in_admin = bool(cfg.oidc_admin_group) and cfg.oidc_admin_group in who.groups
    if cfg.oidc_allowed_group and not (in_allowed or in_admin):
        raise OidcError(NO_ACCOUNT)
    row = conn.execute("SELECT * FROM users WHERE oidc_sub = ?", (who.sub,)).fetchone()
    if row is None and who.email and who.email_verified:
        row = conn.execute("SELECT * FROM users WHERE email = ? COLLATE NOCASE AND oidc_sub = '' AND is_admin = 0",
                           (who.email,)).fetchone()
    if row is None and who.username and cfg.oidc_link_username:
        row = conn.execute("SELECT * FROM users WHERE username = ? AND oidc_sub = '' AND is_admin = 0",
                           (who.username,)).fetchone()
    if row is None:
        if not cfg.oidc_create_users or not who.username:
            raise OidcError(NO_ACCOUNT)
        # Random password nobody knows: sign-in only through the provider until an admin sets one
        user_id = create_user(conn, _free_username(conn, who.username), secrets.token_urlsafe(32),
                              display_name=who.name, email=who.email)
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        log.info("User %s created from single sign-on", row["username"])
    if not row["enabled"]:
        raise OidcError(DISABLED)
    updates: dict[str, Any] = {"oidc_sub": who.sub}
    if who.name and not row["display_name"]:
        updates["display_name"] = who.name
    if who.email and not row["email"]:
        updates["email"] = who.email
    # The admin group makes an admin; the right is never taken away automatically, so nobody locks themselves out
    if cfg.oidc_admin_group and cfg.oidc_admin_group in who.groups:
        updates["is_admin"] = 1
    sets = ", ".join(f"{k} = ?" for k in updates)
    conn.execute(f"UPDATE users SET {sets} WHERE id = ?", (*updates.values(), row["id"]))
    return conn.execute("SELECT * FROM users WHERE id = ?", (row["id"],)).fetchone()


def link(conn: sqlite3.Connection, cfg: Settings, user_id: int, who: Person) -> None:
    """Links the provider account to an existing, signed-in user."""
    other = conn.execute("SELECT id FROM users WHERE oidc_sub = ? AND id != ?", (who.sub, user_id)).fetchone()
    if other is not None:
        raise OidcError(TAKEN)
    conn.execute("UPDATE users SET oidc_sub = ? WHERE id = ?", (who.sub, user_id))
    if cfg.oidc_admin_group and cfg.oidc_admin_group in who.groups:
        conn.execute("UPDATE users SET is_admin = 1 WHERE id = ?", (user_id,))


def _free_username(conn: sqlite3.Connection, wanted: str) -> str:
    name, n = wanted, 1
    while conn.execute("SELECT 1 FROM users WHERE username = ?", (name,)).fetchone():
        n += 1
        name = f"{wanted[:60]}{n}"
    return name
