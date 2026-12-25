"""Sign in with Google, GitHub or the demo provider (authorization code flow with PKCE)."""

import base64
import hashlib
import hmac
import secrets
import uuid
from dataclasses import dataclass
from functools import lru_cache
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.context import Context
from app.core.errors import AppError, not_found
from app.core.security import hash_token, new_token
from app.core.store import rate_limit, save_challenge, take_challenge
from app.models import Identity, User
from app.services import audit_service, auth_service

FAILED = AppError(400, "oauth_failed", "Sign-in with this provider did not work. Try again")


@dataclass(frozen=True)
class Provider:
    name: str
    label: str
    client_id: str
    client_secret: str
    authorize_url: str
    token_url: str
    scope: str
    issuer: str = ""  # set for OpenID Connect providers, which return a signed id_token
    jwks_url: str = ""


@dataclass(frozen=True)
class Profile:
    subject: str
    email: str
    name: str


def providers() -> dict[str, Provider]:
    """Only the providers that have been configured."""
    found = []
    if settings.google_client_id:
        found.append(
            Provider(
                "google",
                "Google",
                settings.google_client_id,
                settings.google_client_secret,
                "https://accounts.google.com/o/oauth2/v2/auth",
                "https://oauth2.googleapis.com/token",
                "openid email profile",
                "https://accounts.google.com",
                "https://www.googleapis.com/oauth2/v3/certs",
            )
        )
    if settings.github_client_id:
        found.append(
            Provider(
                "github",
                "GitHub",
                settings.github_client_id,
                settings.github_client_secret,
                "https://github.com/login/oauth/authorize",
                "https://github.com/login/oauth/access_token",
                "read:user user:email",
            )
        )
    if settings.demo_idp_browser_url and settings.demo_idp_server_url:
        found.append(
            Provider(
                "demo",
                "Demo provider",
                "auth-system",
                "demo-secret",
                f"{settings.demo_idp_browser_url}/authorize",
                f"{settings.demo_idp_server_url}/token",
                "openid email profile",
                settings.demo_idp_browser_url,
                f"{settings.demo_idp_server_url}/jwks",
            )
        )
    return {p.name: p for p in found}


def get_provider(name: str) -> Provider:
    provider = providers().get(name)
    if provider is None:
        raise not_found("Provider")
    return provider


def _redirect_uri(provider: Provider) -> str:
    return f"{settings.frontend_url}/api/auth/oauth/{provider.name}/callback"


def start(ctx: Context, name: str, link_user: uuid.UUID | None = None) -> tuple[str, str]:
    """Returns the provider URL and a secret for a cookie that ties the flow to this browser."""
    rate_limit("oauth-ip", ctx.ip, 60, 900)
    provider = get_provider(name)
    verifier, nonce, browser = new_token(), new_token(), new_token()
    state = save_challenge(
        "oauth",
        {
            "provider": name,
            "verifier": verifier,
            "nonce": nonce,
            "browser": hash_token(browser),
            "link_user": str(link_user) if link_user else None,
        },
        600,
    )
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
    query = {
        "response_type": "code",
        "client_id": provider.client_id,
        "redirect_uri": _redirect_uri(provider),
        "scope": provider.scope,
        "state": state,
        "code_challenge": challenge.rstrip(b"=").decode(),
        "code_challenge_method": "S256",
    }
    if provider.issuer:
        query["nonce"] = nonce
    return f"{provider.authorize_url}?{urlencode(query)}", browser


def callback(
    db: Session, ctx: Context, name: str, code: str, state: str, browser: str
) -> tuple[bool, auth_service.LoginResult | None]:
    """Returns (was this linking an account?, login result)."""
    data = take_challenge("oauth", state)
    # Without the cookie check, an attacker could sign you in to *their* account.
    if (
        data is None
        or data["provider"] != name
        or not hmac.compare_digest(data["browser"], hash_token(browser))
    ):
        raise FAILED
    provider = get_provider(name)
    try:
        tokens = _exchange(provider, code, data["verifier"])
        profile = (
            _oidc_profile(provider, tokens["id_token"], data["nonce"])
            if provider.issuer
            else _github_profile(tokens["access_token"])
        )
    except (httpx.HTTPError, jwt.PyJWTError, KeyError, ValueError) as error:
        raise FAILED from error
    if data["link_user"]:
        _link(db, ctx, provider, profile, uuid.UUID(data["link_user"]))
        return True, None
    return False, _sign_in(db, ctx, provider, profile)


def _exchange(provider: Provider, code: str, verifier: str) -> dict[str, Any]:
    reply = httpx.post(
        provider.token_url,
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": _redirect_uri(provider),
            "client_id": provider.client_id,
            "client_secret": provider.client_secret,
            "code_verifier": verifier,
        },
        headers={"Accept": "application/json"},
        timeout=10,
    )
    reply.raise_for_status()
    result: dict[str, Any] = reply.json()
    return result


@lru_cache
def _signing_keys(url: str) -> jwt.PyJWKClient:
    return jwt.PyJWKClient(url)  # caches the provider's public keys


def _oidc_profile(provider: Provider, id_token: str, nonce: str) -> Profile:
    claims = jwt.decode(
        id_token,
        _signing_keys(provider.jwks_url).get_signing_key_from_jwt(id_token).key,
        algorithms=["RS256"],
        audience=provider.client_id,
        issuer=provider.issuer,
        options={"require": ["exp", "iat", "sub", "nonce"]},
        leeway=30,
    )
    if not secrets.compare_digest(claims["nonce"], nonce):
        raise ValueError("nonce does not match")
    if claims.get("email_verified") is not True:
        raise AppError(
            400, "email_not_verified", f"{provider.label} has not verified your email address"
        )
    email = str(claims["email"]).lower()
    return Profile(str(claims["sub"]), email, str(claims.get("name") or email.split("@")[0]))


def _github_profile(access_token: str) -> Profile:
    """GitHub is OAuth only: there is no id_token, so ask its API who this is."""
    headers = {"Authorization": f"Bearer {access_token}", "Accept": "application/vnd.github+json"}
    with httpx.Client(base_url="https://api.github.com", headers=headers, timeout=10) as api:
        user = api.get("/user").raise_for_status().json()
        emails = api.get("/user/emails").raise_for_status().json()
    email = next((e["email"].lower() for e in emails if e["primary"] and e["verified"]), None)
    if email is None:
        raise AppError(400, "email_not_verified", "GitHub has not verified your email address")
    return Profile(str(user["id"]), email, user.get("name") or user["login"])


def _find(db: Session, provider: Provider, profile: Profile) -> Identity | None:
    return db.scalar(
        select(Identity).where(
            Identity.provider == provider.name, Identity.subject == profile.subject
        )
    )


def _add(db: Session, ctx: Context, provider: Provider, profile: Profile, user: User) -> None:
    db.add(
        Identity(
            user_id=user.id, provider=provider.name, subject=profile.subject, email=profile.email
        )
    )
    audit_service.record(db, ctx, "identity.linked", user.id, user.id, provider=provider.name)


def _sign_in(
    db: Session, ctx: Context, provider: Provider, profile: Profile
) -> auth_service.LoginResult:
    identity = _find(db, provider, profile)
    if identity:
        user = db.get_one(User, identity.user_id)
    else:
        # Same address, verified by both sides: the same person. Otherwise a new account.
        user = auth_service.find_user(db, profile.email) or auth_service.create_user(
            db, ctx, profile.email, profile.name[:80], provider.name
        )
        _add(db, ctx, provider, profile, user)
        db.flush()
    return auth_service.finish_login(db, ctx, user, provider.name, remember=True)


def _link(
    db: Session, ctx: Context, provider: Provider, profile: Profile, user_id: uuid.UUID
) -> None:
    identity = _find(db, provider, profile)
    if identity and identity.user_id != user_id:
        raise AppError(409, "identity_in_use", "That account is linked to another user")
    if identity is None:
        user = db.get_one(User, user_id)
        _add(db, ctx, provider, profile, user)
        db.commit()
        ctx.send_mail(
            user.email,
            f"{provider.label} was linked",
            f"You can now sign in with {provider.label} ({profile.email}).",
        )


def list_for(db: Session, user_id: uuid.UUID) -> list[Identity]:
    query = select(Identity).where(Identity.user_id == user_id).order_by(Identity.created_at)
    return list(db.scalars(query))


def unlink(db: Session, ctx: Context, user: User, identity_id: uuid.UUID) -> None:
    identity = db.get(Identity, identity_id)
    if identity is None or identity.user_id != user.id:
        raise not_found("Linked account")
    db.delete(identity)  # nobody is locked out: a sign-in link by email always works
    audit_service.record(db, ctx, "identity.unlinked", user.id, user.id, provider=identity.provider)
    db.commit()
