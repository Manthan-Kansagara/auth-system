"""Password hashing, random tokens, access tokens and encryption at rest."""

import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import jwt
from cryptography.fernet import Fernet
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

from app.core.config import settings
from app.core.errors import AppError

_hasher = PasswordHash((Argon2Hasher(),))
# Checked when an email is unknown, so both cases take the same time.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))
_fernet = Fernet(settings.encryption_key)

ISSUER = "auth-system"
AUDIENCE = "auth-system-api"


def now() -> datetime:
    return datetime.now(UTC)


# --- passwords ---------------------------------------------------------------


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, stored: str | None) -> tuple[bool, str | None]:
    """Returns (matches, new hash). The new hash is set when Argon2 settings have changed."""
    if stored is None:
        _hasher.verify(password, _DUMMY_HASH)
        return False, None
    return _hasher.verify_and_update(password, stored)


def check_password_rules(password: str, email: str) -> None:
    if len(password) < 10:
        raise AppError(422, "weak_password", "Use at least 10 characters")
    name = email.split("@")[0].lower()
    if len(name) >= 4 and name in password.lower():
        raise AppError(422, "weak_password", "Do not use your email address in the password")
    if settings.check_breached_passwords and is_breached(password):
        raise AppError(
            422, "breached_password", "This password appeared in a data breach. Choose another one"
        )


def is_breached(password: str) -> bool:
    """Ask Have I Been Pwned using only the first 5 characters of the SHA-1 (k-anonymity)."""
    digest = hashlib.sha1(password.encode(), usedforsecurity=False).hexdigest().upper()
    try:
        reply = httpx.get(
            f"https://api.pwnedpasswords.com/range/{digest[:5]}",
            headers={"Add-Padding": "true"},
            timeout=2,
        )
        reply.raise_for_status()
    except httpx.HTTPError:
        return False  # an outage of their service must not stop our signups
    for line in reply.text.splitlines():
        suffix, _, count = line.partition(":")
        if suffix == digest[5:]:
            return int(count) > 0  # padding rows have a count of 0
    return False


# --- random tokens -----------------------------------------------------------


def new_token() -> str:
    return secrets.token_urlsafe(32)  # 256 random bits


def hash_token(token: str) -> str:
    """SHA-256 is enough here: a 256-bit random token cannot be guessed like a password."""
    return hashlib.sha256(token.encode()).hexdigest()


# --- access tokens -----------------------------------------------------------


def create_access_token(user_id: uuid.UUID, session_id: uuid.UUID) -> str:
    issued = now()
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": str(user_id),
        "sid": str(session_id),
        "iat": issued,
        "exp": issued + timedelta(minutes=settings.access_token_minutes),
    }
    return jwt.encode(claims, settings.jwt_secret, algorithm="HS256")


def read_access_token(token: str) -> dict[str, Any]:
    try:
        claims: dict[str, Any] = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=["HS256"],  # never taken from the token itself
            issuer=ISSUER,
            audience=AUDIENCE,
            options={"require": ["exp", "sub", "sid"]},
        )
    except jwt.InvalidTokenError as error:
        raise AppError(401, "invalid_token", "Sign in again") from error
    return claims


# --- encryption at rest ------------------------------------------------------


def encrypt(text: str) -> str:
    return _fernet.encrypt(text.encode()).decode()


def decrypt(text: str) -> str:
    return _fernet.decrypt(text.encode()).decode()
