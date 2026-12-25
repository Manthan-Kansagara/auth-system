"""Authentication and authorization checks, written once and reused by every route."""

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta
from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.context import Context, get_context
from app.core.errors import AppError, forbidden, not_found
from app.core.permissions import API_KEY_SCOPES, ORG_PERMISSIONS, OrgRole, Permission
from app.core.security import hash_token, now, read_access_token
from app.core.store import rate_limit
from app.db.session import get_db
from app.models import ApiKey, Membership, Organization, User, UserSession
from app.services import admin_service, auth_service, passkey_service, session_service
from app.services.org_service import KEY_PREFIX, OrgAccess

Db = Annotated[Session, Depends(get_db)]
Ctx = Annotated[Context, Depends(get_context)]


@dataclass
class Principal:
    """Who is calling: a person in a browser (session) or a script (API key)."""

    user: User
    session: UserSession | None = None
    api_key: ApiKey | None = None


@dataclass
class SignedIn:
    user: User
    session: UserSession


def get_principal(request: Request, db: Db) -> Principal:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise AppError(401, "not_signed_in", "Sign in first", {"WWW-Authenticate": "Bearer"})
    if token.startswith(KEY_PREFIX):
        return _api_key_principal(db, token)
    claims = read_access_token(token)
    # The signature proves who; this lookup makes sign-out and suspension work immediately.
    row = db.execute(
        select(UserSession, User)
        .join(User, User.id == UserSession.user_id)
        .where(UserSession.id == uuid.UUID(claims["sid"]), User.id == uuid.UUID(claims["sub"]))
    ).first()
    if row is None or not session_service.is_live(row[0], row[1]):
        raise session_service.sign_in_again()
    return Principal(user=row[1], session=row[0])


def _api_key_principal(db: Session, token: str) -> Principal:
    row = db.execute(
        select(ApiKey, User)
        .join(User, User.id == ApiKey.user_id)
        .where(ApiKey.key_hash == hash_token(token))
    ).first()
    if row is None or row[0].revoked_at or row[0].expires_at <= now() or not row[1].is_active:
        raise AppError(401, "invalid_api_key", "This API key is not valid")
    key = row[0]
    rate_limit("api-key", str(key.id), 300, 60)
    if key.last_used_at is None or now() - key.last_used_at > timedelta(minutes=1):
        key.last_used_at = now()
        db.commit()
    return Principal(user=row[1], api_key=key)


Caller = Annotated[Principal, Depends(get_principal)]


def get_signed_in(caller: Caller) -> SignedIn:
    """Account pages need a person. An API key must never change a password."""
    if caller.session is None:
        raise forbidden("API keys cannot use this endpoint")
    return SignedIn(caller.user, caller.session)


Me = Annotated[SignedIn, Depends(get_signed_in)]


def recent_login(me: Me) -> None:
    auth_service.require_recent_login(me.session)


RecentLogin = Depends(recent_login)


def require(permission: Permission) -> Callable[..., User]:
    """Global permission check for the admin area."""

    def check(me: Me, db: Db) -> User:
        if permission not in admin_service.permissions_of(db, me.user.id):
            raise forbidden()
        if settings.admin_requires_mfa and not me.session.mfa:
            raise AppError(403, "mfa_required", "The admin area needs two-step verification")
        return me.user

    return check


def _has_two_steps(db: Session, caller: Principal) -> bool:
    if caller.session:
        return caller.session.mfa
    # A script cannot type a code. What counts is that the owner's account is protected.
    return caller.user.totp_enabled or bool(passkey_service.list_for(db, caller.user.id))


def org_access(permission: str, mfa_policy: bool = True) -> Callable[..., OrgAccess]:
    """Organization permission check. `org_id` comes from the path."""

    def check(org_id: uuid.UUID, caller: Caller, db: Db) -> OrgAccess:
        member = db.get(Membership, (org_id, caller.user.id))
        # 404, not 403: outsiders must not learn which organizations exist.
        if member is None or (caller.api_key and caller.api_key.org_id != org_id):
            raise not_found("Organization")
        org = db.get_one(Organization, org_id)
        if mfa_policy and org.require_mfa and not _has_two_steps(db, caller):
            raise AppError(403, "mfa_required", "This organization needs two-step verification")
        role = OrgRole(member.role)
        permissions = set(ORG_PERMISSIONS[role])
        if caller.api_key:  # a key has what its scopes AND its owner's current role allow
            allowed = (API_KEY_SCOPES.get(s, set()) for s in caller.api_key.scopes)
            permissions &= set().union(*allowed)
        if permission not in permissions:
            raise forbidden()
        return OrgAccess(org, caller.user, role, permissions)

    return check
