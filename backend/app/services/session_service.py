"""Signed-in browsers: creating them, rotating refresh tokens and signing out."""

import uuid
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.context import Context
from app.core.errors import AppError
from app.core.security import create_access_token, hash_token, new_token, now
from app.models import RefreshToken, User, UserSession
from app.services import audit_service

SIGN_IN_AGAIN = AppError(401, "session_ended", "Your session has ended. Sign in again")


@dataclass
class Tokens:
    access_token: str
    refresh_token: str | None  # None: keep the cookie the browser already has
    remember: bool


def _add_refresh_token(db: Session, session: UserSession) -> str:
    token = new_token()
    db.add(
        RefreshToken(
            session_id=session.id,
            token_hash=hash_token(token),
            expires_at=min(now() + timedelta(days=settings.idle_days), session.expires_at),
        )
    )
    return token


def create(db: Session, ctx: Context, user: User, method: str, mfa: bool, remember: bool) -> Tokens:
    seen = db.execute(
        select(UserSession.user_agent).where(UserSession.user_id == user.id).distinct()
    ).scalars()
    known_devices = set(seen)
    life = (
        timedelta(days=settings.session_days)
        if remember
        else timedelta(hours=settings.short_session_hours)
    )
    session = UserSession(
        id=uuid.uuid4(),
        user_id=user.id,
        method=method,
        mfa=mfa,
        remember=remember,
        ip=ctx.ip,
        user_agent=ctx.user_agent,
        last_used_at=now(),
        proved_at=now(),
        expires_at=now() + life,
    )
    db.add(session)
    db.flush()
    refresh_token = _add_refresh_token(db, session)
    audit_service.record(db, ctx, "login.success", user.id, user.id, method=method, mfa=mfa)
    db.commit()
    if known_devices and ctx.user_agent not in known_devices:
        ctx.send_mail(
            user.email,
            "New sign-in to your account",
            f"Your account was used on a new device ({ctx.user_agent or 'unknown'}, IP {ctx.ip}). "
            "If this was not you, sign that device out and change your password.",
            ("Review devices", f"{settings.frontend_url}/settings/sessions"),
        )
    return Tokens(create_access_token(user.id, session.id), refresh_token, remember)


def refresh(db: Session, ctx: Context, token: str) -> Tokens:
    """Swap a refresh token for a new one. Each token works once.

    A second use means two parties hold it, so the whole session ends. The exception is a
    short grace period for two tabs that refresh at the same moment.
    """
    # The row lock makes simultaneous requests wait for each other.
    row = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(token)).with_for_update()
    )
    session = db.get(UserSession, row.session_id) if row else None
    user = db.get(User, session.user_id) if session else None
    if row is None or session is None or user is None:
        raise SIGN_IN_AGAIN
    if session.revoked_at or session.expires_at <= now() or not user.is_active:
        raise SIGN_IN_AGAIN

    if row.used_at:
        if now() - row.used_at <= timedelta(seconds=settings.refresh_grace_seconds):
            return Tokens(create_access_token(user.id, session.id), None, session.remember)
        revoke(db, session, "refresh token reuse")
        audit_service.record(db, ctx, "session.token_reuse", None, user.id, session=str(session.id))
        db.commit()
        ctx.send_mail(
            user.email,
            "We signed out one of your devices",
            "An old sign-in token was used twice, which can mean it was copied. We ended that "
            "session. If you do not recognise recent activity, change your password.",
            ("Review devices", f"{settings.frontend_url}/settings/sessions"),
        )
        raise SIGN_IN_AGAIN

    if row.expires_at <= now():
        raise SIGN_IN_AGAIN
    row.used_at = now()
    session.last_used_at = now()
    session.ip = ctx.ip
    new = _add_refresh_token(db, session)
    db.commit()
    return Tokens(create_access_token(user.id, session.id), new, session.remember)


def revoke(db: Session, session: UserSession, reason: str) -> None:
    session.revoked_at = now()
    session.revoked_reason = reason


def revoke_all(db: Session, user_id: uuid.UUID, reason: str, keep: uuid.UUID | None = None) -> None:
    query = update(UserSession).where(
        UserSession.user_id == user_id, UserSession.revoked_at.is_(None)
    )
    if keep:
        query = query.where(UserSession.id != keep)
    db.execute(query.values(revoked_at=now(), revoked_reason=reason))


def logout(db: Session, ctx: Context, token: str) -> None:
    row = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_token(token)))
    session = db.get(UserSession, row.session_id) if row else None
    if session and session.revoked_at is None:
        revoke(db, session, "signed out")
        audit_service.record(db, ctx, "logout", session.user_id, session.user_id)
        db.commit()


def active(db: Session, user_id: uuid.UUID) -> list[UserSession]:
    return list(
        db.scalars(
            select(UserSession)
            .where(
                UserSession.user_id == user_id,
                UserSession.revoked_at.is_(None),
                UserSession.expires_at > now(),
            )
            .order_by(UserSession.last_used_at.desc())
        )
    )
