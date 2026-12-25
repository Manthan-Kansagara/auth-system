"""One-time links sent by email."""

import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.errors import AppError
from app.core.security import hash_token, new_token, now
from app.models import OneTimeToken


def bad_link() -> AppError:
    return AppError(400, "bad_link", "This link is invalid, expired or already used")


def issue(
    db: Session,
    purpose: str,
    email: str,
    minutes: int,
    user_id: uuid.UUID | None = None,
    data: dict[str, Any] | None = None,
) -> str:
    token = new_token()
    db.add(
        OneTimeToken(
            purpose=purpose,
            email=email,
            user_id=user_id,
            token_hash=hash_token(token),
            data=data or {},
            expires_at=now() + timedelta(minutes=minutes),
        )
    )
    return token


def link(path: str, token: str) -> str:
    # After "#" the token stays in the browser: not in server logs, not in the Referer header.
    return f"{settings.frontend_url}{path}#token={token}"


def _usable(purpose: str, token: str) -> tuple[Any, ...]:
    return (
        OneTimeToken.token_hash == hash_token(token),
        OneTimeToken.purpose == purpose,
        OneTimeToken.used_at.is_(None),
        OneTimeToken.expires_at > now(),
    )


def peek(db: Session, purpose: str, token: str) -> OneTimeToken:
    row = db.scalar(select(OneTimeToken).where(*_usable(purpose, token)))
    if row is None:
        raise bad_link()
    return row


def redeem(db: Session, purpose: str, token: str) -> OneTimeToken:
    """Check and mark as used in one UPDATE, so two clicks cannot both succeed."""
    row: OneTimeToken | None = db.scalar(
        update(OneTimeToken)
        .where(*_usable(purpose, token))
        .values(used_at=now())
        .returning(OneTimeToken)
    )
    if row is None:
        raise bad_link()
    return row


def discard(db: Session, user_id: uuid.UUID) -> None:
    """Make every unused link of this person useless."""
    db.execute(
        update(OneTimeToken)
        .where(OneTimeToken.user_id == user_id, OneTimeToken.used_at.is_(None))
        .values(used_at=now())
    )
