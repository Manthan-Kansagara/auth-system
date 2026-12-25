import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import ForeignKey, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, Created, Id, UserFk


class User(Base):
    """An account. It is created only after the email address has been proven."""

    __tablename__ = "users"

    id: Mapped[Id]
    email: Mapped[str] = mapped_column(unique=True)  # always lower case
    name: Mapped[str]
    password_hash: Mapped[str | None]  # empty for people who only use Google, links or passkeys
    is_active: Mapped[bool] = mapped_column(default=True)
    totp_secret: Mapped[str | None]  # encrypted
    totp_enabled: Mapped[bool] = mapped_column(default=False)
    totp_last_step: Mapped[int] = mapped_column(default=0)  # blocks reuse of a code
    created_at: Mapped[Created]


class Identity(Base):
    """A linked Google, GitHub or demo account."""

    __tablename__ = "identities"
    __table_args__ = (UniqueConstraint("provider", "subject"),)

    id: Mapped[Id]
    user_id: Mapped[UserFk]
    provider: Mapped[str]
    subject: Mapped[str]  # the provider's permanent id; emails can change
    email: Mapped[str]
    created_at: Mapped[Created]


class UserSession(Base):
    """One signed-in browser."""

    __tablename__ = "sessions"

    id: Mapped[Id]
    user_id: Mapped[UserFk]
    method: Mapped[str]
    mfa: Mapped[bool]  # was a second factor (or a passkey) used?
    remember: Mapped[bool]
    ip: Mapped[str]
    user_agent: Mapped[str]
    created_at: Mapped[Created]
    last_used_at: Mapped[datetime]
    proved_at: Mapped[datetime]  # last time the person proved who they are
    expires_at: Mapped[datetime]
    revoked_at: Mapped[datetime | None]
    revoked_reason: Mapped[str | None]


class RefreshToken(Base):
    """Every refresh token a session ever had. A second use of an old one means theft."""

    __tablename__ = "refresh_tokens"

    id: Mapped[Id]
    session_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("sessions.id", ondelete="CASCADE"), index=True
    )
    token_hash: Mapped[str] = mapped_column(unique=True)
    created_at: Mapped[Created]
    expires_at: Mapped[datetime]
    used_at: Mapped[datetime | None]


class OneTimeToken(Base):
    """Links sent by email: confirm signup, sign in, reset password, change address."""

    __tablename__ = "one_time_tokens"

    id: Mapped[Id]
    purpose: Mapped[str]
    email: Mapped[str] = mapped_column(index=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    token_hash: Mapped[str] = mapped_column(unique=True)
    data: Mapped[dict[str, Any]] = mapped_column(default=dict)
    created_at: Mapped[Created]
    expires_at: Mapped[datetime]
    used_at: Mapped[datetime | None]


class BackupCode(Base):
    __tablename__ = "backup_codes"

    id: Mapped[Id]
    user_id: Mapped[UserFk]
    code_hash: Mapped[str]
    used_at: Mapped[datetime | None]


class Passkey(Base):
    __tablename__ = "passkeys"

    id: Mapped[Id]
    user_id: Mapped[UserFk]
    name: Mapped[str]
    credential_id: Mapped[bytes] = mapped_column(unique=True)
    public_key: Mapped[bytes]
    sign_count: Mapped[int]
    created_at: Mapped[Created]
    last_used_at: Mapped[datetime | None]
