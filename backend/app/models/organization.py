import uuid
from datetime import datetime

from sqlalchemy import ForeignKey, UniqueConstraint
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import String

from app.models.base import Base, Created, Id, OrgFk, UserFk


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[Id]
    name: Mapped[str]
    require_mfa: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[Created]


class Membership(Base):
    __tablename__ = "memberships"

    org_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True, index=True
    )
    role: Mapped[str]
    created_at: Mapped[Created]


class Invitation(Base):
    __tablename__ = "invitations"
    __table_args__ = (UniqueConstraint("org_id", "email"),)

    id: Mapped[Id]
    org_id: Mapped[OrgFk]
    email: Mapped[str]
    role: Mapped[str]
    token_hash: Mapped[str] = mapped_column(unique=True)
    created_at: Mapped[Created]
    expires_at: Mapped[datetime]


class Project(Base):
    """A small business object, here to show permission checks on real data."""

    __tablename__ = "projects"

    id: Mapped[Id]
    org_id: Mapped[OrgFk]
    name: Mapped[str]
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[Created]


class ApiKey(Base):
    """A key for scripts. It works for one organization and acts as the person who made it."""

    __tablename__ = "api_keys"

    id: Mapped[Id]
    user_id: Mapped[UserFk]
    org_id: Mapped[OrgFk]
    name: Mapped[str]
    prefix: Mapped[str]  # shown in the list so people can recognise the key
    key_hash: Mapped[str] = mapped_column(unique=True)
    scopes: Mapped[list[str]] = mapped_column(ARRAY(String))
    created_at: Mapped[Created]
    expires_at: Mapped[datetime]
    last_used_at: Mapped[datetime | None]
    revoked_at: Mapped[datetime | None]
