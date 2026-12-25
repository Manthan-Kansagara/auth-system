"""Organizations, members, invitations, projects and API keys."""

import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.context import Context
from app.core.errors import AppError, forbidden, not_found
from app.core.permissions import ORG_PERMISSIONS, ORG_RANK, OrgRole
from app.core.security import hash_token, new_token, now
from app.core.store import rate_limit
from app.models import ApiKey, Invitation, Membership, Organization, Project, User
from app.services import audit_service, token_service

KEY_PREFIX = "ak_"


@dataclass
class OrgAccess:
    """A checked fact: this user may act in this organization with these permissions."""

    org: Organization
    user: User
    role: OrgRole
    permissions: set[str]


# --- organizations -----------------------------------------------------------


def create(db: Session, ctx: Context, user: User, name: str) -> Organization:
    rate_limit("org-create", str(user.id), 20, 86400)
    org = Organization(id=uuid.uuid4(), name=name)
    db.add(org)
    db.flush()
    db.add(Membership(org_id=org.id, user_id=user.id, role=OrgRole.OWNER))
    audit_service.record(db, ctx, "org.created", user.id, org_id=org.id, name=name)
    db.commit()
    return org


def list_for(db: Session, user_id: uuid.UUID) -> list[dict[str, Any]]:
    rows = db.execute(
        select(Organization, Membership.role)
        .join(Membership, Membership.org_id == Organization.id)
        .where(Membership.user_id == user_id)
        .order_by(Organization.name)
    )
    return [
        {"id": org.id, "name": org.name, "require_mfa": org.require_mfa, "role": role}
        for org, role in rows
    ]


def update(
    db: Session, ctx: Context, access: OrgAccess, name: str, require_mfa: bool, actor_mfa: bool
) -> None:
    if require_mfa and not actor_mfa:
        raise AppError(
            409, "mfa_required", "Turn on two-step verification yourself before you require it"
        )
    access.org.name = name
    access.org.require_mfa = require_mfa
    audit_service.record(
        db, ctx, "org.updated", access.user.id, org_id=access.org.id, require_mfa=require_mfa
    )
    db.commit()


def delete_org(db: Session, ctx: Context, access: OrgAccess) -> None:
    org_id, name = access.org.id, access.org.name
    db.delete(access.org)
    db.flush()
    audit_service.record(db, ctx, "org.deleted", access.user.id, target_id=org_id, name=name)
    db.commit()


# --- members -----------------------------------------------------------------


def members(db: Session, org_id: uuid.UUID) -> list[dict[str, Any]]:
    rows = db.execute(
        select(User.id, User.name, User.email, Membership.role)
        .join(Membership, Membership.user_id == User.id)
        .where(Membership.org_id == org_id)
        .order_by(User.name)
    )
    return [{"user_id": i, "name": n, "email": e, "role": r} for i, n, e, r in rows]


def _check_rank(access: OrgAccess, *roles: str) -> None:
    """An owner manages everyone. An admin manages only people below admin."""
    if access.role == OrgRole.OWNER:
        return
    if any(ORG_RANK[OrgRole(role)] >= ORG_RANK[access.role] for role in roles):
        raise forbidden("Only an owner can do this")


def _get_member(db: Session, access: OrgAccess, user_id: uuid.UUID) -> Membership:
    # Every member change of one organization waits here for its turn.
    db.execute(select(Organization.id).where(Organization.id == access.org.id).with_for_update())
    member = db.get(Membership, (access.org.id, user_id), populate_existing=True)
    if member is None:
        raise not_found("Member")
    return member


def _keep_an_owner(db: Session, org_id: uuid.UUID, leaving: uuid.UUID) -> None:
    others = (
        select(func.count())
        .select_from(Membership)
        .where(
            Membership.org_id == org_id, Membership.role == "owner", Membership.user_id != leaving
        )
    )
    if db.scalar(others) == 0:
        raise AppError(409, "last_owner", "An organization needs at least one owner")


def set_role(
    db: Session, ctx: Context, access: OrgAccess, user_id: uuid.UUID, role: OrgRole
) -> None:
    member = _get_member(db, access, user_id)
    _check_rank(access, member.role, role)
    if member.role == OrgRole.OWNER and role != OrgRole.OWNER:
        _keep_an_owner(db, access.org.id, user_id)
    audit_service.record(
        db, ctx, "member.role_changed", access.user.id, user_id, access.org.id,
        before=member.role, after=role,
    )  # fmt: skip
    member.role = role
    db.commit()


def remove_member(db: Session, ctx: Context, access: OrgAccess, user_id: uuid.UUID) -> None:
    """Remove someone, or leave when `user_id` is the caller."""
    member = _get_member(db, access, user_id)
    if user_id != access.user.id:
        if "members:manage" not in access.permissions:
            raise forbidden()
        _check_rank(access, member.role)
    if member.role == OrgRole.OWNER:
        _keep_an_owner(db, access.org.id, user_id)
    db.delete(member)
    # Otherwise old keys would wake up if the person joined again.
    db.execute(delete(ApiKey).where(ApiKey.org_id == access.org.id, ApiKey.user_id == user_id))
    audit_service.record(db, ctx, "member.removed", access.user.id, user_id, access.org.id)
    db.commit()


# --- invitations -------------------------------------------------------------


def invite(db: Session, ctx: Context, access: OrgAccess, email: str, role: OrgRole) -> Invitation:
    _check_rank(access, role)
    rate_limit("invite-org", str(access.org.id), 50, 86400)
    already = (
        select(Membership.user_id)
        .join(User, User.id == Membership.user_id)
        .where(Membership.org_id == access.org.id, User.email == email)
    )
    if db.scalar(already):
        raise AppError(409, "already_member", "This person is already a member")
    # A new invitation replaces the old one, whose link stops working.
    existing = db.scalar(
        select(Invitation).where(Invitation.org_id == access.org.id, Invitation.email == email)
    )
    if existing:
        _check_rank(access, existing.role)
        db.delete(existing)
        db.flush()
    token = new_token()
    invitation = Invitation(
        org_id=access.org.id,
        email=email,
        role=role,
        token_hash=hash_token(token),
        expires_at=now() + timedelta(days=7),
    )
    db.add(invitation)
    audit_service.record(
        db, ctx, "invite.sent", access.user.id, org_id=access.org.id, email=email, role=role
    )
    db.commit()
    ctx.send_mail(
        email,
        "You have been invited to an organization",
        f"{access.user.email} invited you to join {access.org.name} as {role}. "
        "The invitation is valid for 7 days.",
        ("See the invitation", token_service.link("/invite", token)),
    )
    return invitation


def invitations(db: Session, org_id: uuid.UUID) -> list[Invitation]:
    query = select(Invitation).where(Invitation.org_id == org_id, Invitation.expires_at > now())
    return list(db.scalars(query.order_by(Invitation.created_at)))


def cancel_invite(db: Session, ctx: Context, access: OrgAccess, invite_id: uuid.UUID) -> None:
    invitation = db.get(Invitation, invite_id)
    if invitation is None or invitation.org_id != access.org.id:
        raise not_found("Invitation")
    _check_rank(access, invitation.role)
    db.delete(invitation)
    audit_service.record(
        db, ctx, "invite.cancelled", access.user.id, org_id=access.org.id, email=invitation.email
    )
    db.commit()


def find_invite(
    db: Session, user: User, token: str, lock: bool = False
) -> tuple[Invitation, Organization]:
    query = select(Invitation).where(
        Invitation.token_hash == hash_token(token), Invitation.expires_at > now()
    )
    invitation = db.scalar(query.with_for_update() if lock else query)
    # A forwarded link must not work for someone else.
    if invitation is None or invitation.email != user.email:
        raise AppError(
            404, "bad_invite", "This invitation is not valid for the account you are signed in to"
        )
    return invitation, db.get_one(Organization, invitation.org_id)


def accept_invite(db: Session, ctx: Context, user: User, token: str) -> Organization:
    invitation, org = find_invite(db, user, token, lock=True)
    if db.get(Membership, (org.id, user.id)) is None:
        db.add(Membership(org_id=org.id, user_id=user.id, role=invitation.role))
    db.delete(invitation)
    audit_service.record(db, ctx, "invite.accepted", user.id, user.id, org.id, role=invitation.role)
    db.commit()
    return org


# --- projects: permission checks on single objects ---------------------------


def projects(db: Session, org_id: uuid.UUID) -> list[Project]:
    query = select(Project).where(Project.org_id == org_id).order_by(Project.created_at)
    return list(db.scalars(query))


def create_project(db: Session, access: OrgAccess, name: str) -> Project:
    project = Project(org_id=access.org.id, name=name, created_by=access.user.id)
    db.add(project)
    db.commit()
    return project


def _editable_project(db: Session, access: OrgAccess, project_id: uuid.UUID) -> Project:
    project = db.get(Project, project_id)
    # The organization check stops members of one organization from guessing ids of another.
    if project is None or project.org_id != access.org.id:
        raise not_found("Project")
    if "projects:write_any" not in access.permissions and project.created_by != access.user.id:
        raise forbidden("You can only change projects you created")
    return project


def rename_project(db: Session, access: OrgAccess, project_id: uuid.UUID, name: str) -> Project:
    project = _editable_project(db, access, project_id)
    project.name = name
    db.commit()
    return project


def delete_project(db: Session, access: OrgAccess, project_id: uuid.UUID) -> None:
    db.delete(_editable_project(db, access, project_id))
    db.commit()


# --- API keys ----------------------------------------------------------------


def create_api_key(
    db: Session, ctx: Context, access: OrgAccess, name: str, scopes: list[str], days: int
) -> tuple[ApiKey, str]:
    if "projects:write" in scopes and "projects:write" not in ORG_PERMISSIONS[access.role]:
        raise forbidden("Your role cannot create a key that writes")
    secret = KEY_PREFIX + new_token()
    key = ApiKey(
        user_id=access.user.id,
        org_id=access.org.id,
        name=name,
        prefix=secret[:10],
        key_hash=hash_token(secret),
        scopes=scopes,
        expires_at=now() + timedelta(days=days),
    )
    db.add(key)
    audit_service.record(
        db, ctx, "api_key.created", access.user.id, org_id=access.org.id, name=name, scopes=scopes
    )
    db.commit()
    ctx.send_mail(
        access.user.email,
        "An API key was created",
        f'The key "{name}" for {access.org.name} was created on your account.',
        ("Review keys", f"{settings.frontend_url}/organizations/{access.org.id}"),
    )
    return key, secret


def api_keys(db: Session, access: OrgAccess) -> list[ApiKey]:
    query = select(ApiKey).where(
        ApiKey.org_id == access.org.id,
        ApiKey.user_id == access.user.id,
        ApiKey.revoked_at.is_(None),
    )
    return list(db.scalars(query.order_by(ApiKey.created_at)))


def revoke_api_key(db: Session, ctx: Context, access: OrgAccess, key_id: uuid.UUID) -> None:
    key = db.get(ApiKey, key_id)
    if key is None or key.org_id != access.org.id or key.user_id != access.user.id:
        raise not_found("API key")
    key.revoked_at = now()
    audit_service.record(
        db, ctx, "api_key.revoked", access.user.id, org_id=access.org.id, name=key.name
    )
    db.commit()
