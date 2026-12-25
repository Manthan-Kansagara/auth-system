"""The admin area: people, global roles and the audit log."""

import uuid
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.context import Context
from app.core.errors import AppError, forbidden, not_found
from app.core.permissions import SYSTEM_ROLES
from app.models import Role, RolePermission, User, UserRole
from app.services import audit_service, mfa_service, session_service


def permissions_of(db: Session, user_id: uuid.UUID) -> set[str]:
    query = (
        select(RolePermission.permission)
        .join(UserRole, UserRole.role_id == RolePermission.role_id)
        .where(UserRole.user_id == user_id)
    )
    return set(db.scalars(query))


def sync_system_roles(db: Session) -> None:
    """Make the built-in roles match the code. Runs from the seed script after migrations."""
    for name, (description, permissions) in SYSTEM_ROLES.items():
        role = db.scalar(select(Role).where(Role.name == name))
        if role is None:
            role = Role(name=name, description=description, is_system=True)
            db.add(role)
        role.is_system = True
        current = {p.permission: p for p in role.permissions}
        role.permissions = [current.get(p) or RolePermission(permission=p) for p in permissions]
    db.commit()


# --- people ------------------------------------------------------------------


def _summary(user: User, roles: list[str]) -> dict[str, Any]:
    return {
        "id": user.id,
        "email": user.email,
        "name": user.name,
        "is_active": user.is_active,
        "totp_enabled": user.totp_enabled,
        "created_at": user.created_at,
        "roles": roles,
    }


def users(db: Session, search: str, limit: int, offset: int) -> dict[str, Any]:
    query = select(User)
    if search:
        query = query.where(
            or_(
                User.email.icontains(search, autoescape=True),
                User.name.icontains(search, autoescape=True),
            )
        )
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    found = list(db.scalars(query.order_by(User.created_at.desc()).limit(limit).offset(offset)))
    roles: dict[uuid.UUID, list[str]] = {}
    for user_id, name in db.execute(
        select(UserRole.user_id, Role.name)
        .join(Role, Role.id == UserRole.role_id)
        .where(UserRole.user_id.in_([u.id for u in found]))
        .order_by(Role.name)
    ):
        roles.setdefault(user_id, []).append(name)
    return {"total": total, "items": [_summary(u, roles.get(u.id, [])) for u in found]}


def _target(db: Session, actor: User, user_id: uuid.UUID) -> User:
    """The person an admin acts on. Nobody can act on themselves or on someone more powerful."""
    if user_id == actor.id:
        raise forbidden("Use your own settings page for your own account")
    user = db.get(User, user_id)
    if user is None:
        raise not_found("User")
    if not permissions_of(db, user_id) <= permissions_of(db, actor.id):
        raise forbidden("This person has permissions that you do not have")
    return user


def set_active(db: Session, ctx: Context, actor: User, user_id: uuid.UUID, active: bool) -> None:
    user = _target(db, actor, user_id)
    user.is_active = active
    if not active:
        session_service.revoke_all(db, user.id, "account suspended")
    action = "user.activated" if active else "user.suspended"
    audit_service.record(db, ctx, action, actor.id, user.id)
    db.commit()


def sign_out(db: Session, ctx: Context, actor: User, user_id: uuid.UUID) -> None:
    user = _target(db, actor, user_id)
    session_service.revoke_all(db, user.id, "signed out by an admin")
    audit_service.record(db, ctx, "user.signed_out", actor.id, user.id)
    db.commit()


def reset_mfa(db: Session, ctx: Context, actor: User, user_id: uuid.UUID) -> None:
    user = _target(db, actor, user_id)
    mfa_service.remove(db, user)
    session_service.revoke_all(db, user.id, "two-step verification reset")
    audit_service.record(db, ctx, "user.mfa_reset", actor.id, user.id)
    db.commit()
    ctx.send_mail(
        user.email,
        "Two-step verification was reset",
        "An administrator turned off two-step verification on your account. Set it up again.",
    )


# --- roles -------------------------------------------------------------------


def roles(db: Session) -> list[Role]:
    return list(db.scalars(select(Role).order_by(Role.is_system.desc(), Role.name)))


def _must_hold(db: Session, actor: User, permissions: set[str]) -> None:
    """You cannot hand out, or take away, a power that you do not have yourself."""
    if not permissions <= permissions_of(db, actor.id):
        raise forbidden("You can only manage permissions that you have yourself")


def set_user_roles(
    db: Session, ctx: Context, actor: User, user_id: uuid.UUID, role_ids: set[uuid.UUID]
) -> None:
    user = _target(db, actor, user_id)
    wanted = {r.id: r for r in db.scalars(select(Role).where(Role.id.in_(role_ids)))}
    if len(wanted) != len(role_ids):
        raise not_found("Role")
    _must_hold(db, actor, {p.permission for r in wanted.values() for p in r.permissions})
    current = {
        r.role_id: r for r in db.scalars(select(UserRole).where(UserRole.user_id == user.id))
    }
    for role_id in current.keys() - wanted.keys():
        db.delete(current[role_id])
    for role_id in wanted.keys() - current.keys():
        db.add(UserRole(user_id=user.id, role_id=role_id))
    names = sorted(r.name for r in wanted.values())
    audit_service.record(db, ctx, "user.roles_changed", actor.id, user.id, roles=names)
    db.commit()


def save_role(
    db: Session,
    ctx: Context,
    actor: User,
    name: str,
    description: str,
    permissions: set[str],
    role_id: uuid.UUID | None = None,
) -> Role:
    role = db.get(Role, role_id) if role_id else Role(is_system=False)
    if role is None:
        raise not_found("Role")
    if role.is_system:
        raise forbidden("Built-in roles cannot be changed")
    current = {p.permission: p for p in role.permissions}
    _must_hold(db, actor, permissions | current.keys())
    same_name = select(Role.id).where(Role.name == name)
    if db.scalar(same_name.where(Role.id != role.id) if role_id else same_name):
        raise AppError(409, "name_taken", "A role with this name already exists")
    role.name, role.description = name, description
    role.permissions = [current.get(p) or RolePermission(permission=p) for p in permissions]
    db.add(role)
    audit_service.record(
        db, ctx, "role.saved", actor.id, name=name, permissions=sorted(permissions)
    )
    db.commit()
    return role


def delete_role(db: Session, ctx: Context, actor: User, role_id: uuid.UUID) -> None:
    role = db.get(Role, role_id)
    if role is None:
        raise not_found("Role")
    if role.is_system:
        raise forbidden("Built-in roles cannot be deleted")
    _must_hold(db, actor, {p.permission for p in role.permissions})
    audit_service.record(db, ctx, "role.deleted", actor.id, name=role.name)
    db.delete(role)
    db.commit()
