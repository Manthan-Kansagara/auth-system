from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query

from app.api.deps import Ctx, Db, RecentLogin, require
from app.core.permissions import Permission
from app.models import User
from app.schemas.admin import ActiveIn, RoleIdsIn, RoleIn, RoleOut, UserPage
from app.schemas.auth import AuditOut
from app.services import admin_service, audit_service

router = APIRouter(prefix="/admin", tags=["admin"])

CanRead = Annotated[User, Depends(require(Permission.USERS_READ))]
CanManage = Annotated[User, Depends(require(Permission.USERS_MANAGE))]
CanManageRoles = Annotated[User, Depends(require(Permission.ROLES_MANAGE))]
CanAudit = Annotated[User, Depends(require(Permission.AUDIT_READ))]
Limit = Annotated[int, Query(ge=1, le=100)]
Offset = Annotated[int, Query(ge=0)]


@router.get("/users", response_model=UserPage)
def list_users(
    actor: CanRead, db: Db, search: str = "", limit: Limit = 20, offset: Offset = 0
) -> Any:
    return admin_service.users(db, search, limit, offset)


@router.put("/users/{user_id}/active", status_code=204, dependencies=[RecentLogin])
def set_active(user_id: UUID, body: ActiveIn, actor: CanManage, db: Db, ctx: Ctx) -> None:
    admin_service.set_active(db, ctx, actor, user_id, body.active)


@router.post("/users/{user_id}/sign-out", status_code=204, dependencies=[RecentLogin])
def sign_out(user_id: UUID, actor: CanManage, db: Db, ctx: Ctx) -> None:
    admin_service.sign_out(db, ctx, actor, user_id)


@router.post("/users/{user_id}/reset-mfa", status_code=204, dependencies=[RecentLogin])
def reset_mfa(user_id: UUID, actor: CanManage, db: Db, ctx: Ctx) -> None:
    admin_service.reset_mfa(db, ctx, actor, user_id)


@router.put("/users/{user_id}/roles", status_code=204, dependencies=[RecentLogin])
def set_roles(user_id: UUID, body: RoleIdsIn, actor: CanManageRoles, db: Db, ctx: Ctx) -> None:
    admin_service.set_user_roles(db, ctx, actor, user_id, body.role_ids)


@router.get("/roles", response_model=list[RoleOut])
def list_roles(actor: CanRead, db: Db) -> Any:
    return admin_service.roles(db)


@router.post("/roles", status_code=201, response_model=RoleOut, dependencies=[RecentLogin])
def create_role(body: RoleIn, actor: CanManageRoles, db: Db, ctx: Ctx) -> Any:
    permissions = {p.value for p in body.permissions}
    return admin_service.save_role(db, ctx, actor, body.name, body.description, permissions)


@router.put("/roles/{role_id}", response_model=RoleOut, dependencies=[RecentLogin])
def update_role(role_id: UUID, body: RoleIn, actor: CanManageRoles, db: Db, ctx: Ctx) -> Any:
    permissions = {p.value for p in body.permissions}
    return admin_service.save_role(
        db, ctx, actor, body.name, body.description, permissions, role_id
    )


@router.delete("/roles/{role_id}", status_code=204, dependencies=[RecentLogin])
def delete_role(role_id: UUID, actor: CanManageRoles, db: Db, ctx: Ctx) -> None:
    admin_service.delete_role(db, ctx, actor, role_id)


@router.get("/audit", response_model=list[AuditOut])
def audit(actor: CanAudit, db: Db, action: str = "", limit: Limit = 50, offset: Offset = 0) -> Any:
    return audit_service.search(db, action=action, limit=limit, offset=offset)
