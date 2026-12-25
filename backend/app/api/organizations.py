from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends

from app.api.deps import Caller, Ctx, Db, Me, RecentLogin, get_signed_in, org_access
from app.core.permissions import OrgRole
from app.schemas.auth import AuditOut, TokenIn
from app.schemas.organization import (
    ApiKeyIn,
    ApiKeyOut,
    InviteIn,
    InviteOut,
    InvitePreviewOut,
    MemberOut,
    NameIn,
    NewApiKeyOut,
    OrgDetailOut,
    OrgIn,
    OrgOut,
    ProjectOut,
    RoleIn,
)
from app.services import audit_service, org_service
from app.services.org_service import OrgAccess

router = APIRouter(tags=["organizations"])

CanRead = Annotated[OrgAccess, Depends(org_access("org:read"))]
CanUpdate = Annotated[OrgAccess, Depends(org_access("org:update"))]
CanDelete = Annotated[OrgAccess, Depends(org_access("org:delete"))]
CanAudit = Annotated[OrgAccess, Depends(org_access("org:audit"))]
CanSeeMembers = Annotated[OrgAccess, Depends(org_access("members:read"))]
CanManageMembers = Annotated[OrgAccess, Depends(org_access("members:manage"))]
CanReadProjects = Annotated[OrgAccess, Depends(org_access("projects:read"))]
CanWriteProjects = Annotated[OrgAccess, Depends(org_access("projects:write"))]
CanLeave = Annotated[OrgAccess, Depends(org_access("org:read", mfa_policy=False))]
PeopleOnly = Depends(get_signed_in)  # not for API keys


@router.get("/orgs")
def list_orgs(me: Me, db: Db) -> list[OrgOut]:
    return [OrgOut(**row) for row in org_service.list_for(db, me.user.id)]


@router.post("/orgs", status_code=201)
def create_org(body: NameIn, me: Me, db: Db, ctx: Ctx) -> OrgOut:
    org = org_service.create(db, ctx, me.user, body.name)
    return OrgOut(id=org.id, name=org.name, require_mfa=False, role=OrgRole.OWNER)


@router.get("/orgs/{org_id}")
def get_org(access: CanRead) -> OrgDetailOut:
    return OrgDetailOut(
        id=access.org.id,
        name=access.org.name,
        require_mfa=access.org.require_mfa,
        role=access.role,
        permissions=sorted(access.permissions),
    )


@router.put("/orgs/{org_id}", status_code=204)
def update_org(body: OrgIn, access: CanUpdate, me: Me, db: Db, ctx: Ctx) -> None:
    org_service.update(db, ctx, access, body.name, body.require_mfa, me.session.mfa)


@router.delete("/orgs/{org_id}", status_code=204, dependencies=[RecentLogin])
def delete_org(access: CanDelete, db: Db, ctx: Ctx) -> None:
    org_service.delete_org(db, ctx, access)


@router.get("/orgs/{org_id}/activity", response_model=list[AuditOut])
def org_activity(access: CanAudit, db: Db) -> Any:
    return audit_service.search(db, org_id=access.org.id, limit=50)


# --- members and invitations ---------------------------------------------------


@router.get("/orgs/{org_id}/members")
def list_members(access: CanSeeMembers, db: Db) -> list[MemberOut]:
    return [MemberOut(**row) for row in org_service.members(db, access.org.id)]


@router.put("/orgs/{org_id}/members/{user_id}", status_code=204)
def set_member_role(
    user_id: UUID, body: RoleIn, access: CanManageMembers, db: Db, ctx: Ctx
) -> None:
    org_service.set_role(db, ctx, access, user_id, body.role)


@router.delete("/orgs/{org_id}/members/{user_id}", status_code=204)
def remove_member(user_id: UUID, access: CanSeeMembers, db: Db, ctx: Ctx) -> None:
    org_service.remove_member(db, ctx, access, user_id)


@router.post("/orgs/{org_id}/leave", status_code=204, dependencies=[PeopleOnly])
def leave_org(access: CanLeave, db: Db, ctx: Ctx) -> None:
    org_service.remove_member(db, ctx, access, access.user.id)


@router.get("/orgs/{org_id}/invitations", response_model=list[InviteOut])
def list_invitations(access: CanManageMembers, db: Db) -> Any:
    return org_service.invitations(db, access.org.id)


@router.post("/orgs/{org_id}/invitations", status_code=201, response_model=InviteOut)
def invite(body: InviteIn, access: CanManageMembers, db: Db, ctx: Ctx) -> Any:
    return org_service.invite(db, ctx, access, body.email, body.role)


@router.delete("/orgs/{org_id}/invitations/{invite_id}", status_code=204)
def cancel_invitation(invite_id: UUID, access: CanManageMembers, db: Db, ctx: Ctx) -> None:
    org_service.cancel_invite(db, ctx, access, invite_id)


@router.post("/invitations/preview")
def preview_invitation(body: TokenIn, me: Me, db: Db) -> InvitePreviewOut:
    invitation, org = org_service.find_invite(db, me.user, body.token)
    return InvitePreviewOut(organization=org.name, role=OrgRole(invitation.role))


@router.post("/invitations/accept")
def accept_invitation(body: TokenIn, me: Me, db: Db, ctx: Ctx) -> dict[str, UUID]:
    return {"org_id": org_service.accept_invite(db, ctx, me.user, body.token).id}


# --- projects: the only part that API keys can use -------------------------------


@router.get("/orgs/{org_id}/projects", response_model=list[ProjectOut])
def list_projects(access: CanReadProjects, db: Db) -> Any:
    return org_service.projects(db, access.org.id)


@router.post("/orgs/{org_id}/projects", status_code=201, response_model=ProjectOut)
def create_project(body: NameIn, access: CanWriteProjects, db: Db) -> Any:
    return org_service.create_project(db, access, body.name)


@router.patch("/orgs/{org_id}/projects/{project_id}", response_model=ProjectOut)
def rename_project(project_id: UUID, body: NameIn, access: CanWriteProjects, db: Db) -> Any:
    return org_service.rename_project(db, access, project_id, body.name)


@router.delete("/orgs/{org_id}/projects/{project_id}", status_code=204)
def delete_project(project_id: UUID, access: CanWriteProjects, db: Db) -> None:
    org_service.delete_project(db, access, project_id)


# --- API keys --------------------------------------------------------------------


@router.get("/orgs/{org_id}/api-keys", response_model=list[ApiKeyOut], dependencies=[PeopleOnly])
def list_api_keys(access: CanRead, db: Db) -> Any:
    return org_service.api_keys(db, access)


@router.post("/orgs/{org_id}/api-keys", status_code=201, dependencies=[RecentLogin])
def create_api_key(body: ApiKeyIn, access: CanRead, db: Db, ctx: Ctx) -> NewApiKeyOut:
    key, secret = org_service.create_api_key(
        db, ctx, access, body.name, sorted(set(body.scopes)), body.days
    )
    return NewApiKeyOut(**ApiKeyOut.model_validate(key).model_dump(), secret=secret)


@router.delete("/orgs/{org_id}/api-keys/{key_id}", status_code=204, dependencies=[PeopleOnly])
def revoke_api_key(key_id: UUID, access: CanRead, db: Db, ctx: Ctx) -> None:
    org_service.revoke_api_key(db, ctx, access, key_id)


@router.get("/whoami", tags=["api keys"])
def whoami(caller: Caller) -> dict[str, Any]:
    key = caller.api_key
    return {
        "email": caller.user.email,
        "via": "api_key" if key else "session",
        "org_id": key.org_id if key else None,
        "scopes": key.scopes if key else None,
    }
