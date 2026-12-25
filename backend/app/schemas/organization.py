from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, Field

from app.core.permissions import OrgRole
from app.schemas.common import Email, Name, Out


class NameIn(BaseModel):
    name: Name


class OrgIn(BaseModel):
    name: Name
    require_mfa: bool


class OrgOut(BaseModel):
    id: UUID
    name: str
    require_mfa: bool
    role: OrgRole


class OrgDetailOut(OrgOut):
    permissions: list[str]


class MemberOut(BaseModel):
    user_id: UUID
    name: str
    email: str
    role: OrgRole


class RoleIn(BaseModel):
    role: OrgRole


class InviteIn(BaseModel):
    email: Email
    role: OrgRole = OrgRole.MEMBER


class InviteOut(Out):
    id: UUID
    email: str
    role: OrgRole
    expires_at: datetime


class InvitePreviewOut(BaseModel):
    organization: str
    role: OrgRole


class ProjectOut(Out):
    id: UUID
    name: str
    created_by: UUID | None
    created_at: datetime


class ApiKeyIn(BaseModel):
    name: Name
    scopes: Annotated[list[Literal["projects:read", "projects:write"]], Field(min_length=1)]
    days: Annotated[int, Field(ge=1, le=365)] = 90


class ApiKeyOut(Out):
    id: UUID
    name: str
    prefix: str
    scopes: list[str]
    created_at: datetime
    expires_at: datetime
    last_used_at: datetime | None


class NewApiKeyOut(ApiKeyOut):
    secret: str  # shown once, never stored
