from datetime import datetime
from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, Field, StringConstraints, field_validator

from app.core.permissions import Permission
from app.models import RolePermission
from app.schemas.common import Out


class UserRow(BaseModel):
    id: UUID
    email: str
    name: str
    is_active: bool
    totp_enabled: bool
    created_at: datetime
    roles: list[str]


class UserPage(BaseModel):
    total: int
    items: list[UserRow]


class ActiveIn(BaseModel):
    active: bool


class RoleIdsIn(BaseModel):
    role_ids: set[UUID]


class RoleIn(BaseModel):
    name: Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9-]{1,39}$")]
    description: Annotated[str, Field(max_length=200)] = ""
    permissions: set[Permission]


class RoleOut(Out):
    id: UUID
    name: str
    description: str
    is_system: bool
    permissions: list[str]

    @field_validator("permissions", mode="before")
    @classmethod
    def names(cls, value: list[RolePermission]) -> list[str]:
        return sorted(p.permission for p in value)
