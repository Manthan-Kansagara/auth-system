"""Who may do what.

Two separate systems:
* Global roles live in the database. An admin can create them and choose permissions.
* Organization roles are fixed in code. A person has one role in each organization.
"""

from enum import StrEnum


class Permission(StrEnum):
    USERS_READ = "users:read"
    USERS_MANAGE = "users:manage"  # suspend, sign out, reset 2FA
    ROLES_MANAGE = "roles:manage"  # create roles and give them to people
    AUDIT_READ = "audit:read"


ALL_PERMISSIONS = {p.value for p in Permission}

SYSTEM_ROLES: dict[str, tuple[str, set[str]]] = {
    "admin": ("Full access to the admin area", ALL_PERMISSIONS),
    "support": ("Can look at users and the audit log", {"users:read", "audit:read"}),
}


class OrgRole(StrEnum):
    OWNER = "owner"
    ADMIN = "admin"
    MEMBER = "member"
    VIEWER = "viewer"


# Higher number = more power. Nobody can manage a person at or above their own level,
# except owners, who can manage everyone.
ORG_RANK = {OrgRole.VIEWER: 0, OrgRole.MEMBER: 1, OrgRole.ADMIN: 2, OrgRole.OWNER: 3}

_VIEWER = {"org:read", "members:read", "projects:read"}
_MEMBER = _VIEWER | {"projects:write"}  # own projects only, see project_service
_ADMIN = _MEMBER | {"projects:write_any", "members:manage", "org:update", "org:audit"}
_OWNER = _ADMIN | {"org:delete"}

ORG_PERMISSIONS: dict[OrgRole, set[str]] = {
    OrgRole.VIEWER: _VIEWER,
    OrgRole.MEMBER: _MEMBER,
    OrgRole.ADMIN: _ADMIN,
    OrgRole.OWNER: _OWNER,
}

# An API key can only ever get these. It can never touch accounts, members or billing-like actions.
API_KEY_SCOPES: dict[str, set[str]] = {
    "projects:read": {"org:read", "projects:read"},
    "projects:write": {"org:read", "projects:read", "projects:write", "projects:write_any"},
}
