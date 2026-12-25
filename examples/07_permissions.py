"""Roles, ownership and API key scopes combined in one check."""

ROLES = {
    "viewer": {"projects:read"},
    "member": {"projects:read", "projects:write"},
    "admin": {"projects:read", "projects:write", "projects:write_any"},
}


def can_edit(person: str, role: str, project: dict, scopes: set[str] | None = None) -> bool:
    permissions = set(ROLES[role])
    if scopes is not None:
        permissions &= scopes  # an API key can only make the set smaller
    if "projects:write_any" in permissions:
        return True
    return "projects:write" in permissions and project["created_by"] == person


project = {"name": "Website", "created_by": "ann"}
print("ann, member, own project:  ", can_edit("ann", "member", project))
print("bob, member, not his:      ", can_edit("bob", "member", project))
print("cat, admin:                ", can_edit("cat", "admin", project))
print("ann, viewer now:           ", can_edit("ann", "viewer", project))
print("cat, admin, read-only key: ", can_edit("cat", "admin", project, {"projects:read"}))
