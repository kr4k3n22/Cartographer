"""What each workspace role may do. Checked on the server for every request."""

import enum

from cartographer.core.models import WorkspaceRole


class Permission(enum.StrEnum):
    READ = "read"
    EDIT = "edit"  # assets, relationships, segments, maps, investigations, imports
    MANAGE = "manage"  # workspace settings and membership


ROLE_PERMISSIONS: dict[WorkspaceRole, frozenset[Permission]] = {
    WorkspaceRole.WORKSPACE_ADMIN: frozenset(Permission),
    WorkspaceRole.LEAD_ANALYST: frozenset({Permission.READ, Permission.EDIT}),
    WorkspaceRole.ANALYST: frozenset({Permission.READ, Permission.EDIT}),
    WorkspaceRole.REVIEWER: frozenset({Permission.READ}),
}


def allows(role: WorkspaceRole, permission: Permission) -> bool:
    return permission in ROLE_PERMISSIONS[role]
