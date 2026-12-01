
"use strict";

const WORKSPACE_TYPES = Object.freeze({
  LANDLORD: "landlord",
  AGENCY: "agency",
  HALWEK_AGENCY: "halwek_agency"
});

const WORKSPACE_ROLES = Object.freeze({
  OWNER: "owner",
  ADMIN: "admin",
  MANAGER: "manager",
  STAFF: "staff"
});

const PERMISSIONS = Object.freeze({
  WORKSPACE_VIEW: "workspace:view",
  WORKSPACE_SETTINGS: "workspace:settings",
  BILLING_MANAGE: "billing:manage",
  TEAM_MANAGE: "team:manage",
  PROPERTY_VIEW: "property:view",
  PROPERTY_MANAGE: "property:manage",
  TENANT_VIEW: "tenant:view",
  TENANT_MANAGE: "tenant:manage",
  RENT_VIEW: "rent:view",
  RENT_MANAGE: "rent:manage",
  MAINTENANCE_VIEW: "maintenance:view",
  MAINTENANCE_MANAGE: "maintenance:manage",
  LISTING_MANAGE: "listing:manage",
  ENQUIRY_MANAGE: "enquiry:manage",
  REPORT_VIEW: "report:view"
});

const ROLE_PERMISSIONS = Object.freeze({
  [WORKSPACE_ROLES.OWNER]: Object.freeze(
    Object.values(PERMISSIONS)
  ),

  [WORKSPACE_ROLES.ADMIN]: Object.freeze([
    PERMISSIONS.WORKSPACE_VIEW,
    PERMISSIONS.TEAM_MANAGE,
    PERMISSIONS.PROPERTY_VIEW,
    PERMISSIONS.PROPERTY_MANAGE,
    PERMISSIONS.TENANT_VIEW,
    PERMISSIONS.TENANT_MANAGE,
    PERMISSIONS.RENT_VIEW,
    PERMISSIONS.RENT_MANAGE,
    PERMISSIONS.MAINTENANCE_VIEW,
    PERMISSIONS.MAINTENANCE_MANAGE,
    PERMISSIONS.LISTING_MANAGE,
    PERMISSIONS.ENQUIRY_MANAGE,
    PERMISSIONS.REPORT_VIEW
  ]),

  [WORKSPACE_ROLES.MANAGER]: Object.freeze([
    PERMISSIONS.WORKSPACE_VIEW,
    PERMISSIONS.PROPERTY_VIEW,
    PERMISSIONS.PROPERTY_MANAGE,
    PERMISSIONS.TENANT_VIEW,
    PERMISSIONS.TENANT_MANAGE,
    PERMISSIONS.RENT_VIEW,
    PERMISSIONS.RENT_MANAGE,
    PERMISSIONS.MAINTENANCE_VIEW,
    PERMISSIONS.MAINTENANCE_MANAGE,
    PERMISSIONS.LISTING_MANAGE,
    PERMISSIONS.ENQUIRY_MANAGE,
    PERMISSIONS.REPORT_VIEW
  ]),

  [WORKSPACE_ROLES.STAFF]: Object.freeze([
    PERMISSIONS.WORKSPACE_VIEW,
    PERMISSIONS.PROPERTY_VIEW,
    PERMISSIONS.TENANT_VIEW,
    PERMISSIONS.RENT_VIEW,
    PERMISSIONS.MAINTENANCE_VIEW,
    PERMISSIONS.LISTING_MANAGE,
    PERMISSIONS.ENQUIRY_MANAGE
  ])
});

const ACTIVE_STATUS = "active";

function isValidWorkspace(workspace) {
  return Boolean(
    workspace &&
    typeof workspace === "object" &&
    typeof workspace.name === "string" &&
    workspace.name.trim().length > 0 &&
    Object.values(WORKSPACE_TYPES).includes(workspace.type) &&
    workspace.ownerUserId &&
    workspace.status === ACTIVE_STATUS
  );
}

function isValidMembership(membership) {
  return Boolean(
    membership &&
    typeof membership === "object" &&
    membership.workspaceId &&
    membership.userId &&
    Object.values(WORKSPACE_ROLES).includes(membership.role) &&
    membership.status === ACTIVE_STATUS
  );
}

function hasPermission(role, permission) {
  if (
    typeof role !== "string" ||
    !Object.hasOwn(ROLE_PERMISSIONS, role)
  ) {
    return false;
  }

  return ROLE_PERMISSIONS[role].includes(permission);
}

function getRolePermissions(role) {
  if (
    typeof role !== "string" ||
    !Object.hasOwn(ROLE_PERMISSIONS, role)
  ) {
    return [];
  }

  return [...ROLE_PERMISSIONS[role]];
}
function canMembershipPerform(membership, permission) {
  return Boolean(
    isValidMembership(membership) &&
    hasPermission(membership.role, permission)
  );
}

module.exports = {
  WORKSPACE_TYPES,
  WORKSPACE_ROLES,
  PERMISSIONS,
  ROLE_PERMISSIONS,
  isValidWorkspace,
  isValidMembership,
  hasPermission,
  getRolePermissions,
  canMembershipPerform
};
