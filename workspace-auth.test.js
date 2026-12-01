
"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");

const {
  WORKSPACE_TYPES,
  WORKSPACE_ROLES,
  PERMISSIONS,
  isValidWorkspace,
  isValidMembership,
  hasPermission,
  getRolePermissions,
  canMembershipPerform
} = require("./workspace-auth");

test("accepts a valid active workspace", () => {
  assert.equal(
    isValidWorkspace({
      name: "HALWEK Property Solutions",
      type: WORKSPACE_TYPES.AGENCY,
      ownerUserId: "user-1",
      status: "active"
    }),
    true
  );
});

test("rejects an inactive or invalid workspace", () => {
  assert.equal(
    isValidWorkspace({
      name: "HALWEK",
      type: WORKSPACE_TYPES.AGENCY,
      ownerUserId: "user-1",
      status: "suspended"
    }),
    false
  );

  assert.equal(
    isValidWorkspace({
      name: " ",
      type: "unknown",
      ownerUserId: "",
      status: "active"
    }),
    false
  );
});

test("accepts a valid active membership", () => {
  assert.equal(
    isValidMembership({
      workspaceId: "workspace-1",
      userId: "user-1",
      role: WORKSPACE_ROLES.MANAGER,
      status: "active"
    }),
    true
  );
});

test("rejects invalid membership details", () => {
  assert.equal(
    isValidMembership({
      workspaceId: "workspace-1",
      userId: "user-1",
      role: "superuser",
      status: "active"
    }),
    false
  );

  assert.equal(
    isValidMembership({
      workspaceId: "workspace-1",
      userId: "user-1",
      role: WORKSPACE_ROLES.STAFF,
      status: "inactive"
    }),
    false
  );
});

test("owner has all defined permissions", () => {
  for (const permission of Object.values(PERMISSIONS)) {
    assert.equal(
      hasPermission(WORKSPACE_ROLES.OWNER, permission),
      true
    );
  }
});

test("staff can view properties but cannot manage them", () => {
  assert.equal(
    hasPermission(WORKSPACE_ROLES.STAFF, PERMISSIONS.PROPERTY_VIEW),
    true
  );

  assert.equal(
    hasPermission(WORKSPACE_ROLES.STAFF, PERMISSIONS.PROPERTY_MANAGE),
    false
  );
});

test("unknown roles return no permissions", () => {
  assert.equal(hasPermission("unknown", PERMISSIONS.PROPERTY_VIEW), false);
  assert.deepEqual(getRolePermissions("unknown"), []);
});
test("prototype property names are treated as unknown roles", () => {
  for (const role of ["constructor", "toString", "__proto__"]) {
    assert.equal(
      hasPermission(role, PERMISSIONS.PROPERTY_VIEW),
      false
    );

    assert.deepEqual(
      getRolePermissions(role),
      []
    );
  }
});

test("getRolePermissions returns a separate array", () => {
  const permissions = getRolePermissions(WORKSPACE_ROLES.STAFF);
  permissions.push("unexpected:permission");

  assert.equal(
    hasPermission(WORKSPACE_ROLES.STAFF, "unexpected:permission"),
    false
  );
});

test("membership permission check requires active valid membership", () => {
  const membership = {
    workspaceId: "workspace-1",
    userId: "user-1",
    role: WORKSPACE_ROLES.MANAGER,
    status: "active"
  };

  assert.equal(
    canMembershipPerform(membership, PERMISSIONS.PROPERTY_MANAGE),
    true
  );

  assert.equal(
    canMembershipPerform(membership, PERMISSIONS.BILLING_MANAGE),
    false
  );

  assert.equal(
    canMembershipPerform(
      { ...membership, status: "suspended" },
      PERMISSIONS.PROPERTY_VIEW
    ),
    false
  );
});
