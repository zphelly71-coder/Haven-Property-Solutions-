"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");

const {
  resolveLandlordWorkspace,
  getLandlordPropertyFilter
} = require("./workspace-login");
function createDb(workspace, membership) {
  return {
    collection(name) {
      return {
        async findOne() {
          return name === "workspaces"
            ? workspace
            : membership;
        }
      };
    }
  };
}

function validWorkspace() {
  return {
    _id: "workspace-1",
    name: "Test Landlord Workspace",
    type: "landlord",
    ownerUserId: "landlord-1",
    status: "active"
  };
}

function validMembership() {
  return {
    _id: "membership-1",
    workspaceId: "workspace-1",
    userId: "landlord-1",
    role: "owner",
    status: "active"
  };
}

const landlord = {
  _id: "landlord-1",
  defaultWorkspaceId: "workspace-1"
};

test("resolves an active landlord workspace and owner membership", async () => {
  const result = await resolveLandlordWorkspace(
    createDb(validWorkspace(), validMembership()),
    landlord
  );

  assert.deepEqual(result, {
    workspaceId: "workspace-1",
    role: "owner"
  });
});

test("rejects landlord without a default workspace", async () => {
  const result = await resolveLandlordWorkspace(
    createDb(validWorkspace(), validMembership()),
    { _id: "landlord-1" }
  );

  assert.equal(result, null);
});

test("rejects an inactive workspace", async () => {
  const workspace = {
    ...validWorkspace(),
    status: "inactive"
  };

  const result = await resolveLandlordWorkspace(
    createDb(workspace, validMembership()),
    landlord
  );

  assert.equal(result, null);
});

test("rejects inactive membership", async () => {
  const membership = {
    ...validMembership(),
    status: "inactive"
  };

  const result = await resolveLandlordWorkspace(
    createDb(validWorkspace(), membership),
    landlord
  );

  assert.equal(result, null);
});

test("rejects membership belonging to another user", async () => {
  const membership = {
    ...validMembership(),
    userId: "another-user"
  };

  const result = await resolveLandlordWorkspace(
    createDb(validWorkspace(), membership),
    landlord
  );

  assert.equal(result, null);
});

test("rejects membership with an invalid role", async () => {
  const membership = {
    ...validMembership(),
    role: "superuser"
  };

  const result = await resolveLandlordWorkspace(
    createDb(validWorkspace(), membership),
    landlord
  );

  assert.equal(result, null);
});
test("workspace mode filters properties by workspaceId", () => {
  assert.deepEqual(
    getLandlordPropertyFilter(
      true,
      "workspace-123",
      "landlord-456"
    ),
    { workspaceId: "workspace-123" }
  );
});

test("legacy mode filters properties by landlordId", () => {
  assert.deepEqual(
    getLandlordPropertyFilter(
      false,
      "workspace-123",
      "landlord-456"
    ),
    { landlordId: "landlord-456" }
  );
});

test("workspace mode fails closed without workspaceId", () => {
  assert.throws(
    () => getLandlordPropertyFilter(true, null, "landlord-456"),
    /Workspace ID is required/
  );
});