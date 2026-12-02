"use strict";

const {
  PERMISSIONS,
  isValidWorkspace,
  isValidMembership,
  canMembershipPerform
} = require("./workspace-auth");

function sameId(first, second) {
  return Boolean(
    first &&
    second &&
    typeof first.toString === "function" &&
    typeof second.toString === "function" &&
    first.toString() === second.toString()
  );
}

/**
 * Resolve an active landlord workspace and verify active membership
 * and permission to view properties.
 */
async function resolveLandlordWorkspace(db, landlord) {
  if (!db || !landlord?._id || !landlord?.defaultWorkspaceId) {
    return null;
  }

  const workspace = await db.collection("workspaces").findOne({
    _id: landlord.defaultWorkspaceId,
    status: "active"
  });

  if (!isValidWorkspace(workspace)) {
    return null;
  }

  const membership = await db.collection("workspace_memberships").findOne({
    workspaceId: landlord.defaultWorkspaceId,
    userId: landlord._id,
    status: "active"
  });

  if (
    !isValidMembership(membership) ||
    !sameId(membership.workspaceId, workspace._id) ||
    !sameId(membership.userId, landlord._id) ||
    !canMembershipPerform(
      membership,
      PERMISSIONS.PROPERTY_VIEW
    )
  ) {
    return null;
  }

  return {
    workspaceId: workspace._id.toString(),
    role: membership.role
  };
}
function getLandlordPropertyFilter(
  workspaceAuthEnabled,
  workspaceId,
  landlordId
) {
  if (workspaceAuthEnabled) {
    if (!workspaceId) {
      throw new Error(
        "Workspace ID is required when workspace authorization is enabled"
      );
    }

    return { workspaceId };
  }

  if (!landlordId) {
    throw new Error(
      "Landlord ID is required when workspace authorization is disabled"
    );
  }

  return { landlordId };
}
module.exports = {
  resolveLandlordWorkspace,
  getLandlordPropertyFilter
};
