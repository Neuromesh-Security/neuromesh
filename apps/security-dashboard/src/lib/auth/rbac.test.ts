import { describe, expect, it } from "vitest";

import type { AuthenticatedPrincipal, DashboardFeature, DashboardRole } from "./rbac";
import { isAuthorizedForPath, resolveFeatureFromPath } from "./rbac";

function principal(...roles: DashboardRole[]): AuthenticatedPrincipal {
  return {
    subject: "user-1",
    email: "user@example.com",
    roles,
    issuer: "https://idp.example.com",
    authProtocol: "oidc",
    sessionId: "session-1",
    issuedAt: 0,
    expiresAt: 0,
  };
}

const ROUTES: Record<DashboardFeature, string> = {
  "zero-trust-graph": "/dashboard/zero-trust-graph",
  "threat-hunting": "/dashboard/threat-hunting",
  "k8s-compliance": "/dashboard/k8s-compliance",
};

describe("resolveFeatureFromPath", () => {
  it("maps each feature route, and paths below it, to the feature", () => {
    for (const [feature, route] of Object.entries(ROUTES)) {
      expect(resolveFeatureFromPath(route)).toBe(feature);
      expect(resolveFeatureFromPath(`${route}/details`)).toBe(feature);
    }
  });

  it("returns null outside the feature routes", () => {
    expect(resolveFeatureFromPath("/dashboard")).toBeNull();
    expect(resolveFeatureFromPath("/")).toBeNull();
  });
});

describe("isAuthorizedForPath", () => {
  const access: Record<DashboardRole, DashboardFeature[]> = {
    viewer: ["zero-trust-graph"],
    analyst: ["zero-trust-graph", "threat-hunting"],
    admin: ["zero-trust-graph", "threat-hunting", "k8s-compliance"],
  };

  it("grants each role exactly its features", () => {
    for (const [role, allowed] of Object.entries(access) as [
      DashboardRole,
      DashboardFeature[],
    ][]) {
      for (const [feature, route] of Object.entries(ROUTES) as [
        DashboardFeature,
        string,
      ][]) {
        expect(isAuthorizedForPath(principal(role), route)).toBe(
          allowed.includes(feature),
        );
      }
    }
  });

  it("restricts paths that map to no feature to admins (safe default)", () => {
    expect(isAuthorizedForPath(principal("viewer"), "/dashboard")).toBe(false);
    expect(isAuthorizedForPath(principal("analyst"), "/dashboard")).toBe(false);
    expect(isAuthorizedForPath(principal("admin"), "/dashboard")).toBe(true);
  });
});
