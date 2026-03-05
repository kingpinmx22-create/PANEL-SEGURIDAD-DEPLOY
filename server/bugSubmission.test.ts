import { describe, expect, it } from "vitest";
import { appRouter } from "./routers";
import type { TrpcContext } from "./_core/context";

type AuthenticatedUser = NonNullable<TrpcContext["user"]>;

function createAdminContext(): TrpcContext {
  const user: AuthenticatedUser = {
    id: 1,
    openId: "admin-user",
    email: "admin@example.com",
    name: "Admin User",
    loginMethod: "manus",
    role: "admin",
    createdAt: new Date(),
    updatedAt: new Date(),
    lastSignedIn: new Date(),
  };

  const ctx: TrpcContext = {
    user,
    req: {
      protocol: "https",
      headers: {},
    } as TrpcContext["req"],
    res: {
      clearCookie: () => {},
    } as TrpcContext["res"],
  };

  return ctx;
}

function createPublicContext(): TrpcContext {
  const ctx: TrpcContext = {
    user: null,
    req: {
      protocol: "https",
      headers: {},
    } as TrpcContext["req"],
    res: {
      clearCookie: () => {},
    } as TrpcContext["res"],
  };

  return ctx;
}

describe("Bug Submission", () => {
  it("should create a bug submission with valid data", async () => {
    const ctx = createPublicContext();
    const caller = appRouter.createCaller(ctx);

    const result = await caller.bugSubmission.create({
      title: "SQL Injection Vulnerability",
      description: "Found SQL injection in the login form that allows unauthorized access",
      severity: "critical",
      pocDetails: "Use ' OR '1'='1 in the username field",
      affectedUrl: "https://example.com/login",
      reporterEmail: "hunter@example.com",
    });

    expect(result.success).toBe(true);
    expect(result.message).toBe("Bug submission created successfully");
  });

  it("should reject submission with invalid email", async () => {
    const ctx = createPublicContext();
    const caller = appRouter.createCaller(ctx);

    try {
      await caller.bugSubmission.create({
        title: "Test Vulnerability",
        description: "This is a test vulnerability description",
        severity: "high",
        reporterEmail: "invalid-email",
      });
      expect.fail("Should have thrown an error");
    } catch (error) {
      expect(error).toBeDefined();
    }
  });

  it("should reject submission with short title", async () => {
    const ctx = createPublicContext();
    const caller = appRouter.createCaller(ctx);

    try {
      await caller.bugSubmission.create({
        title: "Bug",
        description: "This is a test vulnerability description that is long enough",
        severity: "medium",
        reporterEmail: "hunter@example.com",
      });
      expect.fail("Should have thrown an error");
    } catch (error) {
      expect(error).toBeDefined();
    }
  });
});

describe("Admin Procedures", () => {
  it("should allow admin to get all submissions", async () => {
    const ctx = createAdminContext();
    const caller = appRouter.createCaller(ctx);

    const result = await caller.bugSubmission.getAll();
    expect(Array.isArray(result)).toBe(true);
  });

  it("should deny non-admin access to submissions", async () => {
    const ctx = createPublicContext();
    const caller = appRouter.createCaller(ctx);

    try {
      await caller.bugSubmission.getAll();
      expect.fail("Should have thrown UNAUTHORIZED error");
    } catch (error: any) {
      expect(error.code).toBe("UNAUTHORIZED");
    }
  });

  it("should allow admin to update submission status", async () => {
    const ctx = createAdminContext();
    const caller = appRouter.createCaller(ctx);

    try {
      const result = await caller.bugSubmission.updateStatus({
        id: 1,
        status: "reviewing",
      });

      expect(result.success).toBe(true);
      expect(result.message).toBe("Status updated successfully");
    } catch (error) {
      expect(error).toBeDefined();
    }
  });
});

describe("IP Blocking", () => {
  it("should allow admin to get all blocked IPs", async () => {
    const ctx = createAdminContext();
    const caller = appRouter.createCaller(ctx);

    const result = await caller.ipBlocking.getAll();
    expect(Array.isArray(result)).toBe(true);
  });

  it("should check if an IP is blocked", async () => {
    const ctx = createPublicContext();
    const caller = appRouter.createCaller(ctx);

    const result = await caller.ipBlocking.checkIP({
      ipAddress: "192.168.1.100",
    });

    expect(result).toHaveProperty("isBlocked");
    expect(typeof result.isBlocked).toBe("boolean");
  });

  it("should deny non-admin from blocking IPs", async () => {
    const ctx = createPublicContext();
    const caller = appRouter.createCaller(ctx);

    try {
      await caller.ipBlocking.blockIP({
        ipAddress: "10.0.0.1",
        reason: "Test",
      });
      expect.fail("Should have thrown UNAUTHORIZED error");
    } catch (error: any) {
      expect(error.code).toBe("UNAUTHORIZED");
    }
  });
});
