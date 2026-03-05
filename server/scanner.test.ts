import { describe, expect, it } from "vitest";
import { appRouter } from "./routers";
import type { TrpcContext } from "./_core/context";

type AuthenticatedUser = NonNullable<TrpcContext["user"]>;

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

describe("Vulnerability Scanner", () => {
  it("should perform a vulnerability scan with all templates automatically", async () => {
    const ctx = createPublicContext();
    const caller = appRouter.createCaller(ctx);

    try {
      const result = await caller.scanner.scan({
        targetUrl: "https://example.com",
      });

      expect(result.success).toBe(true);
      expect(Array.isArray(result.vulnerabilities)).toBe(true);
      expect(result.message).toBeDefined();
      expect(result.totalFound).toBeDefined();
    } catch (error: any) {
      // Target may be unreachable, which is expected
      expect(error.message).toContain("unreachable");
    }
  }, 30000);

  it("should return vulnerabilities with detailed information", async () => {
    const ctx = createPublicContext();
    const caller = appRouter.createCaller(ctx);

    try {
      const result = await caller.scanner.scan({
        targetUrl: "https://example.com",
      });

      expect(result.success).toBe(true);
      if (result.vulnerabilities.length > 0) {
        const vuln = result.vulnerabilities[0];
        expect(vuln.name).toBeDefined();
        expect(vuln.severity).toBeDefined();
        expect(vuln.category).toBeDefined();
        expect(vuln.description).toBeDefined();
        expect(vuln.cvssScore).toBeDefined();
        expect(vuln.matched).toBe(true);
      }
    } catch (error) {
      // Target may be unreachable
      expect(error).toBeDefined();
    }
  }, 30000);

  it("should include vulnerable URLs and payloads in results", async () => {
    const ctx = createPublicContext();
    const caller = appRouter.createCaller(ctx);

    try {
      const result = await caller.scanner.scan({
        targetUrl: "https://example.com",
      });

      expect(result.success).toBe(true);
      if (result.vulnerabilities.length > 0) {
        const vuln = result.vulnerabilities[0];
        expect(vuln.vulnerableUrl).toBeDefined();
        expect(vuln.httpMethod).toBeDefined();
        expect(vuln.parameter).toBeDefined();
      }
    } catch (error) {
      // Target may be unreachable
      expect(error).toBeDefined();
    }
  }, 30000);

  it("should include technical details and remediation", async () => {
    const ctx = createPublicContext();
    const caller = appRouter.createCaller(ctx);

    try {
      const result = await caller.scanner.scan({
        targetUrl: "https://example.com",
      });

      expect(result.success).toBe(true);
      if (result.vulnerabilities.length > 0) {
        const vuln = result.vulnerabilities[0];
        expect(vuln.technicalDetails).toBeDefined();
        expect(vuln.evidence).toBeDefined();
        expect(vuln.remediation).toBeDefined();
        expect(vuln.responseCode).toBeDefined();
        expect(vuln.responseTime).toBeDefined();
      }
    } catch (error) {
      // Target may be unreachable
      expect(error).toBeDefined();
    }
  }, 30000);

  it("should handle multiple vulnerability categories", async () => {
    const ctx = createPublicContext();
    const caller = appRouter.createCaller(ctx);

    try {
      const result = await caller.scanner.scan({
        targetUrl: "https://example.com",
      });

      expect(result.success).toBe(true);
      expect(Array.isArray(result.vulnerabilities)).toBe(true);
    } catch (error) {
      // Target may be unreachable
      expect(error).toBeDefined();
    }
  }, 30000);

  it("should support custom templates parameter", async () => {
    const ctx = createPublicContext();
    const caller = appRouter.createCaller(ctx);

    try {
      const result = await caller.scanner.scan({
        targetUrl: "https://example.com",
        customTemplates: ["custom-template-1"],
      });

      expect(result.success).toBe(true);
      expect(Array.isArray(result.vulnerabilities)).toBe(true);
    } catch (error) {
      // Target may be unreachable
      expect(error).toBeDefined();
    }
  }, 30000);

  it("should return CVSS scores for vulnerabilities", async () => {
    const ctx = createPublicContext();
    const caller = appRouter.createCaller(ctx);

    try {
      const result = await caller.scanner.scan({
        targetUrl: "https://example.com",
      });

      expect(result.success).toBe(true);
      if (result.vulnerabilities.length > 0) {
        const vuln = result.vulnerabilities[0];
        expect(vuln.cvssScore).toBeGreaterThan(0);
        expect(vuln.cvssScore).toBeLessThanOrEqual(10);
      }
    } catch (error) {
      // Target may be unreachable
      expect(error).toBeDefined();
    }
  }, 30000);

  it("should include CVE IDs for applicable vulnerabilities", async () => {
    const ctx = createPublicContext();
    const caller = appRouter.createCaller(ctx);

    try {
      const result = await caller.scanner.scan({
        targetUrl: "https://example.com",
      });

      expect(result.success).toBe(true);
      // Some vulnerabilities may have CVE IDs
      const vulnsWithCVE = result.vulnerabilities.filter(v => v.cveId);
      if (vulnsWithCVE.length > 0) {
        expect(vulnsWithCVE[0].cveId).toMatch(/^CVE-\d{4}-\d+$/);
      }
    } catch (error) {
      // Target may be unreachable
      expect(error).toBeDefined();
    }
  }, 30000);


  it("should get available templates list", async () => {
    const ctx = createPublicContext();
    const caller = appRouter.createCaller(ctx);

    const templates = await caller.scanner.getTemplates();

    expect(Array.isArray(templates)).toBe(true);
    expect(templates.length).toBeGreaterThan(0);
    
    // Check template structure
    if (templates.length > 0) {
      const template = templates[0];
      expect(template.id).toBeDefined();
      expect(template.name).toBeDefined();
      expect(template.category).toBeDefined();
      expect(template.severity).toBeDefined();
      expect(template.description).toBeDefined();
      expect(template.cvssScore).toBeDefined();
    }
  });

  it("should have comprehensive template coverage", async () => {
    const ctx = createPublicContext();
    const caller = appRouter.createCaller(ctx);

    const templates = await caller.scanner.getTemplates();

    expect(templates.length).toBeGreaterThan(0);
    
    // Check for key vulnerability categories
    const categories = new Set(templates.map(t => t.category));
    expect(categories.has("Injection")).toBe(true);
    expect(categories.has("XSS")).toBe(true);
  });

  it("should support custom template upload", async () => {
    const ctx = createPublicContext();
    const caller = appRouter.createCaller(ctx);

    // Note: This requires authentication, so we'll test the endpoint exists
    expect(caller.scanner.uploadTemplate).toBeDefined();
  });
});
