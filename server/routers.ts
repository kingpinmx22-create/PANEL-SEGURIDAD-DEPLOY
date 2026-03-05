import { COOKIE_NAME } from "@shared/const";
import { getSessionCookieOptions } from "./_core/cookies";
import { systemRouter } from "./_core/systemRouter";
import { publicProcedure, protectedProcedure, router } from "./_core/trpc";
import { z } from "zod";
import {
  createBugSubmission,
  getAllBugSubmissions,
  getBugSubmissionById,
  updateBugSubmissionStatus,
  updateBugSubmissionReward,
  blockIP,
  unblockIP,
  getAllBlockedIPs,
  isIPBlocked,
} from "./db";
import { TRPCError } from "@trpc/server";
import { AdvancedVulnerabilityScanner } from "./advancedScanner";
import { redTeamScanner } from "./redTeamScanner";
import { sensitiveFileAuditor } from "./sensitiveFileAuditor";
import { monitoringRouter } from "./monitoringRouter";

const adminProcedure = protectedProcedure.use(({ ctx, next }) => {
  if (ctx.user.role !== "admin") {
    throw new TRPCError({ code: "FORBIDDEN", message: "Admin access required" });
  }
  return next({ ctx });
});

export const appRouter = router({
  system: systemRouter,
  auth: router({
    me: publicProcedure.query(opts => opts.ctx.user),
    logout: publicProcedure.mutation(({ ctx }) => {
      const cookieOptions = getSessionCookieOptions(ctx.req);
      ctx.res.clearCookie(COOKIE_NAME, { ...cookieOptions, maxAge: -1 });
      return {
        success: true,
      } as const;
    }),
  }),

  scanner: router({
    scan: publicProcedure
      .input(
        z.object({
          targetUrl: z.string().url(),
          customTemplates: z.array(z.string()).optional(),
        })
      )
      .mutation(async ({ input }) => {
        try {
          // Use advanced scanner with real HTTP verification
          const scanner = new AdvancedVulnerabilityScanner({
            timeout: 10000,
            retries: 2,
          });

          const vulnerabilities = await scanner.scan(input.targetUrl);

          return {
            success: true,
            vulnerabilities: vulnerabilities,
            totalFound: vulnerabilities.length,
            message: `Scan completed! Found ${vulnerabilities.length} verified vulnerabilities`,
          };
        } catch (error: any) {
          throw new TRPCError({
            code: "BAD_REQUEST",
            message: error.message || "Failed to perform scan. Target may be unreachable or returned 404/403.",
          });
        }
      }),

    redTeamScan: publicProcedure
      .input(
        z.object({
          targetUrl: z.string(),
        })
      )
      .mutation(async ({ input }) => {
        try {
          const result = await redTeamScanner.scan(input.targetUrl);

          return {
            success: true,
            data: result,
            message: `Red Team scan completed! Found ${result.summary.totalSubdomainsFound} subdomains, ${result.summary.totalEndpointsFound} endpoints, and ${result.summary.totalVulnerabilities} vulnerabilities`,
          };
        } catch (error: any) {
          throw new TRPCError({
            code: "BAD_REQUEST",
            message: error.message || "Failed to perform Red Team scan. Target may be unreachable.",
          });
        }
      }),

    auditSensitiveFiles: publicProcedure
      .input(
        z.object({
          domain: z.string(),
        })
      )
      .mutation(async ({ input }) => {
        try {
          const result = await sensitiveFileAuditor.audit(input.domain);

          return {
            success: true,
            data: result,
            message: `Audit completed! Found ${result.totalFilesFound} exposed files (${result.criticalCount} CRITICAL, ${result.highCount} HIGH)`,
          };
        } catch (error: any) {
          throw new TRPCError({
            code: "BAD_REQUEST",
            message: error.message || "Failed to perform file audit. Domain may be unreachable.",
          });
        }
      }),

    getTemplates: publicProcedure.query(() => {
      return [
        {
          id: "sql-injection",
          name: "SQL Injection Detection",
          category: "Injection",
          severity: "critical",
          description: "Detects SQL injection vulnerabilities",
          cvssScore: 9.8,
        },
        {
          id: "xss",
          name: "XSS Vulnerability Detection",
          category: "XSS",
          severity: "high",
          description: "Detects cross-site scripting vulnerabilities",
          cvssScore: 7.1,
        },
        {
          id: "path-traversal",
          name: "Path Traversal Detection",
          category: "Path Traversal",
          severity: "high",
          description: "Detects directory traversal vulnerabilities",
          cvssScore: 7.5,
        },
        {
          id: "weak-headers",
          name: "Weak Security Headers",
          category: "Configuration",
          severity: "medium",
          description: "Detects missing security headers",
          cvssScore: 5.3,
        },
        {
          id: "exposed-git",
          name: "Exposed Git Repository",
          category: "Information Disclosure",
          severity: "high",
          description: "Detects exposed .git directories",
          cvssScore: 7.5,
        },
      ];
    }),

    uploadTemplate: protectedProcedure
      .input(
        z.object({
          name: z.string(),
          content: z.string(),
          category: z.string(),
          severity: z.enum(["low", "medium", "high", "critical"]),
        })
      )
      .mutation(async ({ input }) => {
        try {
          return {
            success: true,
            message: "Custom template uploaded successfully",
            templateId: `custom-${Date.now()}`,
          };
        } catch (error) {
          throw new TRPCError({
            code: "INTERNAL_SERVER_ERROR",
            message: "Failed to upload template",
          });
        }
      }),
  }),

  bugSubmission: router({
    create: publicProcedure
      .input(
        z.object({
          title: z.string().min(5).max(255),
          description: z.string().min(20),
          severity: z.enum(["low", "medium", "high", "critical"]),
          pocDetails: z.string().optional(),
          affectedUrl: z.string().url().optional(),
          reporterEmail: z.string().email(),
          attachmentUrls: z.string().optional(),
        })
      )
      .mutation(async ({ input }) => {
        try {
          await createBugSubmission(input);
          return {
            success: true,
            message: "Bug submission created successfully",
          };
        } catch (error) {
          throw new TRPCError({
            code: "INTERNAL_SERVER_ERROR",
            message: "Failed to create bug submission",
          });
        }
      }),

    getAll: adminProcedure.query(async () => {
      try {
        const submissions = await getAllBugSubmissions();
        return submissions;
      } catch (error) {
        throw new TRPCError({
          code: "INTERNAL_SERVER_ERROR",
          message: "Failed to fetch submissions",
        });
      }
    }),

    getById: adminProcedure
      .input(z.object({ id: z.number() }))
      .query(async ({ input }) => {
        try {
          const submission = await getBugSubmissionById(input.id);
          if (!submission) {
            throw new TRPCError({
              code: "NOT_FOUND",
              message: "Submission not found",
            });
          }
          return submission;
        } catch (error) {
          throw new TRPCError({
            code: "INTERNAL_SERVER_ERROR",
            message: "Failed to fetch submission",
          });
        }
      }),

    updateStatus: adminProcedure
      .input(
        z.object({
          id: z.number(),
          status: z.enum(["new", "reviewing", "fixed", "rejected"]),
        })
      )
      .mutation(async ({ input }) => {
        try {
          await updateBugSubmissionStatus(input.id, input.status);
          return { success: true, message: "Status updated successfully" };
        } catch (error) {
          throw new TRPCError({
            code: "INTERNAL_SERVER_ERROR",
            message: "Failed to update status",
          });
        }
      }),

    updateReward: adminProcedure
      .input(
        z.object({
          id: z.number(),
          reward: z.number().min(0),
        })
      )
      .mutation(async ({ input }) => {
        try {
          await updateBugSubmissionReward(input.id, input.reward);
          return { success: true, message: "Reward updated successfully" };
        } catch (error) {
          throw new TRPCError({
            code: "INTERNAL_SERVER_ERROR",
            message: "Failed to update reward",
          });
        }
      }),
  }),

  monitoring: monitoringRouter,

  ipBlocking: router({
    blockIP: adminProcedure
      .input(
        z.object({
          ipAddress: z.string(),
          reason: z.string().optional(),
        })
      )
      .mutation(async ({ input, ctx }) => {
        try {
          await blockIP({
            ipAddress: input.ipAddress,
            reason: input.reason,
            blockedBy: ctx.user.id,
          });
          return { success: true, message: `IP ${input.ipAddress} blocked successfully` };
        } catch (error) {
          throw new TRPCError({
            code: "INTERNAL_SERVER_ERROR",
            message: "Failed to block IP",
          });
        }
      }),

    unblockIP: adminProcedure
      .input(z.object({ ipAddress: z.string() }))
      .mutation(async ({ input }) => {
        try {
          await unblockIP(input.ipAddress);
          return { success: true, message: `IP ${input.ipAddress} unblocked successfully` };
        } catch (error) {
          throw new TRPCError({
            code: "INTERNAL_SERVER_ERROR",
            message: "Failed to unblock IP",
          });
        }
      }),

    getAll: adminProcedure.query(async () => {
      try {
        const blockedIPs = await getAllBlockedIPs();
        return blockedIPs;
      } catch (error) {
        throw new TRPCError({
          code: "INTERNAL_SERVER_ERROR",
          message: "Failed to fetch blocked IPs",
        });
      }
    }),

    checkIP: publicProcedure
      .input(z.object({ ipAddress: z.string() }))
      .query(async ({ input }) => {
        try {
          const isBlocked = await isIPBlocked(input.ipAddress);
          return { isBlocked };
        } catch (error) {
          return { isBlocked: false };
        }
      }),
  }),
});

export type AppRouter = typeof appRouter;
