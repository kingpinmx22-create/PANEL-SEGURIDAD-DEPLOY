import { publicProcedure, protectedProcedure, router } from "./_core/trpc";
import { z } from "zod";
import { TRPCError } from "@trpc/server";
import { domainMonitor } from "./domainMonitor";
import {
  getMonitoringByDomain,
  getAllMonitoredDomains,
  getDetectedZipFiles,
  getExtractedFiles,
  getSensitiveFiles,
  getSecurityAlerts,
  getUnresolvedAlerts,
  resolveAlert,
  getMonitoringReports,
  getDashboardStats,
} from "./db";

const adminProcedure = protectedProcedure.use(({ ctx, next }) => {
  if (ctx.user.role !== "admin") {
    throw new TRPCError({ code: "FORBIDDEN", message: "Admin access required" });
  }
  return next({ ctx });
});

export const monitoringRouter = router({
  /**
   * Start monitoring a domain
   */
  startMonitoring: adminProcedure
    .input(
      z.object({
        domain: z.string().min(3),
        intervalSeconds: z.number().min(60).max(86400).optional().default(300),
      })
    )
    .mutation(async ({ input }) => {
      try {
        await domainMonitor.startMonitoring(input.domain, input.intervalSeconds);
        return {
          success: true,
          message: `Started monitoring ${input.domain} every ${input.intervalSeconds} seconds`,
        };
      } catch (error: any) {
        throw new TRPCError({
          code: "INTERNAL_SERVER_ERROR",
          message: error.message || "Failed to start monitoring",
        });
      }
    }),

  /**
   * Stop monitoring a domain
   */
  stopMonitoring: adminProcedure
    .input(z.object({ domain: z.string() }))
    .mutation(async ({ input }) => {
      try {
        await domainMonitor.stopMonitoring(input.domain);
        return {
          success: true,
          message: `Stopped monitoring ${input.domain}`,
        };
      } catch (error: any) {
        throw new TRPCError({
          code: "INTERNAL_SERVER_ERROR",
          message: error.message || "Failed to stop monitoring",
        });
      }
    }),

  /**
   * Get monitoring status for a domain
   */
  getMonitoringStatus: publicProcedure
    .input(z.object({ domain: z.string() }))
    .query(async ({ input }) => {
      try {
        const status = await domainMonitor.getMonitoringStatus(input.domain);
        return status;
      } catch (error: any) {
        throw new TRPCError({
          code: "INTERNAL_SERVER_ERROR",
          message: error.message || "Failed to get monitoring status",
        });
      }
    }),

  /**
   * Get all monitored domains
   */
  getAllMonitoredDomains: adminProcedure.query(async () => {
    try {
      const domains = await getAllMonitoredDomains();
      return domains;
    } catch (error: any) {
      throw new TRPCError({
        code: "INTERNAL_SERVER_ERROR",
        message: error.message || "Failed to get monitored domains",
      });
    }
  }),

  /**
   * Get detected ZIP files for a domain
   */
  getDetectedZips: publicProcedure
    .input(
      z.object({
        domain: z.string(),
        limit: z.number().min(1).max(1000).optional().default(50),
      })
    )
    .query(async ({ input }) => {
      try {
        const zips = await getDetectedZipFiles(input.domain, input.limit);
        return zips;
      } catch (error: any) {
        throw new TRPCError({
          code: "INTERNAL_SERVER_ERROR",
          message: error.message || "Failed to get detected ZIPs",
        });
      }
    }),

  /**
   * Get extracted files from a ZIP
   */
  getExtractedFilesFromZip: publicProcedure
    .input(z.object({ zipFileId: z.number() }))
    .query(async ({ input }) => {
      try {
        const files = await getExtractedFiles(input.zipFileId);
        return files;
      } catch (error: any) {
        throw new TRPCError({
          code: "INTERNAL_SERVER_ERROR",
          message: error.message || "Failed to get extracted files",
        });
      }
    }),

  /**
   * Get sensitive files found in a domain
   */
  getSensitiveFiles: publicProcedure
    .input(
      z.object({
        domain: z.string(),
        limit: z.number().min(1).max(1000).optional().default(100),
      })
    )
    .query(async ({ input }) => {
      try {
        const files = await getSensitiveFiles(input.domain, input.limit);
        return files;
      } catch (error: any) {
        throw new TRPCError({
          code: "INTERNAL_SERVER_ERROR",
          message: error.message || "Failed to get sensitive files",
        });
      }
    }),

  /**
   * Get security alerts for a domain
   */
  getSecurityAlerts: publicProcedure
    .input(
      z.object({
        domain: z.string(),
        limit: z.number().min(1).max(1000).optional().default(100),
      })
    )
    .query(async ({ input }) => {
      try {
        const alerts = await getSecurityAlerts(input.domain, input.limit);
        return alerts;
      } catch (error: any) {
        throw new TRPCError({
          code: "INTERNAL_SERVER_ERROR",
          message: error.message || "Failed to get security alerts",
        });
      }
    }),

  /**
   * Get unresolved alerts
   */
  getUnresolvedAlerts: publicProcedure
    .input(z.object({ domain: z.string() }))
    .query(async ({ input }) => {
      try {
        const alerts = await getUnresolvedAlerts(input.domain);
        return alerts;
      } catch (error: any) {
        throw new TRPCError({
          code: "INTERNAL_SERVER_ERROR",
          message: error.message || "Failed to get unresolved alerts",
        });
      }
    }),

  /**
   * Resolve a security alert
   */
  resolveAlert: adminProcedure
    .input(z.object({ alertId: z.number() }))
    .mutation(async ({ input }) => {
      try {
        await resolveAlert(input.alertId);
        return {
          success: true,
          message: "Alert resolved",
        };
      } catch (error: any) {
        throw new TRPCError({
          code: "INTERNAL_SERVER_ERROR",
          message: error.message || "Failed to resolve alert",
        });
      }
    }),

  /**
   * Get monitoring reports
   */
  getMonitoringReports: publicProcedure
    .input(
      z.object({
        domain: z.string(),
        limit: z.number().min(1).max(1000).optional().default(30),
      })
    )
    .query(async ({ input }) => {
      try {
        const reports = await getMonitoringReports(input.domain, input.limit);
        return reports;
      } catch (error: any) {
        throw new TRPCError({
          code: "INTERNAL_SERVER_ERROR",
          message: error.message || "Failed to get monitoring reports",
        });
      }
    }),

  /**
   * Get dashboard statistics
   */
  getDashboardStats: publicProcedure
    .input(z.object({ domain: z.string() }))
    .query(async ({ input }) => {
      try {
        const stats = await getDashboardStats(input.domain);
        return stats;
      } catch (error: any) {
        throw new TRPCError({
          code: "INTERNAL_SERVER_ERROR",
          message: error.message || "Failed to get dashboard stats",
        });
      }
    }),

  /**
   * Generate monitoring report
   */
  generateReport: adminProcedure
    .input(
      z.object({
        domain: z.string(),
        periodDays: z.number().min(1).max(365).optional().default(7),
      })
    )
    .mutation(async ({ input }) => {
      try {
        await domainMonitor.generateReport(input.domain, input.periodDays);
        return {
          success: true,
          message: `Generated report for ${input.domain} (last ${input.periodDays} days)`,
        };
      } catch (error: any) {
        throw new TRPCError({
          code: "INTERNAL_SERVER_ERROR",
          message: error.message || "Failed to generate report",
        });
      }
    }),
});
