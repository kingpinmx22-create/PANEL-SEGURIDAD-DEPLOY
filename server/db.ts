import { eq, desc, and } from "drizzle-orm";
import { drizzle } from "drizzle-orm/mysql2";
import { InsertUser, users, bugSubmissions, blockedIPs, BugSubmission, BlockedIP, domainMonitoring, detectedZipFiles, extractedFiles, securityAlerts, monitoringReports } from "../drizzle/schema";
import { ENV } from './_core/env';

let _db: ReturnType<typeof drizzle> | null = null;

// Lazily create the drizzle instance so local tooling can run without a DB.
export async function getDb() {
  if (!_db && process.env.DATABASE_URL) {
    try {
      _db = drizzle(process.env.DATABASE_URL);
    } catch (error) {
      console.warn("[Database] Failed to connect:", error);
      _db = null;
    }
  }
  return _db;
}

export async function upsertUser(user: InsertUser): Promise<void> {
  if (!user.openId) {
    throw new Error("User openId is required for upsert");
  }

  const db = await getDb();
  if (!db) {
    console.warn("[Database] Cannot upsert user: database not available");
    return;
  }

  try {
    const values: InsertUser = {
      openId: user.openId,
    };
    const updateSet: Record<string, unknown> = {};

    const textFields = ["name", "email", "loginMethod"] as const;
    type TextField = (typeof textFields)[number];

    const assignNullable = (field: TextField) => {
      const value = user[field];
      if (value === undefined) return;
      const normalized = value ?? null;
      values[field] = normalized;
      updateSet[field] = normalized;
    };

    textFields.forEach(assignNullable);

    if (user.lastSignedIn !== undefined) {
      values.lastSignedIn = user.lastSignedIn;
      updateSet.lastSignedIn = user.lastSignedIn;
    }
    if (user.role !== undefined) {
      values.role = user.role;
      updateSet.role = user.role;
    } else if (user.openId === ENV.ownerOpenId) {
      values.role = 'admin';
      updateSet.role = 'admin';
    }

    if (!values.lastSignedIn) {
      values.lastSignedIn = new Date();
    }

    if (Object.keys(updateSet).length === 0) {
      updateSet.lastSignedIn = new Date();
    }

    await db.insert(users).values(values).onDuplicateKeyUpdate({
      set: updateSet,
    });
  } catch (error) {
    console.error("[Database] Failed to upsert user:", error);
    throw error;
  }
}

export async function getUserByOpenId(openId: string) {
  const db = await getDb();
  if (!db) {
    console.warn("[Database] Cannot get user: database not available");
    return undefined;
  }

  const result = await db.select().from(users).where(eq(users.openId, openId)).limit(1);

  return result.length > 0 ? result[0] : undefined;
}

// Bug Submission Queries

export async function createBugSubmission(data: {
  title: string;
  description: string;
  severity: "low" | "medium" | "high" | "critical";
  pocDetails?: string;
  affectedUrl?: string;
  reporterEmail: string;
  attachmentUrls?: string;
}) {
  const db = await getDb();
  if (!db) throw new Error("Database not available");

  const result = await db.insert(bugSubmissions).values({
    title: data.title,
    description: data.description,
    severity: data.severity,
    pocDetails: data.pocDetails,
    affectedUrl: data.affectedUrl,
    reporterEmail: data.reporterEmail,
    attachmentUrls: data.attachmentUrls,
  });

  return result;
}

export async function getAllBugSubmissions() {
  const db = await getDb();
  if (!db) throw new Error("Database not available");

  return await db.select().from(bugSubmissions).orderBy(desc(bugSubmissions.createdAt));
}

export async function getBugSubmissionById(id: number) {
  const db = await getDb();
  if (!db) throw new Error("Database not available");

  const result = await db.select().from(bugSubmissions).where(eq(bugSubmissions.id, id)).limit(1);
  return result.length > 0 ? result[0] : null;
}

export async function updateBugSubmissionStatus(id: number, status: "new" | "reviewing" | "fixed" | "rejected") {
  const db = await getDb();
  if (!db) throw new Error("Database not available");

  await db.update(bugSubmissions).set({ status }).where(eq(bugSubmissions.id, id));
}

export async function updateBugSubmissionReward(id: number, reward: number) {
  const db = await getDb();
  if (!db) throw new Error("Database not available");

  await db.update(bugSubmissions).set({ assignedReward: reward }).where(eq(bugSubmissions.id, id));
}

// IP Blocking Queries

export async function blockIP(data: {
  ipAddress: string;
  reason?: string;
  blockedBy?: number;
}) {
  const db = await getDb();
  if (!db) throw new Error("Database not available");

  await db.insert(blockedIPs).values({
    ipAddress: data.ipAddress,
    reason: data.reason,
    blockedBy: data.blockedBy,
    isPermanent: 1,
  });
}

export async function unblockIP(ipAddress: string) {
  const db = await getDb();
  if (!db) throw new Error("Database not available");

  await db.delete(blockedIPs).where(eq(blockedIPs.ipAddress, ipAddress));
}

export async function getAllBlockedIPs() {
  const db = await getDb();
  if (!db) throw new Error("Database not available");

  return await db.select().from(blockedIPs).orderBy(desc(blockedIPs.blockedAt));
}

export async function isIPBlocked(ipAddress: string): Promise<boolean> {
  const db = await getDb();
  if (!db) return false;

  const result = await db.select().from(blockedIPs).where(eq(blockedIPs.ipAddress, ipAddress)).limit(1);
  return result.length > 0;
}

// Monitoring Queries

export async function getMonitoringByDomain(domain: string) {
  const db = await getDb();
  if (!db) throw new Error("Database not available");

  const result = await db.select().from(domainMonitoring).where(eq(domainMonitoring.domain, domain)).limit(1);
  return result.length > 0 ? result[0] : null;
}

export async function getAllMonitoredDomains() {
  const db = await getDb();
  if (!db) throw new Error("Database not available");

  return await db.select().from(domainMonitoring).orderBy(desc(domainMonitoring.createdAt));
}

export async function getDetectedZipFiles(domain: string, limit: number = 50) {
  const db = await getDb();
  if (!db) throw new Error("Database not available");

  return await db.select().from(detectedZipFiles).where(eq(detectedZipFiles.domain, domain)).orderBy(desc(detectedZipFiles.detectedAt)).limit(limit);
}

export async function getExtractedFiles(zipFileId: number) {
  const db = await getDb();
  if (!db) throw new Error("Database not available");

  return await db.select().from(extractedFiles).where(eq(extractedFiles.zipFileId, zipFileId)).orderBy(desc(extractedFiles.extractedAt));
}

export async function getSensitiveFiles(domain: string, limit: number = 100) {
  const db = await getDb();
  if (!db) throw new Error("Database not available");

  return await db.select().from(extractedFiles).where(and(eq(extractedFiles.domain, domain), eq(extractedFiles.isSensitive, 1))).orderBy(desc(extractedFiles.riskLevel)).limit(limit);
}

export async function getSecurityAlerts(domain: string, limit: number = 100) {
  const db = await getDb();
  if (!db) throw new Error("Database not available");

  return await db.select().from(securityAlerts).where(eq(securityAlerts.domain, domain)).orderBy(desc(securityAlerts.createdAt)).limit(limit);
}

export async function getUnresolvedAlerts(domain: string) {
  const db = await getDb();
  if (!db) throw new Error("Database not available");

  return await db.select().from(securityAlerts).where(and(eq(securityAlerts.domain, domain), eq(securityAlerts.isResolved, 0))).orderBy(desc(securityAlerts.severity));
}

export async function resolveAlert(alertId: number) {
  const db = await getDb();
  if (!db) throw new Error("Database not available");

  await db.update(securityAlerts).set({ isResolved: 1, resolvedAt: new Date() }).where(eq(securityAlerts.id, alertId));
}

export async function getMonitoringReports(domain: string, limit: number = 30) {
  const db = await getDb();
  if (!db) throw new Error("Database not available");

  return await db.select().from(monitoringReports).where(eq(monitoringReports.domain, domain)).orderBy(desc(monitoringReports.reportDate)).limit(limit);
}

export async function getDashboardStats(domain: string) {
  const db = await getDb();
  if (!db) throw new Error("Database not available");

  const monitoring = await getMonitoringByDomain(domain);
  const zips = await getDetectedZipFiles(domain, 1000);
  const sensitiveFiles = await getSensitiveFiles(domain, 1000);
  const alerts = await getSecurityAlerts(domain, 1000);
  const unresolvedAlerts = await getUnresolvedAlerts(domain);

  return {
    monitoring,
    stats: {
      totalZipsFound: zips.length,
      totalSensitiveFiles: sensitiveFiles.length,
      totalAlerts: alerts.length,
      unresolvedAlerts: unresolvedAlerts.length,
      criticalAlerts: alerts.filter((a) => a.severity === "CRITICAL").length,
      highAlerts: alerts.filter((a) => a.severity === "HIGH").length,
    },
    recentZips: zips.slice(0, 10),
    recentAlerts: unresolvedAlerts.slice(0, 10),
  };
}
