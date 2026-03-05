import { int, mysqlEnum, mysqlTable, text, timestamp, varchar } from "drizzle-orm/mysql-core";

/**
 * Core user table backing auth flow.
 * Extend this file with additional tables as your product grows.
 * Columns use camelCase to match both database fields and generated types.
 */
export const users = mysqlTable("users", {
  /**
   * Surrogate primary key. Auto-incremented numeric value managed by the database.
   * Use this for relations between tables.
   */
  id: int("id").autoincrement().primaryKey(),
  /** Manus OAuth identifier (openId) returned from the OAuth callback. Unique per user. */
  openId: varchar("openId", { length: 64 }).notNull().unique(),
  name: text("name"),
  email: varchar("email", { length: 320 }),
  loginMethod: varchar("loginMethod", { length: 64 }),
  role: mysqlEnum("role", ["user", "admin"]).default("user").notNull(),
  createdAt: timestamp("createdAt").defaultNow().notNull(),
  updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  lastSignedIn: timestamp("lastSignedIn").defaultNow().notNull(),
});

export type User = typeof users.$inferSelect;
export type InsertUser = typeof users.$inferInsert;

/**
 * Bug submissions table for tracking vulnerability reports
 */
export const bugSubmissions = mysqlTable("bug_submissions", {
  id: int("id").autoincrement().primaryKey(),
  title: varchar("title", { length: 255 }).notNull(),
  description: text("description").notNull(),
  severity: mysqlEnum("severity", ["low", "medium", "high", "critical"]).notNull(),
  pocDetails: text("poc_details"),
  affectedUrl: varchar("affected_url", { length: 500 }),
  reporterEmail: varchar("reporter_email", { length: 320 }).notNull(),
  status: mysqlEnum("status", ["new", "reviewing", "fixed", "rejected"]).default("new").notNull(),
  assignedReward: int("assigned_reward"),
  attachmentUrls: text("attachment_urls"),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().onUpdateNow().notNull(),
});

export type BugSubmission = typeof bugSubmissions.$inferSelect;
export type InsertBugSubmission = typeof bugSubmissions.$inferInsert;

/**
 * IP blocking table for security
 */
export const blockedIPs = mysqlTable("blocked_ips", {
  id: int("id").autoincrement().primaryKey(),
  ipAddress: varchar("ip_address", { length: 45 }).notNull().unique(),
  reason: text("reason"),
  blockedAt: timestamp("blocked_at").defaultNow().notNull(),
  blockedBy: int("blocked_by"),
  isPermanent: int("is_permanent").default(1).notNull(),
});

export type BlockedIP = typeof blockedIPs.$inferSelect;
export type InsertBlockedIP = typeof blockedIPs.$inferInsert;


/**
 * Exposed files table for tracking sensitive file discoveries
 */
export const exposedFiles = mysqlTable("exposed_files", {
  id: int("id").autoincrement().primaryKey(),
  domain: varchar("domain", { length: 255 }).notNull(),
  filename: varchar("filename", { length: 255 }).notNull(),
  url: varchar("url", { length: 500 }).notNull(),
  fileType: mysqlEnum("file_type", [
    "backup",
    "compressed",
    "database",
    "source-code",
    "other",
  ]).notNull(),
  compressionType: varchar("compression_type", { length: 50 }),
  fileSize: int("file_size"),
  statusCode: int("status_code").notNull(),
  isPubliclyAccessible: int("is_publicly_accessible").default(0).notNull(),
  riskLevel: mysqlEnum("risk_level", ["CRITICAL", "HIGH", "MEDIUM", "LOW"])
    .notNull(),
  impact: text("impact"),
  remediation: text("remediation"),
  discoveryMethod: varchar("discovery_method", { length: 100 }),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().onUpdateNow().notNull(),
});

export type ExposedFile = typeof exposedFiles.$inferSelect;
export type InsertExposedFile = typeof exposedFiles.$inferInsert;

/**
 * Domain monitoring table for 24/7 continuous monitoring
 */
export const domainMonitoring = mysqlTable("domain_monitoring", {
  id: int("id").autoincrement().primaryKey(),
  domain: varchar("domain", { length: 255 }).notNull(),
  isActive: int("is_active").default(1).notNull(),
  monitoringInterval: int("monitoring_interval").default(300).notNull(), // in seconds
  lastScannedAt: timestamp("last_scanned_at"),
  nextScanAt: timestamp("next_scan_at"),
  totalScans: int("total_scans").default(0).notNull(),
  totalZipsFound: int("total_zips_found").default(0).notNull(),
  totalSensitiveFilesFound: int("total_sensitive_files_found").default(0).notNull(),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().onUpdateNow().notNull(),
});

export type DomainMonitoring = typeof domainMonitoring.$inferSelect;
export type InsertDomainMonitoring = typeof domainMonitoring.$inferInsert;

/**
 * ZIP files detected during monitoring
 */
export const detectedZipFiles = mysqlTable("detected_zip_files", {
  id: int("id").autoincrement().primaryKey(),
  monitoringId: int("monitoring_id").notNull(),
  domain: varchar("domain", { length: 255 }).notNull(),
  zipUrl: varchar("zip_url", { length: 500 }).notNull(),
  zipFilename: varchar("zip_filename", { length: 255 }).notNull(),
  zipSize: int("zip_size"),
  zipHash: varchar("zip_hash", { length: 255 }),
  statusCode: int("status_code"),
  isPubliclyAccessible: int("is_publicly_accessible").default(0).notNull(),
  extractionStatus: mysqlEnum("extraction_status", ["pending", "extracted", "failed"]).default("pending").notNull(),
  extractionError: text("extraction_error"),
  totalFilesExtracted: int("total_files_extracted").default(0).notNull(),
  sensitiveFilesFound: int("sensitive_files_found").default(0).notNull(),
  detectedAt: timestamp("detected_at").defaultNow().notNull(),
  extractedAt: timestamp("extracted_at"),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().onUpdateNow().notNull(),
});

export type DetectedZipFile = typeof detectedZipFiles.$inferSelect;
export type InsertDetectedZipFile = typeof detectedZipFiles.$inferInsert;

/**
 * Extracted files from ZIPs (.key, .cer, .txt, etc.)
 */
export const extractedFiles = mysqlTable("extracted_files", {
  id: int("id").autoincrement().primaryKey(),
  zipFileId: int("zip_file_id").notNull(),
  domain: varchar("domain", { length: 255 }).notNull(),
  filename: varchar("filename", { length: 255 }).notNull(),
  fileExtension: varchar("file_extension", { length: 50 }).notNull(),
  fileSize: int("file_size"),
  fileHash: varchar("file_hash", { length: 255 }),
  filePath: text("file_path"),
  fileContent: text("file_content"),
  isSensitive: int("is_sensitive").default(0).notNull(),
  sensitivityReason: text("sensitivity_reason"),
  fileType: mysqlEnum("file_type", [
    "certificate",
    "private_key",
    "text_document",
    "configuration",
    "source_code",
    "database",
    "other",
  ]).notNull(),
  riskLevel: mysqlEnum("risk_level", ["CRITICAL", "HIGH", "MEDIUM", "LOW"]).notNull(),
  extractedAt: timestamp("extracted_at").defaultNow().notNull(),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().onUpdateNow().notNull(),
});

export type ExtractedFile = typeof extractedFiles.$inferSelect;
export type InsertExtractedFile = typeof extractedFiles.$inferInsert;

/**
 * Security alerts triggered by sensitive file detection
 */
export const securityAlerts = mysqlTable("security_alerts", {
  id: int("id").autoincrement().primaryKey(),
  domain: varchar("domain", { length: 255 }).notNull(),
  extractedFileId: int("extracted_file_id"),
  alertType: mysqlEnum("alert_type", [
    "private_key_detected",
    "certificate_detected",
    "sensitive_text_detected",
    "config_file_detected",
    "database_dump_detected",
    "source_code_detected",
  ]).notNull(),
  severity: mysqlEnum("severity", ["CRITICAL", "HIGH", "MEDIUM", "LOW"]).notNull(),
  description: text("description"),
  filename: varchar("filename", { length: 255 }),
  filePath: text("file_path"),
  details: text("details"),
  isResolved: int("is_resolved").default(0).notNull(),
  resolvedAt: timestamp("resolved_at"),
  notificationSent: int("notification_sent").default(0).notNull(),
  notificationSentAt: timestamp("notification_sent_at"),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().onUpdateNow().notNull(),
});

export type SecurityAlert = typeof securityAlerts.$inferSelect;
export type InsertSecurityAlert = typeof securityAlerts.$inferInsert;

/**
 * Monitoring reports and statistics
 */
export const monitoringReports = mysqlTable("monitoring_reports", {
  id: int("id").autoincrement().primaryKey(),
  domain: varchar("domain", { length: 255 }).notNull(),
  reportDate: timestamp("report_date").defaultNow().notNull(),
  totalScansInPeriod: int("total_scans_in_period").default(0).notNull(),
  zipsDetected: int("zips_detected").default(0).notNull(),
  filesExtracted: int("files_extracted").default(0).notNull(),
  sensitiveFilesFound: int("sensitive_files_found").default(0).notNull(),
  criticalAlerts: int("critical_alerts").default(0).notNull(),
  highAlerts: int("high_alerts").default(0).notNull(),
  mediumAlerts: int("medium_alerts").default(0).notNull(),
  lowAlerts: int("low_alerts").default(0).notNull(),
  reportSummary: text("report_summary"),
  recommendations: text("recommendations"),
  createdAt: timestamp("created_at").defaultNow().notNull(),
});

export type MonitoringReport = typeof monitoringReports.$inferSelect;
export type InsertMonitoringReport = typeof monitoringReports.$inferInsert;
