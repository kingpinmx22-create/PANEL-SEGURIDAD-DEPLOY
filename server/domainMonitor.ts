import { getDb } from "./db";
import {
  domainMonitoring,
  detectedZipFiles,
  extractedFiles,
  securityAlerts,
  monitoringReports,
} from "../drizzle/schema";
import { eq, and } from "drizzle-orm";
import axios from "axios";
import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";
import { createWriteStream } from "fs";
import { pipeline } from "stream/promises";
import { generateText } from "ai";
import { createOpenAI } from "@ai-sdk/openai";
import { ENV } from "./_core/env";
import { createPatchedFetch } from "./_core/patchedFetch";
import { storagePut } from "./storage";

/**
 * Domain Monitor Service - 24/7 Continuous Monitoring
 * Monitors domains for ZIP files, extracts content, analyzes sensitive files
 */
export class DomainMonitorService {
  private static instance: DomainMonitorService;
  private activeMonitors: Map<number, NodeJS.Timeout> = new Map();
  private tempDir = path.join(process.cwd(), ".monitor-temp");

  private constructor() {
    this.ensureTempDir();
  }

  private getAIProvider() {
    // Prioritize User's OpenAI API Key if available
    const apiKey = process.env.OPENAI_API_KEY || ENV.forgeApiKey;
    const baseURL = process.env.OPENAI_API_KEY 
      ? "https://api.openai.com/v1" 
      : (ENV.forgeApiUrl.endsWith("/v1") ? ENV.forgeApiUrl : `${ENV.forgeApiUrl}/v1`);

    return createOpenAI({
      baseURL,
      apiKey,
      // Only use patched fetch if using the default Forge API
      fetch: process.env.OPENAI_API_KEY ? undefined : createPatchedFetch(fetch),
    });
  }

  /**
   * AI-powered analysis of sensitive files
   */
  private async analyzeWithAI(filename: string, content: string): Promise<{
    riskLevel: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
    summary: string;
    isSensitive: boolean;
  }> {
    try {
      const openai = this.getAIProvider();
      const { text } = await generateText({
        model: openai.chat("gpt-4o"),
        system: "You are an expert Security Software Engineer. Analyze the provided file content for security risks, credentials, or sensitive data. Return a JSON object with: riskLevel (CRITICAL, HIGH, MEDIUM, LOW), summary (brief explanation), and isSensitive (boolean).",
        prompt: `File: ${filename}\nContent (first 5KB):\n${content.substring(0, 5000)}`,
      });

      // Simple JSON extraction from AI response
      const match = text.match(/\{.*\}/s);
      if (match) {
        return JSON.parse(match[0]);
      }
      return { riskLevel: "LOW", summary: "AI analysis failed to parse", isSensitive: false };
    } catch (error) {
      console.error("[AI Analysis Error]:", error);
      return { riskLevel: "LOW", summary: "AI analysis error", isSensitive: false };
    }
  }

  static getInstance(): DomainMonitorService {
    if (!DomainMonitorService.instance) {
      DomainMonitorService.instance = new DomainMonitorService();
    }
    return DomainMonitorService.instance;
  }

  private ensureTempDir() {
    if (!fs.existsSync(this.tempDir)) {
      fs.mkdirSync(this.tempDir, { recursive: true });
    }
  }

  /**
   * Start monitoring a domain
   */
  async startMonitoring(domain: string, intervalSeconds: number = 300): Promise<void> {
    const db = await getDb();
    if (!db) throw new Error("Database not available");

    // Check if already monitoring
    const existing = await db
      .select()
      .from(domainMonitoring)
      .where(eq(domainMonitoring.domain, domain))
      .limit(1);

    let monitoringRecord;
    if (existing.length === 0) {
      // Create new monitoring record
      const result = await db.insert(domainMonitoring).values({
        domain,
        isActive: 1,
        monitoringInterval: intervalSeconds,
        nextScanAt: new Date(),
      });
      monitoringRecord = { id: (result as any).insertId };
    } else {
      monitoringRecord = existing[0];
      // Update to active
      await db
        .update(domainMonitoring)
        .set({ isActive: 1, monitoringInterval: intervalSeconds })
        .where(eq(domainMonitoring.id, monitoringRecord.id));
    }

    // Stop existing monitor if any
    if (this.activeMonitors.has(monitoringRecord.id)) {
      clearInterval(this.activeMonitors.get(monitoringRecord.id)!);
    }

    // Start new monitoring interval
    const intervalId = setInterval(async () => {
      await this.performScan(monitoringRecord.id, domain);
    }, intervalSeconds * 1000);

    this.activeMonitors.set(monitoringRecord.id, intervalId);

    // Perform initial scan
    await this.performScan(monitoringRecord.id, domain);

    console.log(`[Monitor] Started monitoring domain: ${domain} (interval: ${intervalSeconds}s)`);
  }

  /**
   * Stop monitoring a domain
   */
  async stopMonitoring(domain: string): Promise<void> {
    const db = await getDb();
    if (!db) throw new Error("Database not available");

    const record = await db
      .select()
      .from(domainMonitoring)
      .where(eq(domainMonitoring.domain, domain))
      .limit(1);

    if (record.length > 0) {
      const monitorId = record[0].id;
      if (this.activeMonitors.has(monitorId)) {
        clearInterval(this.activeMonitors.get(monitorId)!);
        this.activeMonitors.delete(monitorId);
      }

      await db
        .update(domainMonitoring)
        .set({ isActive: 0 })
        .where(eq(domainMonitoring.id, monitorId));

      console.log(`[Monitor] Stopped monitoring domain: ${domain}`);
    }
  }

  /**
   * Perform a single scan of the domain
   */
  private async performScan(monitoringId: number, domain: string): Promise<void> {
    const db = await getDb();
    if (!db) return;

    try {
      const now = new Date();

      // Update monitoring record
      await db
        .update(domainMonitoring)
        .set({
          lastScannedAt: now,
          nextScanAt: new Date(now.getTime() + 300000), // 5 minutes
          totalScans: (await db.select().from(domainMonitoring).where(eq(domainMonitoring.id, monitoringId)))[0]?.totalScans + 1 || 1,
        })
        .where(eq(domainMonitoring.id, monitoringId));

      // Scan for ZIP files
      await this.scanForZipFiles(monitoringId, domain);
    } catch (error) {
      console.error(`[Monitor] Error during scan for ${domain}:`, error);
    }
  }

  /**
   * Stealth User-Agent Rotation
   */
  private getRandomUserAgent(): string {
    const userAgents = [
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
      "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:123.0) Gecko/20100101 Firefox/123.0",
      "Mozilla/5.0 (iPhone; CPU iPhone OS 17_3_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3.1 Mobile/15E148 Safari/604.1"
    ];
    return userAgents[Math.floor(Math.random() * userAgents.length)];
  }

  /**
   * Stealth Request Headers
   */
  private getStealthHeaders(domain: string) {
    return {
      "User-Agent": this.getRandomUserAgent(),
      "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
      "Accept-Language": "en-US,en;q=0.9",
      "Accept-Encoding": "gzip, deflate, br",
      "Referer": `https://www.google.com/search?q=${encodeURIComponent(domain)}`,
      "DNT": "1",
      "Connection": "keep-alive",
      "Upgrade-Insecure-Requests": "1",
      "Sec-Fetch-Dest": "document",
      "Sec-Fetch-Mode": "navigate",
      "Sec-Fetch-Site": "cross-site",
      "Cache-Control": "max-age=0"
    };
  }

  /**
   * Scan domain for ZIP files with Stealth Mode
   */
  private async scanForZipFiles(monitoringId: number, domain: string): Promise<void> {
    const db = await getDb();
    if (!db) return;

    try {
      const commonPaths = [
        "/downloads/", "/files/", "/uploads/", "/backup/", "/backups/",
        "/archive/", "/archives/", "/data/", "/export/", "/exports/",
        "/build/", "/dist/", "/release/", "/releases/", "/.zip",
        "/file.zip", "/backup.zip", "/archive.zip", "/data.zip",
      ];

      for (const pathSegment of commonPaths) {
        // Random delay to avoid pattern detection (Jitter)
        const jitter = Math.floor(Math.random() * 3000) + 1000; // 1-4 seconds
        await new Promise(resolve => setTimeout(resolve, jitter));

        const url = `https://${domain}${pathSegment}`;

        try {
          const response = await axios.head(url, {
            timeout: 8000,
            headers: this.getStealthHeaders(domain),
            validateStatus: (status) => status < 500,
          });

          if (response.status === 200 && response.headers["content-type"]?.includes("application/zip")) {
            // Found a ZIP file
            const zipHash = crypto.randomBytes(16).toString("hex");
            const zipSize = parseInt(response.headers["content-length"] || "0");

            const result = await db.insert(detectedZipFiles).values({
              monitoringId,
              domain,
              zipUrl: url,
              zipFilename: path.basename(pathSegment),
              zipSize,
              zipHash,
              statusCode: response.status,
              isPubliclyAccessible: 1,
              extractionStatus: "pending",
            });

            const zipFileId = (result as any).insertId;

            // Extract and analyze the ZIP
            await this.extractAndAnalyzeZip(zipFileId, url, domain);

            // Update monitoring stats
            const monitoring = await db
              .select()
              .from(domainMonitoring)
              .where(eq(domainMonitoring.id, monitoringId))
              .limit(1);

            if (monitoring.length > 0) {
              await db
                .update(domainMonitoring)
                .set({ totalZipsFound: (monitoring[0].totalZipsFound || 0) + 1 })
                .where(eq(domainMonitoring.id, monitoringId));
            }
          }
        } catch (error: any) {
          // Continue scanning other paths
        }
      }
    } catch (error) {
      console.error(`[Monitor] Error scanning for ZIP files on ${domain}:`, error);
    }
  }

  /**
   * Download, extract and analyze ZIP file
   */
  private async extractAndAnalyzeZip(zipFileId: number, zipUrl: string, domain: string): Promise<void> {
    const db = await getDb();
    if (!db) return;

    const zipPath = path.join(this.tempDir, `${zipFileId}.zip`);
    const extractPath = path.join(this.tempDir, `${zipFileId}`);

    try {
      // Download ZIP file with Stealth Headers
      const response = await axios.get(zipUrl, {
        responseType: "stream",
        timeout: 60000,
        headers: this.getStealthHeaders(domain),
      });

      await pipeline(response.data, createWriteStream(zipPath));

      // Extract ZIP
      const AdmZip = require("adm-zip");
      const zip = new AdmZip(zipPath);
      const entries = zip.getEntries();

      let sensitiveCount = 0;

      for (const entry of entries) {
        if (entry.isDirectory) continue;

        const filename = entry.name;
        const fileExtension = path.extname(filename).toLowerCase();
        const fileContent = entry.getData().toString("utf-8", 0, Math.min(10000, entry.getData().length));
        const fileHash = crypto.createHash("sha256").update(entry.getData()).digest("hex");

        // Determine file type and risk level
        const { fileType, riskLevel, isSensitive, sensitivityReason } = this.analyzeFile(
          filename,
          fileExtension,
          fileContent
        );

        if (isSensitive) {
          sensitiveCount++;
        }

        // AI-Powered Deep Analysis for sensitive files
        let aiSummary = "";
        let finalRiskLevel = riskLevel;
        let finalIsSensitive = isSensitive;

        if (isSensitive || fileType !== "other") {
          const aiResult = await this.analyzeWithAI(filename, fileContent);
          aiSummary = aiResult.summary;
          finalRiskLevel = aiResult.riskLevel;
          finalIsSensitive = aiResult.isSensitive || isSensitive;
        }

        // Permanent Storage for Download
        let permanentUrl = "";
        try {
          const uploadResult = await storagePut(
            `monitors/${domain}/${zipFileId}/${filename}`,
            entry.getData(),
            this.getContentType(fileExtension)
          );
          permanentUrl = uploadResult.url;
        } catch (storageError) {
          console.error(`[Storage Error] Failed to upload ${filename}:`, storageError);
        }

        // Store extracted file with AI insights and Download URL
        const result = await db.insert(extractedFiles).values({
          zipFileId,
          domain,
          filename,
          fileExtension,
          fileSize: entry.getData().length,
          fileHash,
          filePath: entry.name,
          fileContent: fileContent.substring(0, 5000), // Store first 5KB
          isSensitive: finalIsSensitive ? 1 : 0,
          sensitivityReason: aiSummary || sensitivityReason,
          fileType,
          riskLevel: finalRiskLevel,
        });

        const extractedFileId = (result as any).insertId;

        // Create security alert if sensitive
        if (finalIsSensitive) {
          const alertType = this.getAlertType(fileType);
          await db.insert(securityAlerts).values({
            domain,
            extractedFileId,
            alertType,
            severity: finalRiskLevel,
            description: `[AI ALERT] ${aiSummary || `Sensitive file detected: ${filename}`}`,
            filename,
            filePath: entry.name,
            details: `Download URL: ${permanentUrl}\n\nAI Analysis: ${aiSummary}`,
            notificationSent: 0,
          });
        }
      }

      // Update ZIP file record
      await db
        .update(detectedZipFiles)
        .set({
          extractionStatus: "extracted",
          totalFilesExtracted: entries.length,
          sensitiveFilesFound: sensitiveCount,
          extractedAt: new Date(),
        })
        .where(eq(detectedZipFiles.id, zipFileId));

      // Update monitoring stats
      const zipRecord = await db
        .select()
        .from(detectedZipFiles)
        .where(eq(detectedZipFiles.id, zipFileId))
        .limit(1);

      if (zipRecord.length > 0) {
        const monitoringId = zipRecord[0].monitoringId;
        const monitoring = await db
          .select()
          .from(domainMonitoring)
          .where(eq(domainMonitoring.id, monitoringId))
          .limit(1);

        if (monitoring.length > 0) {
          await db
            .update(domainMonitoring)
            .set({
              totalSensitiveFilesFound: (monitoring[0].totalSensitiveFilesFound || 0) + sensitiveCount,
            })
            .where(eq(domainMonitoring.id, monitoringId));
        }
      }

      console.log(`[Monitor] Extracted ${entries.length} files from ZIP, ${sensitiveCount} sensitive`);
    } catch (error) {
      console.error(`[Monitor] Error extracting ZIP:`, error);
      await db
        .update(detectedZipFiles)
        .set({
          extractionStatus: "failed",
          extractionError: (error as any).message,
        })
        .where(eq(detectedZipFiles.id, zipFileId));
    } finally {
      // Cleanup temp files
      try {
        if (fs.existsSync(zipPath)) fs.unlinkSync(zipPath);
        if (fs.existsSync(extractPath)) fs.rmSync(extractPath, { recursive: true });
      } catch (e) {
        // Ignore cleanup errors
      }
    }
  }

  /**
   * Analyze file to determine type and risk level
   */
  private analyzeFile(
    filename: string,
    extension: string,
    content: string
  ): {
    fileType: "certificate" | "private_key" | "text_document" | "configuration" | "source_code" | "database" | "other";
    riskLevel: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
    isSensitive: boolean;
    sensitivityReason: string;
  } {
    const lowerFilename = filename.toLowerCase();
    const lowerContent = content.toLowerCase();

    // Private Key Detection
    if (extension === ".key" || extension === ".pem" || extension === ".pkcs8" || extension === ".pkcs12") {
      if (
        lowerContent.includes("private key") ||
        lowerContent.includes("begin rsa private key") ||
        lowerContent.includes("begin private key")
      ) {
        return {
          fileType: "private_key",
          riskLevel: "CRITICAL",
          isSensitive: true,
          sensitivityReason: "Private cryptographic key detected - CRITICAL SECURITY RISK",
        };
      }
    }

    // Certificate Detection
    if (extension === ".cer" || extension === ".crt" || extension === ".pem" || extension === ".der") {
      if (lowerContent.includes("begin certificate") || lowerContent.includes("certificate")) {
        return {
          fileType: "certificate",
          riskLevel: "HIGH",
          isSensitive: true,
          sensitivityReason: "SSL/TLS certificate detected",
        };
      }
    }

    // Configuration Files
    if (
      lowerFilename.includes("config") ||
      lowerFilename.includes("settings") ||
      lowerFilename.includes(".env") ||
      extension === ".conf" ||
      extension === ".cfg" ||
      extension === ".ini"
    ) {
      if (
        lowerContent.includes("password") ||
        lowerContent.includes("api_key") ||
        lowerContent.includes("secret") ||
        lowerContent.includes("token")
      ) {
        return {
          fileType: "configuration",
          riskLevel: "CRITICAL",
          isSensitive: true,
          sensitivityReason: "Configuration file with credentials detected",
        };
      }
      return {
        fileType: "configuration",
        riskLevel: "MEDIUM",
        isSensitive: true,
        sensitivityReason: "Configuration file detected",
      };
    }

    // Database Dumps
    if (
      extension === ".sql" ||
      extension === ".db" ||
      extension === ".sqlite" ||
      lowerFilename.includes("dump") ||
      lowerFilename.includes("backup")
    ) {
      if (lowerContent.includes("insert into") || lowerContent.includes("create table")) {
        return {
          fileType: "database",
          riskLevel: "CRITICAL",
          isSensitive: true,
          sensitivityReason: "Database dump detected - may contain sensitive data",
        };
      }
    }

    // Source Code
    if (
      extension === ".js" ||
      extension === ".ts" ||
      extension === ".py" ||
      extension === ".java" ||
      extension === ".go" ||
      extension === ".rb" ||
      extension === ".php"
    ) {
      if (
        lowerContent.includes("password") ||
        lowerContent.includes("api_key") ||
        lowerContent.includes("secret") ||
        lowerContent.includes("token")
      ) {
        return {
          fileType: "source_code",
          riskLevel: "HIGH",
          isSensitive: true,
          sensitivityReason: "Source code with credentials detected",
        };
      }
      return {
        fileType: "source_code",
        riskLevel: "LOW",
        isSensitive: false,
        sensitivityReason: "",
      };
    }

    // Text Documents
    if (extension === ".txt" || extension === ".md" || extension === ".doc" || extension === ".docx") {
      if (
        lowerContent.includes("password") ||
        lowerContent.includes("api key") ||
        lowerContent.includes("secret") ||
        lowerContent.includes("token") ||
        lowerContent.includes("credit card") ||
        lowerContent.includes("ssn")
      ) {
        return {
          fileType: "text_document",
          riskLevel: "HIGH",
          isSensitive: true,
          sensitivityReason: "Text document with sensitive information detected",
        };
      }
    }

    return {
      fileType: "other",
      riskLevel: "LOW",
      isSensitive: false,
      sensitivityReason: "",
    };
  }

  /**
   * Get alert type based on file type
   */
  private getContentType(extension: string): string {
    const types: Record<string, string> = {
      ".key": "application/x-iwork-keynote-sffkey",
      ".cer": "application/pkix-cert",
      ".crt": "application/x-x509-ca-cert",
      ".pem": "application/x-pem-file",
      ".txt": "text/plain",
      ".sql": "application/sql",
      ".json": "application/json",
      ".zip": "application/zip",
    };
    return types[extension] || "application/octet-stream";
  }

  private getAlertType(
    fileType: string
  ): "private_key_detected" | "certificate_detected" | "sensitive_text_detected" | "config_file_detected" | "database_dump_detected" | "source_code_detected" {
    switch (fileType) {
      case "private_key":
        return "private_key_detected";
      case "certificate":
        return "certificate_detected";
      case "configuration":
        return "config_file_detected";
      case "database":
        return "database_dump_detected";
      case "source_code":
        return "source_code_detected";
      default:
        return "sensitive_text_detected";
    }
  }

  /**
   * Get monitoring status
   */
  async getMonitoringStatus(domain: string) {
    const db = await getDb();
    if (!db) return null;

    const monitoring = await db
      .select()
      .from(domainMonitoring)
      .where(eq(domainMonitoring.domain, domain))
      .limit(1);

    if (monitoring.length === 0) return null;

    const record = monitoring[0];
    const zips = await db
      .select()
      .from(detectedZipFiles)
      .where(eq(detectedZipFiles.monitoringId, record.id));

    const alerts = await db
      .select()
      .from(securityAlerts)
      .where(eq(securityAlerts.domain, domain));

    return {
      domain: record.domain,
      isActive: record.isActive === 1,
      lastScannedAt: record.lastScannedAt,
      nextScanAt: record.nextScanAt,
      totalScans: record.totalScans,
      totalZipsFound: record.totalZipsFound,
      totalSensitiveFilesFound: record.totalSensitiveFilesFound,
      recentZips: zips.slice(0, 10),
      recentAlerts: alerts.slice(0, 10),
    };
  }

  /**
   * Generate monitoring report
   */
  async generateReport(domain: string, periodDays: number = 7): Promise<void> {
    const db = await getDb();
    if (!db) return;

    const startDate = new Date();
    startDate.setDate(startDate.getDate() - periodDays);

    // Get statistics
    const zips = await db
      .select()
      .from(detectedZipFiles)
      .where(and(eq(detectedZipFiles.domain, domain)));

    const alerts = await db
      .select()
      .from(securityAlerts)
      .where(eq(securityAlerts.domain, domain));

    const criticalAlerts = alerts.filter((a) => a.severity === "CRITICAL").length;
    const highAlerts = alerts.filter((a) => a.severity === "HIGH").length;
    const mediumAlerts = alerts.filter((a) => a.severity === "MEDIUM").length;
    const lowAlerts = alerts.filter((a) => a.severity === "LOW").length;

    // Generate report
    const reportSummary = `
Domain: ${domain}
Period: Last ${periodDays} days
Total ZIPs Found: ${zips.length}
Total Alerts: ${alerts.length}
- Critical: ${criticalAlerts}
- High: ${highAlerts}
- Medium: ${mediumAlerts}
- Low: ${lowAlerts}
    `.trim();

    const recommendations = `
1. Review and remove all detected sensitive files
2. Implement access controls on sensitive directories
3. Scan for exposed credentials in detected files
4. Update security policies
5. Monitor for similar exposures in the future
    `.trim();

    await db.insert(monitoringReports).values({
      domain,
      reportDate: new Date(),
      totalScansInPeriod: zips.length,
      zipsDetected: zips.length,
      filesExtracted: zips.reduce((sum, z) => sum + (z.totalFilesExtracted || 0), 0),
      sensitiveFilesFound: alerts.length,
      criticalAlerts,
      highAlerts,
      mediumAlerts,
      lowAlerts,
      reportSummary,
      recommendations,
    });
  }
}

export const domainMonitor = DomainMonitorService.getInstance();
