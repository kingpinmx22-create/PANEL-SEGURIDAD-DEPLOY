/**
 * Sensitive File Exposure Auditor
 * Comprehensive 6-phase analysis for detecting exposed backups and compressed files
 */

import axios, { AxiosInstance } from "axios";

export interface ExposedFile {
  id: string;
  filename: string;
  url: string;
  fileType: "backup" | "compressed" | "database" | "source-code" | "other";
  compressionType?: string;
  fileSize?: number;
  statusCode: number;
  isPubliclyAccessible: boolean;
  riskLevel: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  impact: string;
  remediation: string;
  discoveryMethod: string;
  timestamp: number;
}

export interface AuditResult {
  domain: string;
  totalFilesFound: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  exposedFiles: ExposedFile[];
  crawledUrls: string[];
  timestamp: number;
}

class SensitiveFileAuditor {
  private client: AxiosInstance;
  private timeout = 8000;
  private userAgent =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36";

  // Common backup and compressed file patterns
  private compressionExtensions = [
    ".zip",
    ".tar",
    ".tar.gz",
    ".tgz",
    ".rar",
    ".7z",
    ".bak",
    ".backup",
  ];

  private backupPatterns = [
    "backup",
    "site-backup",
    "website-backup",
    "database-backup",
    "db-backup",
    "www-backup",
    "old-site",
    "archive",
    "files",
    "export",
    "dump",
  ];

  private backupDirectories = [
    "/backup/",
    "/backups/",
    "/old/",
    "/archive/",
    "/archives/",
    "/tmp/",
    "/temp/",
    "/files/",
    "/download/",
    "/downloads/",
    "/public/",
    "/static/",
    "/assets/",
    "/.git/",
    "/.svn/",
    "/wp-content/backups/",
    "/wp-content/uploads/",
  ];

  constructor() {
    this.client = axios.create({
      timeout: this.timeout,
      headers: {
        "User-Agent": this.userAgent,
      },
      validateStatus: () => true,
      maxRedirects: 5,
    });
  }

  /**
   * Execute complete 6-phase audit
   */
  async audit(domain: string): Promise<AuditResult> {
    const result: AuditResult = {
      domain,
      totalFilesFound: 0,
      criticalCount: 0,
      highCount: 0,
      mediumCount: 0,
      lowCount: 0,
      exposedFiles: [],
      crawledUrls: [],
      timestamp: Date.now(),
    };

    try {
      // PHASE 1: Crawling
      const crawledUrls = await this.phaseCrawling(domain);
      result.crawledUrls = crawledUrls;

      // PHASE 2: Compression Detection
      const detectedFiles = await this.phaseCompressionDetection(
        domain,
        crawledUrls
      );

      // PHASE 3: Backup Enumeration
      const enumeratedFiles = await this.phaseBackupEnumeration(domain);

      // Combine all findings
      const allFiles = [...detectedFiles, ...enumeratedFiles];

      // PHASE 4: Access Validation
      const validatedFiles = await this.phaseAccessValidation(allFiles);

      // PHASE 5: Risk Analysis
      const analyzedFiles = await this.phaseRiskAnalysis(validatedFiles);

      // PHASE 6: Reporting
      result.exposedFiles = analyzedFiles;
      result.totalFilesFound = analyzedFiles.length;
      result.criticalCount = analyzedFiles.filter(
        (f) => f.riskLevel === "CRITICAL"
      ).length;
      result.highCount = analyzedFiles.filter((f) => f.riskLevel === "HIGH")
        .length;
      result.mediumCount = analyzedFiles.filter((f) => f.riskLevel === "MEDIUM")
        .length;
      result.lowCount = analyzedFiles.filter((f) => f.riskLevel === "LOW")
        .length;

      return result;
    } catch (error) {
      console.error("Audit error:", error);
      return result;
    }
  }

  /**
   * PHASE 1: Deep site crawling
   */
  private async phaseCrawling(domain: string): Promise<string[]> {
    const urls = new Set<string>();

    try {
      const response = await this.client.get(`https://${domain}`, {
        timeout: this.timeout,
      });

      if (response.status === 200) {
        const html = response.data;

        // Extract URLs from href attributes
        const hrefPattern = /href=["']([^"']+)["']/g;
        let match;
        while ((match = hrefPattern.exec(html)) !== null) {
          const url = match[1];
          if (!url.startsWith("http") && !url.startsWith("#")) {
            urls.add(url);
          }
        }

        // Extract URLs from src attributes
        const srcPattern = /src=["']([^"']+)["']/g;
        while ((match = srcPattern.exec(html)) !== null) {
          const url = match[1];
          if (!url.startsWith("http") && !url.startsWith("#")) {
            urls.add(url);
          }
        }

        // Extract URLs from JavaScript
        const jsPattern = /["']([a-zA-Z0-9\-._~:/?#[\]@!$&'()*+,;=%]*\.[a-z]{2,})["']/g;
        while ((match = jsPattern.exec(html)) !== null) {
          const url = match[1];
          if (url.includes(".")) {
            urls.add(url);
          }
        }
      }
    } catch (error) {
      console.error("Crawling error:", error);
    }

    return Array.from(urls);
  }

  /**
   * PHASE 2: Detect compression files
   */
  private async phaseCompressionDetection(
    domain: string,
    urls: string[]
  ): Promise<ExposedFile[]> {
    const files: ExposedFile[] = [];

    for (const url of urls) {
      for (const ext of this.compressionExtensions) {
        if (url.toLowerCase().includes(ext)) {
          const fullUrl = url.startsWith("http")
            ? url
            : `https://${domain}${url}`;

          files.push({
            id: `detected-${Date.now()}-${Math.random()}`,
            filename: url.split("/").pop() || url,
            url: fullUrl,
            fileType: this.classifyFileType(url),
            compressionType: ext,
            statusCode: 0,
            isPubliclyAccessible: false,
            riskLevel: "MEDIUM",
            impact: "Potential exposure of sensitive data",
            remediation: "Move file outside public directory",
            discoveryMethod: "URL pattern detection",
            timestamp: Date.now(),
          });
        }
      }
    }

    return files;
  }

  /**
   * PHASE 3: Enumerate common backup paths
   */
  private async phaseBackupEnumeration(domain: string): Promise<ExposedFile[]> {
    const files: ExposedFile[] = [];

    // Test common backup directories and filenames
    for (const dir of this.backupDirectories) {
      for (const pattern of this.backupPatterns) {
        for (const ext of this.compressionExtensions) {
          const path = `${dir}${pattern}${ext}`;
          const url = `https://${domain}${path}`;

          try {
            const response = await this.client.head(url, {
              timeout: 5000,
            });

            if (response.status !== 404 && response.status !== 0) {
              files.push({
                id: `enumerated-${Date.now()}-${Math.random()}`,
                filename: `${pattern}${ext}`,
                url,
                fileType: this.classifyFileType(path),
                compressionType: ext,
                statusCode: response.status,
                isPubliclyAccessible: response.status === 200,
                riskLevel: "HIGH",
                impact: "Backup file potentially accessible",
                remediation: "Restrict access or remove file",
                discoveryMethod: "Path enumeration",
                timestamp: Date.now(),
              });
            }
          } catch {
            // File not found
          }
        }
      }
    }

    return files;
  }

  /**
   * PHASE 4: Validate public accessibility
   */
  private async phaseAccessValidation(
    files: ExposedFile[]
  ): Promise<ExposedFile[]> {
    const validatedFiles: ExposedFile[] = [];

    for (const file of files) {
      try {
        const response = await this.client.get(file.url, {
          timeout: 5000,
          responseType: "stream",
        });

        const isAccessible = response.status === 200;
        const contentLength = response.headers["content-length"];
        const contentType = response.headers["content-type"];

        validatedFiles.push({
          ...file,
          statusCode: response.status,
          isPubliclyAccessible: isAccessible,
          fileSize: contentLength ? parseInt(contentLength) : undefined,
        });
      } catch (error) {
        validatedFiles.push({
          ...file,
          statusCode: 0,
          isPubliclyAccessible: false,
        });
      }
    }

    return validatedFiles;
  }

  /**
   * PHASE 5: Analyze risk level
   */
  private async phaseRiskAnalysis(
    files: ExposedFile[]
  ): Promise<ExposedFile[]> {
    return files.map((file) => {
      let riskLevel: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" = "MEDIUM";
      let impact = "";
      let remediation = "";

      if (!file.isPubliclyAccessible) {
        riskLevel = "LOW";
        impact = "File exists but not publicly accessible";
        remediation = "Continue monitoring";
      } else {
        // Determine risk based on file type
        if (
          file.fileType === "database" ||
          file.filename.toLowerCase().includes("database")
        ) {
          riskLevel = "CRITICAL";
          impact =
            "Database backup exposed - potential access to sensitive data";
          remediation =
            "Immediately remove or restrict access to database backups";
        } else if (
          file.fileType === "source-code" ||
          file.filename.toLowerCase().includes("source")
        ) {
          riskLevel = "CRITICAL";
          impact = "Source code exposed - potential security vulnerabilities";
          remediation =
            "Remove source code backups from public directory immediately";
        } else if (
          file.fileType === "backup" ||
          file.filename.toLowerCase().includes("backup")
        ) {
          riskLevel = "HIGH";
          impact = "Website backup exposed - contains sensitive configuration";
          remediation =
            "Move backups to private directory with authentication";
        } else {
          riskLevel = "MEDIUM";
          impact = "Compressed file publicly accessible";
          remediation = "Review file contents and restrict access";
        }
      }

      return {
        ...file,
        riskLevel,
        impact,
        remediation,
      };
    });
  }

  /**
   * Classify file type based on filename
   */
  private classifyFileType(
    filename: string
  ): "backup" | "compressed" | "database" | "source-code" | "other" {
    const lower = filename.toLowerCase();

    if (
      lower.includes("database") ||
      lower.includes("db") ||
      lower.includes("sql")
    ) {
      return "database";
    }
    if (
      lower.includes("source") ||
      lower.includes("code") ||
      lower.includes("git") ||
      lower.includes("src")
    ) {
      return "source-code";
    }
    if (lower.includes("backup")) {
      return "backup";
    }
    if (
      lower.includes(".zip") ||
      lower.includes(".tar") ||
      lower.includes(".rar") ||
      lower.includes(".7z")
    ) {
      return "compressed";
    }

    return "other";
  }
}

export const sensitiveFileAuditor = new SensitiveFileAuditor();
