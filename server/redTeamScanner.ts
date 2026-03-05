/**
 * Red Team Scanner - Optimized Version
 * Integrates reconnaissance, subdomain enumeration, and endpoint discovery
 * into the advanced vulnerability scanner
 */

import axios, { AxiosInstance } from "axios";
import { PathAnalyzer } from "./pathAnalyzer";
import { mapVulnerabilityToCWE, getCWEById } from "./cweDatabase";

export interface ReconnaissanceData {
  domain: string;
  subdomains: string[];
  endpoints: string[];
  technologies: string[];
  cloudProviders: string[];
  cdnProviders: string[];
  adminPanels: string[];
  apiEndpoints: string[];
}

export interface RedTeamScanResult {
  domain: string;
  reconnaissance: ReconnaissanceData;
  vulnerabilities: VulnerabilityFinding[];
  summary: {
    totalEndpointsFound: number;
    totalSubdomainsFound: number;
    totalVulnerabilities: number;
    criticalCount: number;
    highCount: number;
    mediumCount: number;
    lowCount: number;
  };
  timestamp: number;
}

interface VulnerabilityFinding {
  id: string;
  name: string;
  severity: "critical" | "high" | "medium" | "low";
  category: string;
  description: string;
  cvssScore: number;
  confidence: "high" | "medium" | "low";
  matched: boolean;
  vulnerableUrl: string;
  modifiedUrl?: string;
  payload?: string;
  httpMethod: string;
  parameter: string;
  responseCode: number;
  responseTime: number;
  technicalDetails: string;
  evidence: string;
  remediation: string;
  cveId?: string;
  cweId?: number;
  cweName?: string;
  cweDescription?: string;
  attackVectors?: string[];
  injectionPoints?: string[];
  vulnerabilityChains?: string[];
  pathAnalysis?: {
    riskScore: number;
    parameterLocation: string;
    parameterType: string;
  };
}

interface ScannerConfig {
  timeout: number;
  retries: number;
  followRedirects: boolean;
  userAgent: string;
}

class RedTeamScanner {
  private client: AxiosInstance;
  private config: ScannerConfig;
  private pathAnalyzer: PathAnalyzer;

  constructor(config: Partial<ScannerConfig> = {}) {
    this.config = {
      timeout: 10000,
      retries: 2,
      followRedirects: true,
      userAgent:
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
      ...config,
    };

    this.client = axios.create({
      timeout: this.config.timeout,
      maxRedirects: this.config.followRedirects ? 5 : 0,
      headers: {
        "User-Agent": this.config.userAgent,
      },
      validateStatus: () => true,
    });

    this.pathAnalyzer = new PathAnalyzer();
  }

  /**
   * Perform complete Red Team scan with reconnaissance
   */
  async scan(targetUrl: string): Promise<RedTeamScanResult> {
    const domain = this.extractDomain(targetUrl);

    try {
      // Phase 1: Reconnaissance
      const reconnaissance = await this.performReconnaissance(domain);

      // Phase 2: Vulnerability scanning on discovered endpoints
      const vulnerabilities = await this.scanDiscoveredEndpoints(
        domain,
        reconnaissance
      );

      // Compile results
      const result: RedTeamScanResult = {
        domain,
        reconnaissance,
        vulnerabilities,
        summary: {
          totalEndpointsFound: reconnaissance.endpoints.length,
          totalSubdomainsFound: reconnaissance.subdomains.length,
          totalVulnerabilities: vulnerabilities.length,
          criticalCount: vulnerabilities.filter((v) => v.severity === "critical").length,
          highCount: vulnerabilities.filter((v) => v.severity === "high").length,
          mediumCount: vulnerabilities.filter((v) => v.severity === "medium").length,
          lowCount: vulnerabilities.filter((v) => v.severity === "low").length,
        },
        timestamp: Date.now(),
      };

      return result;
    } catch (error) {
      console.error("Red Team scan error:", error);
      throw error;
    }
  }

  /**
   * Phase 1: Perform reconnaissance
   */
  private async performReconnaissance(domain: string): Promise<ReconnaissanceData> {
    const recon: ReconnaissanceData = {
      domain,
      subdomains: [],
      endpoints: [],
      technologies: [],
      cloudProviders: [],
      cdnProviders: [],
      adminPanels: [],
      apiEndpoints: [],
    };

    try {
      // Discover subdomains
      recon.subdomains = await this.discoverSubdomains(domain);

      // Discover endpoints
      recon.endpoints = await this.discoverEndpoints(domain);

      // Detect technologies
      recon.technologies = await this.detectTechnologies(domain);

      // Detect cloud providers
      recon.cloudProviders = await this.detectCloudProviders(domain);

      // Detect CDN
      recon.cdnProviders = await this.detectCDN(domain);

      // Find admin panels
      recon.adminPanels = await this.findAdminPanels(domain);

      // Extract API endpoints
      recon.apiEndpoints = recon.endpoints.filter((e) => e.includes("/api"));
    } catch (error) {
      console.error("Reconnaissance error:", error);
    }

    return recon;
  }

  /**
   * Discover subdomains
   */
  private async discoverSubdomains(domain: string): Promise<string[]> {
    const subdomains: string[] = [];
    const commonSubdomains = [
      "www",
      "mail",
      "ftp",
      "admin",
      "api",
      "staging",
      "dev",
      "test",
      "prod",
      "cdn",
      "static",
      "images",
      "assets",
      "blog",
      "app",
      "dashboard",
      "panel",
      "backend",
      "frontend",
      "auth",
      "api-v1",
      "api-v2",
      "internal",
      "sandbox",
      "demo",
    ];

    for (const sub of commonSubdomains) {
      const fullDomain = `${sub}.${domain}`;
      try {
        const response = await this.client.head(`https://${fullDomain}`, {
          timeout: 5000,
        });

        if (response.status !== 404 && response.status !== 0) {
          subdomains.push(fullDomain);
        }
      } catch {
        // Subdomain not found
      }
    }

    return subdomains;
  }

  /**
   * Discover endpoints from main domain
   */
  private async discoverEndpoints(domain: string): Promise<string[]> {
    const endpoints: string[] = [];

    try {
      const response = await this.client.get(`https://${domain}`, {
        timeout: 8000,
      });

      if (response.status === 200) {
        const html = response.data;

        // Extract API endpoints from JavaScript
        const apiPattern = /["']\/api\/[^"'\s]+["']/g;
        const matches = html.match(apiPattern);

        if (matches) {
          matches.forEach((match: string) => {
            const path = match.replace(/["']/g, "");
            if (!endpoints.includes(path)) {
              endpoints.push(path);
            }
          });
        }

        // Extract common endpoints
        const commonEndpoints = [
          "/api",
          "/api/v1",
          "/api/v2",
          "/graphql",
          "/rest",
          "/admin",
          "/dashboard",
          "/login",
          "/register",
          "/auth",
          "/user",
          "/profile",
          "/settings",
        ];

        for (const endpoint of commonEndpoints) {
          const response = await this.client.head(`https://${domain}${endpoint}`, {
            timeout: 5000,
          });

          if (response.status !== 404) {
            endpoints.push(endpoint);
          }
        }
      }
    } catch (error) {
      console.error("Endpoint discovery error:", error);
    }

    return endpoints;
  }

  /**
   * Detect technologies
   */
  private async detectTechnologies(domain: string): Promise<string[]> {
    const technologies: string[] = [];

    try {
      const response = await this.client.get(`https://${domain}`, {
        timeout: 8000,
      });

      const headers = response.headers;
      const html = response.data;

      // Detect from headers
      if (headers["server"]) {
        technologies.push(headers["server"]);
      }
      if (headers["x-powered-by"]) {
        technologies.push(headers["x-powered-by"]);
      }

      // Detect from HTML
      const detections: { [key: string]: string } = {
        "Next.js": "Next.js",
        React: "React",
        Vue: "Vue.js",
        Angular: "Angular",
        WordPress: "WordPress",
        Drupal: "Drupal",
        Magento: "Magento",
        Shopify: "Shopify",
        "express.js": "Express.js",
        Django: "Django",
        Flask: "Flask",
      };

      for (const [pattern, tech] of Object.entries(detections)) {
        if (html.toLowerCase().includes(pattern.toLowerCase())) {
          technologies.push(tech);
        }
      }
    } catch (error) {
      console.error("Technology detection error:", error);
    }

    return Array.from(new Set(technologies));
  }

  /**
   * Detect cloud providers
   */
  private async detectCloudProviders(domain: string): Promise<string[]> {
    const providers: string[] = [];

    try {
      const response = await this.client.get(`https://${domain}`, {
        timeout: 8000,
        validateStatus: () => true,
      });

      const headers = response.headers;

      if (headers["x-amz-cf-id"] || headers["x-amz-cf-pop"]) {
        providers.push("AWS CloudFront");
      }
      if (headers["x-azure-ref"]) {
        providers.push("Microsoft Azure");
      }
      if (headers["x-goog-generation"]) {
        providers.push("Google Cloud");
      }
    } catch {
      // Error detecting cloud providers
    }

    return providers;
  }

  /**
   * Detect CDN
   */
  private async detectCDN(domain: string): Promise<string[]> {
    const cdns: string[] = [];

    try {
      const response = await this.client.get(`https://${domain}`, {
        timeout: 8000,
        validateStatus: () => true,
      });

      const headers = response.headers;

      if (headers["cf-ray"]) cdns.push("Cloudflare");
      if (headers["x-cache"]) cdns.push("Akamai");
      if (headers["x-served-by"]) cdns.push("Fastly");
      if (headers["x-cdn"]) cdns.push("CDN");
    } catch {
      // Error detecting CDN
    }

    return cdns;
  }

  /**
   * Find admin panels
   */
  private async findAdminPanels(domain: string): Promise<string[]> {
    const adminPaths = [
      "/admin",
      "/administrator",
      "/admin-panel",
      "/dashboard",
      "/console",
      "/wp-admin",
      "/phpmyadmin",
      "/cpanel",
    ];

    const found: string[] = [];

    for (const path of adminPaths) {
      try {
        const response = await this.client.head(`https://${domain}${path}`, {
          timeout: 5000,
        });

        if (response.status !== 404) {
          found.push(path);
        }
      } catch {
        // Path not found
      }
    }

    return found;
  }

  /**
   * Scan discovered endpoints for vulnerabilities
   */
  private async scanDiscoveredEndpoints(
    domain: string,
    recon: ReconnaissanceData
  ): Promise<VulnerabilityFinding[]> {
    const vulnerabilities: VulnerabilityFinding[] = [];

    // Scan main domain endpoints
    for (const endpoint of recon.endpoints) {
      const vulns = await this.scanEndpoint(`https://${domain}${endpoint}`);
      vulnerabilities.push(...vulns);
    }

    // Scan discovered subdomains
    for (const subdomain of recon.subdomains.slice(0, 5)) {
      // Limit to first 5 subdomains for performance
      const vulns = await this.scanEndpoint(`https://${subdomain}`);
      vulnerabilities.push(...vulns);
    }

    return vulnerabilities;
  }

  /**
   * Scan individual endpoint
   */
  private async scanEndpoint(url: string): Promise<VulnerabilityFinding[]> {
    const vulnerabilities: VulnerabilityFinding[] = [];

    try {
      const response = await this.client.get(url, {
        timeout: 8000,
      });

      if (response.status === 200) {
        // Check for security headers
        const headers = response.headers;

        if (!headers["x-frame-options"]) {
          vulnerabilities.push({
            id: `weak-headers-${Date.now()}`,
            name: "Missing X-Frame-Options Header",
            severity: "medium",
            category: "Security Headers",
            description: "X-Frame-Options header is missing, allowing clickjacking attacks",
            cvssScore: 5.3,
            confidence: "high",
            matched: true,
            vulnerableUrl: url,
            httpMethod: "GET",
            parameter: "X-Frame-Options",
            responseCode: response.status,
            responseTime: 0,
            technicalDetails:
              "The X-Frame-Options header is not set, which allows the page to be framed by other sites",
            evidence: "Header not found in response",
            remediation:
              "Add X-Frame-Options: DENY or X-Frame-Options: SAMEORIGIN header to all responses",
            cweId: 1021,
            cweName: "Improper Restriction of Rendered UI Layers or Frames",
          });
        }

        if (!headers["x-content-type-options"]) {
          vulnerabilities.push({
            id: `weak-headers-cto-${Date.now()}`,
            name: "Missing X-Content-Type-Options Header",
            severity: "medium",
            category: "Security Headers",
            description: "X-Content-Type-Options header is missing",
            cvssScore: 4.3,
            confidence: "high",
            matched: true,
            vulnerableUrl: url,
            httpMethod: "GET",
            parameter: "X-Content-Type-Options",
            responseCode: response.status,
            responseTime: 0,
            technicalDetails:
              "The X-Content-Type-Options header is not set, allowing MIME sniffing attacks",
            evidence: "Header not found in response",
            remediation:
              "Add X-Content-Type-Options: nosniff header to all responses",
            cweId: 693,
            cweName: "Protection Mechanism Failure",
          });
        }

        if (!headers["strict-transport-security"]) {
          vulnerabilities.push({
            id: `weak-headers-hsts-${Date.now()}`,
            name: "Missing Strict-Transport-Security Header",
            severity: "medium",
            category: "Security Headers",
            description: "HSTS header is missing, allowing man-in-the-middle attacks",
            cvssScore: 5.9,
            confidence: "high",
            matched: true,
            vulnerableUrl: url,
            httpMethod: "GET",
            parameter: "Strict-Transport-Security",
            responseCode: response.status,
            responseTime: 0,
            technicalDetails:
              "The Strict-Transport-Security header is not set, which allows downgrade attacks",
            evidence: "Header not found in response",
            remediation:
              "Add Strict-Transport-Security: max-age=31536000; includeSubDomains header",
            cweId: 295,
            cweName: "Improper Certificate Validation",
          });
        }
      }
    } catch (error) {
      console.error(`Error scanning ${url}:`, error);
    }

    return vulnerabilities;
  }

  /**
   * Extract domain from URL
   */
  private extractDomain(url: string): string {
    try {
      const urlObj = new URL(url.startsWith("http") ? url : `https://${url}`);
      return urlObj.hostname;
    } catch {
      return url.replace(/^https?:\/\//, "").split("/")[0];
    }
  }
}

export const redTeamScanner = new RedTeamScanner();
