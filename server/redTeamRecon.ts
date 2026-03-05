/**
 * Red Team Reconnaissance Engine
 * Implements Phase 1-3: Reconnaissance, Subdomain Enumeration, and Endpoint Discovery
 */

import axios from "axios";
import { parse } from "node-html-parser";

export interface SubdomainResult {
  subdomain: string;
  ip?: string;
  isActive: boolean;
  statusCode?: number;
  title?: string;
  technologies?: string[];
}

export interface EndpointResult {
  path: string;
  method: string;
  parameters: string[];
  source: "html" | "javascript" | "api";
  statusCode?: number;
}

export interface ReconnaissanceResult {
  domain: string;
  subdomains: SubdomainResult[];
  endpoints: EndpointResult[];
  ips: string[];
  technologies: string[];
  cloudProviders: string[];
  cdnProviders: string[];
  adminPanels: string[];
  stagingServers: string[];
  apiEndpoints: string[];
  microservices: string[];
  timestamp: number;
}

class ReconnaissanceEngine {
  private timeout = 10000;
  private userAgent =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36";

  /**
   * Phase 1: Complete domain reconnaissance
   */
  async reconnoiterDomain(domain: string): Promise<ReconnaissanceResult> {
    const result: ReconnaissanceResult = {
      domain,
      subdomains: [],
      endpoints: [],
      ips: [],
      technologies: [],
      cloudProviders: [],
      cdnProviders: [],
      adminPanels: [],
      stagingServers: [],
      apiEndpoints: [],
      microservices: [],
      timestamp: Date.now(),
    };

    try {
      // Discover subdomains
      result.subdomains = await this.discoverSubdomains(domain);

      // Discover endpoints
      result.endpoints = await this.discoverEndpoints(domain);

      // Detect technologies
      result.technologies = await this.detectTechnologies(domain);

      // Detect cloud providers
      result.cloudProviders = await this.detectCloudProviders(domain);

      // Detect CDN
      result.cdnProviders = await this.detectCDN(domain);

      // Find admin panels
      result.adminPanels = await this.findAdminPanels(domain);

      // Find staging/dev servers
      result.stagingServers = await this.findStagingServers(domain, result.subdomains);

      // Extract APIs
      result.apiEndpoints = result.endpoints
        .filter((e) => e.path.includes("/api"))
        .map((e) => e.path);

      // Find microservices
      result.microservices = await this.findMicroservices(domain, result.subdomains);

      return result;
    } catch (error) {
      console.error("Reconnaissance error:", error);
      return result;
    }
  }

  /**
   * Phase 2: Deep subdomain enumeration
   */
  private async discoverSubdomains(domain: string): Promise<SubdomainResult[]> {
    const subdomains: SubdomainResult[] = [];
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
      "shop",
      "store",
      "app",
      "mobile",
      "dashboard",
      "panel",
      "console",
      "backend",
      "frontend",
      "server",
      "service",
      "gateway",
      "auth",
      "login",
      "account",
      "user",
      "profile",
      "api-v1",
      "api-v2",
      "v1",
      "v2",
      "v3",
      "internal",
      "private",
      "secure",
      "vpn",
      "proxy",
      "cache",
      "db",
      "database",
      "backup",
      "archive",
      "old",
      "legacy",
      "beta",
      "alpha",
      "rc",
      "staging-api",
      "dev-api",
      "test-api",
      "sandbox",
      "demo",
    ];

    for (const sub of commonSubdomains) {
      const fullDomain = `${sub}.${domain}`;
      try {
        const response = await axios.head(`https://${fullDomain}`, {
          timeout: this.timeout,
          validateStatus: () => true,
        });

        if (response.status !== 404 && response.status !== 0) {
          subdomains.push({
            subdomain: fullDomain,
            isActive: true,
            statusCode: response.status,
          });
        }
      } catch {
        // Subdomain not found or timeout
      }
    }

    return subdomains;
  }

  /**
   * Phase 3: Endpoint discovery from HTML and JavaScript
   */
  private async discoverEndpoints(domain: string): Promise<EndpointResult[]> {
    const endpoints: EndpointResult[] = [];

    try {
      const response = await axios.get(`https://${domain}`, {
        timeout: this.timeout,
        headers: { "User-Agent": this.userAgent },
        validateStatus: () => true,
      });

      if (response.status === 200) {
        // Extract from HTML
        const htmlEndpoints = this.extractEndpointsFromHTML(response.data);
        endpoints.push(...htmlEndpoints);

        // Extract from JavaScript
        const jsEndpoints = this.extractEndpointsFromJS(response.data);
        endpoints.push(...jsEndpoints);
      }
    } catch {
      // Error fetching domain
    }

    return endpoints;
  }

  /**
   * Extract endpoints from HTML
   */
  private extractEndpointsFromHTML(html: string): EndpointResult[] {
    const endpoints: EndpointResult[] = [];

    try {
      const root = parse(html);

      // Extract from form actions
      const forms = root.querySelectorAll("form");
      forms.forEach((form: any) => {
        const action = form.getAttribute("action");
        const method = form.getAttribute("method") || "GET";
        if (action) {
          const params = root.querySelectorAll("input");
          const paramNames = params.map((p: any) => p.getAttribute("name")).filter(Boolean);

          endpoints.push({
            path: action,
            method: method.toUpperCase(),
            parameters: paramNames as string[],
            source: "html",
          });
        }
      });

      // Extract from links
      const links = root.querySelectorAll("a");
      links.forEach((link: any) => {
        const href = link.getAttribute("href");
        if (href && !href.startsWith("http") && !href.startsWith("#")) {
          endpoints.push({
            path: href,
            method: "GET",
            parameters: [],
            source: "html",
          });
        }
      });
    } catch {
      // Parsing error
    }

    return endpoints;
  }

  /**
   * Extract endpoints from JavaScript
   */
  private extractEndpointsFromJS(html: string): EndpointResult[] {
    const endpoints: EndpointResult[] = [];

    // Extract API endpoints from JavaScript
    const apiPattern = /["']\/api\/[^"']+["']/g;
    const matches = html.match(apiPattern);

    if (matches) {
      matches.forEach((match) => {
        const path = match.replace(/["']/g, "");
        endpoints.push({
          path,
          method: "GET",
          parameters: [],
          source: "javascript",
        });
      });
    }

    return endpoints;
  }

  /**
   * Detect technologies used
   */
  private async detectTechnologies(domain: string): Promise<string[]> {
    const technologies: string[] = [];

    try {
      const response = await axios.get(`https://${domain}`, {
        timeout: this.timeout,
        headers: { "User-Agent": this.userAgent },
        validateStatus: () => true,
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
      if (html.includes("Next.js")) technologies.push("Next.js");
      if (html.includes("React")) technologies.push("React");
      if (html.includes("Vue")) technologies.push("Vue");
      if (html.includes("Angular")) technologies.push("Angular");
      if (html.includes("WordPress")) technologies.push("WordPress");
      if (html.includes("Drupal")) technologies.push("Drupal");
      if (html.includes("Magento")) technologies.push("Magento");
    } catch {
      // Error detecting technologies
    }

    return Array.from(new Set(technologies));
  }

  /**
   * Detect cloud providers
   */
  private async detectCloudProviders(domain: string): Promise<string[]> {
    const providers: string[] = [];

    try {
      const response = await axios.get(`https://${domain}`, {
        timeout: this.timeout,
        validateStatus: () => true,
      });

      const headers = response.headers;

      // AWS detection
      if (headers["x-amz-cf-id"] || headers["x-amz-cf-pop"]) {
        providers.push("AWS CloudFront");
      }

      // Azure detection
      if (headers["x-azure-ref"]) {
        providers.push("Microsoft Azure");
      }

      // Google Cloud detection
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
      const response = await axios.get(`https://${domain}`, {
        timeout: this.timeout,
        validateStatus: () => true,
      });

      const headers = response.headers;

      // CDN detection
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
      "/control-panel",
      "/cp",
      "/wp-admin",
      "/administrator",
      "/phpmyadmin",
      "/cpanel",
      "/plesk",
    ];

    const found: string[] = [];

    for (const path of adminPaths) {
      try {
        const response = await axios.head(`https://${domain}${path}`, {
          timeout: this.timeout,
          validateStatus: () => true,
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
   * Find staging/dev servers
   */
  private async findStagingServers(
    domain: string,
    subdomains: SubdomainResult[]
  ): Promise<string[]> {
    const stagingKeywords = ["staging", "dev", "test", "beta", "alpha"];
    const stagingServers: string[] = [];

    for (const sub of subdomains) {
      for (const keyword of stagingKeywords) {
        if (sub.subdomain.includes(keyword)) {
          stagingServers.push(sub.subdomain);
        }
      }
    }

    return stagingServers;
  }

  /**
   * Find microservices
   */
  private async findMicroservices(
    domain: string,
    subdomains: SubdomainResult[]
  ): Promise<string[]> {
    const microserviceKeywords = [
      "service",
      "api",
      "gateway",
      "auth",
      "user",
      "product",
      "order",
      "payment",
      "notification",
    ];

    const microservices: string[] = [];

    for (const sub of subdomains) {
      for (const keyword of microserviceKeywords) {
        if (sub.subdomain.includes(keyword)) {
          microservices.push(sub.subdomain);
        }
      }
    }

    return microservices;
  }
}

export const reconnaissanceEngine = new ReconnaissanceEngine();
