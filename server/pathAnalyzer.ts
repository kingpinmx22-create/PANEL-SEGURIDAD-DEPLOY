import { mapVulnerabilityToCWE, getCWEById } from "./cweDatabase";

/**
 * Represents a parameter found in a URL
 */
export interface URLParameter {
  name: string;
  location: "query" | "path" | "header" | "body" | "cookie";
  value?: string;
  type: "string" | "number" | "boolean" | "array";
  vulnerabilityPatterns: string[];
}

/**
 * Represents a path segment in a URL
 */
export interface PathSegment {
  segment: string;
  isParameter: boolean;
  parameterName?: string;
  vulnerabilityRisk: "high" | "medium" | "low" | "none";
}

/**
 * Represents analyzed path information
 */
export interface PathAnalysis {
  originalUrl: string;
  protocol: string;
  domain: string;
  port?: number;
  pathSegments: PathSegment[];
  parameters: URLParameter[];
  injectionPoints: InjectionPoint[];
  vulnerabilityChains: VulnerabilityChain[];
  riskScore: number;
}

/**
 * Represents an injection point
 */
export interface InjectionPoint {
  parameter: string;
  location: string;
  vulnerabilityTypes: string[];
  cweIds: number[];
  riskScore: number;
  attackVectors: string[];
}

/**
 * Represents a chain of vulnerabilities
 */
export interface VulnerabilityChain {
  vulnerabilities: string[];
  cweIds: number[];
  exploitationPath: string;
  combinedRiskScore: number;
}

/**
 * Common parameter names that are vulnerable to injection
 */
const VULNERABLE_PARAMETERS = [
  "id",
  "user_id",
  "product_id",
  "search",
  "q",
  "query",
  "filter",
  "sort",
  "page",
  "limit",
  "offset",
  "category",
  "tag",
  "name",
  "email",
  "username",
  "password",
  "token",
  "api_key",
  "redirect",
  "return_url",
  "next",
  "url",
  "file",
  "path",
  "directory",
  "cmd",
  "command",
  "exec",
  "system",
  "eval",
  "code",
  "expression",
  "template",
  "format",
  "callback",
  "function",
  "method",
  "action",
  "type",
  "mode",
  "view",
  "lang",
  "language",
  "locale",
  "country",
  "region",
  "version",
  "format",
  "output",
  "response",
];

/**
 * Path Analysis Engine
 */
export class PathAnalyzer {
  /**
   * Analyze a URL for vulnerabilities
   */
  static analyzeURL(url: string): PathAnalysis {
    const urlObj = new URL(url);
    const pathSegments = this.parsePathSegments(urlObj.pathname);
    const parameters = this.extractParameters(urlObj);
    const injectionPoints = this.identifyInjectionPoints(parameters);
    const vulnerabilityChains = this.analyzeVulnerabilityChains(injectionPoints);
    const riskScore = this.calculateRiskScore(injectionPoints, vulnerabilityChains);

    return {
      originalUrl: url,
      protocol: urlObj.protocol.replace(":", ""),
      domain: urlObj.hostname || "",
      port: urlObj.port ? parseInt(urlObj.port) : undefined,
      pathSegments,
      parameters,
      injectionPoints,
      vulnerabilityChains,
      riskScore,
    };
  }

  /**
   * Parse URL path into segments
   */
  private static parsePathSegments(pathname: string): PathSegment[] {
    const segments = pathname.split("/").filter(s => s.length > 0);

    return segments.map(segment => {
      const isParameter = /^[{:]/.test(segment) || /^\d+$/.test(segment);
      const parameterName = isParameter ? segment.replace(/[{}:]/g, "") : undefined;
      const vulnerabilityRisk = this.assessSegmentRisk(segment);

      return {
        segment,
        isParameter,
        parameterName,
        vulnerabilityRisk,
      };
    });
  }

  /**
   * Extract parameters from URL
   */
  private static extractParameters(urlObj: URL): URLParameter[] {
    const parameters: URLParameter[] = [];

    // Query parameters
    urlObj.searchParams.forEach((value, name) => {
      parameters.push({
        name,
        location: "query",
        value,
        type: this.inferParameterType(value),
        vulnerabilityPatterns: this.detectVulnerabilityPatterns(name, value),
      });
    });

    // Path parameters (from pathname)
    const pathParams = this.extractPathParameters(urlObj.pathname);
    parameters.push(...pathParams);

    return parameters;
  }

  /**
   * Extract parameters from URL path
   */
  private static extractPathParameters(pathname: string): URLParameter[] {
    const parameters: URLParameter[] = [];
    const segments = pathname.split("/").filter(s => s.length > 0);

    segments.forEach((segment, index) => {
      if (/^\d+$/.test(segment) || /^[a-f0-9-]{36}$/.test(segment)) {
        // Likely an ID or UUID
        parameters.push({
          name: `path_param_${index}`,
          location: "path",
          value: segment,
          type: this.inferParameterType(segment),
          vulnerabilityPatterns: this.detectVulnerabilityPatterns(`path_param_${index}`, segment),
        });
      }
    });

    return parameters;
  }

  /**
   * Infer parameter type
   */
  private static inferParameterType(value: string): "string" | "number" | "boolean" | "array" {
    if (/^\d+$/.test(value)) return "number";
    if (value === "true" || value === "false") return "boolean";
    if (value.includes(",")) return "array";
    return "string";
  }

  /**
   * Detect vulnerability patterns in parameter
   */
  private static detectVulnerabilityPatterns(name: string, value: string): string[] {
    const patterns: string[] = [];

    // Check parameter name for vulnerability indicators
    const lowerName = name.toLowerCase();

    if (VULNERABLE_PARAMETERS.some(param => lowerName.includes(param))) {
      if (lowerName.includes("id") || lowerName.includes("user")) patterns.push("IDOR");
      if (lowerName.includes("search") || lowerName.includes("q")) patterns.push("SQL_INJECTION");
      if (lowerName.includes("url") || lowerName.includes("redirect")) patterns.push("OPEN_REDIRECT");
      if (lowerName.includes("file") || lowerName.includes("path")) patterns.push("PATH_TRAVERSAL");
      if (lowerName.includes("cmd") || lowerName.includes("exec")) patterns.push("COMMAND_INJECTION");
      if (lowerName.includes("eval") || lowerName.includes("code")) patterns.push("CODE_INJECTION");
      if (lowerName.includes("template")) patterns.push("TEMPLATE_INJECTION");
      if (lowerName.includes("api_key") || lowerName.includes("token")) patterns.push("INFORMATION_DISCLOSURE");
    }

    // Check value for vulnerability indicators
    if (value.includes("'") || value.includes('"') || value.includes(";")) patterns.push("SQL_INJECTION");
    if (value.includes("<") || value.includes(">") || value.includes("script")) patterns.push("XSS");
    if (value.includes("../") || value.includes("..\\")) patterns.push("PATH_TRAVERSAL");
    if (value.includes("http://") || value.includes("https://")) patterns.push("OPEN_REDIRECT");
    if (value.includes("${") || value.includes("#{") || value.includes("%{")) patterns.push("EXPRESSION_INJECTION");

    return Array.from(new Set(patterns));
  }

  /**
   * Assess risk level of a path segment
   */
  private static assessSegmentRisk(segment: string): "high" | "medium" | "low" | "none" {
    const lowerSegment = segment.toLowerCase();

    // High risk segments
    if (["admin", "api", "internal", "private", "secret", "config"].some(s => lowerSegment.includes(s))) {
      return "high";
    }

    // Medium risk segments
    if (["user", "profile", "account", "settings", "data", "file"].some(s => lowerSegment.includes(s))) {
      return "medium";
    }

    // Low risk segments
    if (["public", "static", "assets", "images", "css", "js"].some(s => lowerSegment.includes(s))) {
      return "low";
    }

    return "none";
  }

  /**
   * Identify injection points
   */
  private static identifyInjectionPoints(parameters: URLParameter[]): InjectionPoint[] {
    return parameters
      .filter(param => param.vulnerabilityPatterns.length > 0)
      .map(param => {
        const cweIds = param.vulnerabilityPatterns
          .map(pattern => mapVulnerabilityToCWE(pattern))
          .filter((id): id is number => id !== undefined);

        return {
          parameter: param.name,
          location: param.location,
          vulnerabilityTypes: param.vulnerabilityPatterns,
          cweIds,
          riskScore: this.calculateInjectionPointRisk(param),
          attackVectors: this.generateAttackVectors(param),
        };
      });
  }

  /**
   * Calculate injection point risk score
   */
  private static calculateInjectionPointRisk(param: URLParameter): number {
    let score = 0;

    // Base score by parameter type
    if (param.type === "number") score += 20;
    if (param.type === "string") score += 40;
    if (param.type === "array") score += 30;

    // Vulnerability pattern multiplier
    score *= (1 + param.vulnerabilityPatterns.length * 0.1);

    // Location multiplier
    if (param.location === "query") score *= 1.2;
    if (param.location === "path") score *= 1.1;
    if (param.location === "body") score *= 1.3;
    if (param.location === "header") score *= 0.8;

    return Math.min(100, Math.round(score));
  }

  /**
   * Generate attack vectors for a parameter
   */
  private static generateAttackVectors(param: URLParameter): string[] {
    const vectors: string[] = [];

    if (param.vulnerabilityPatterns.includes("SQL_INJECTION")) {
      vectors.push("' OR '1'='1");
      vectors.push("1' UNION SELECT NULL--");
      vectors.push("'; DROP TABLE users; --");
    }

    if (param.vulnerabilityPatterns.includes("XSS")) {
      vectors.push("<script>alert('XSS')</script>");
      vectors.push("<img src=x onerror=alert('XSS')>");
      vectors.push("<svg onload=alert('XSS')>");
    }

    if (param.vulnerabilityPatterns.includes("PATH_TRAVERSAL")) {
      vectors.push("../../../etc/passwd");
      vectors.push("..\\..\\..\\windows\\system32\\config\\sam");
    }

    if (param.vulnerabilityPatterns.includes("COMMAND_INJECTION")) {
      vectors.push("; id");
      vectors.push("| whoami");
      vectors.push("& ipconfig");
    }

    if (param.vulnerabilityPatterns.includes("OPEN_REDIRECT")) {
      vectors.push("http://attacker.com");
      vectors.push("//attacker.com");
      vectors.push("javascript:alert('XSS')");
    }

    return vectors;
  }

  /**
   * Analyze vulnerability chains
   */
  private static analyzeVulnerabilityChains(injectionPoints: InjectionPoint[]): VulnerabilityChain[] {
    const chains: VulnerabilityChain[] = [];

    // Check for common vulnerability chains
    const vulnTypes = injectionPoints.flatMap(ip => ip.vulnerabilityTypes);
    const uniqueVulns = Array.from(new Set(vulnTypes));

    // SQL Injection + Authentication Bypass
    if (uniqueVulns.includes("SQL_INJECTION")) {
      chains.push({
        vulnerabilities: ["SQL_INJECTION", "AUTHENTICATION_BYPASS"],
        cweIds: [89, 287],
        exploitationPath: "Inject SQL to bypass login and gain unauthorized access",
        combinedRiskScore: 95,
      });
    }

    // XSS + Session Hijacking
    if (uniqueVulns.includes("XSS")) {
      chains.push({
        vulnerabilities: ["XSS", "SESSION_HIJACKING"],
        cweIds: [79, 352],
        exploitationPath: "Inject XSS to steal session cookies and hijack user accounts",
        combinedRiskScore: 90,
      });
    }

    // Path Traversal + Information Disclosure
    if (uniqueVulns.includes("PATH_TRAVERSAL")) {
      chains.push({
        vulnerabilities: ["PATH_TRAVERSAL", "INFORMATION_DISCLOSURE"],
        cweIds: [22, 200],
        exploitationPath: "Use path traversal to access sensitive files and extract data",
        combinedRiskScore: 85,
      });
    }

    // IDOR + Privilege Escalation
    if (uniqueVulns.includes("IDOR")) {
      chains.push({
        vulnerabilities: ["IDOR", "PRIVILEGE_ESCALATION"],
        cweIds: [639, 269],
        exploitationPath: "Modify user IDs to access other users' resources and escalate privileges",
        combinedRiskScore: 80,
      });
    }

    return chains;
  }

  /**
   * Calculate overall risk score
   */
  private static calculateRiskScore(injectionPoints: InjectionPoint[], vulnerabilityChains: VulnerabilityChain[]): number {
    let score = 0;

    // Sum injection point scores
    if (injectionPoints.length > 0) {
      score = injectionPoints.reduce((sum, ip) => sum + ip.riskScore, 0) / injectionPoints.length;
    }

    // Increase score if chains exist
    if (vulnerabilityChains.length > 0) {
      score = Math.min(100, score * 1.2);
    }

    return Math.round(score);
  }

  /**
   * Generate path analysis report
   */
  static generateReport(analysis: PathAnalysis): string {
    let report = `# Path Analysis Report\n\n`;
    report += `**URL:** ${analysis.originalUrl}\n`;
    report += `**Risk Score:** ${analysis.riskScore}/100\n\n`;

    report += `## Path Structure\n`;
    report += `- Protocol: ${analysis.protocol}\n`;
    report += `- Domain: ${analysis.domain}\n`;
    if (analysis.port) report += `- Port: ${analysis.port}\n`;
    report += `- Path Segments: ${analysis.pathSegments.length}\n\n`;

    report += `## Parameters Found\n`;
    analysis.parameters.forEach(param => {
      report += `- **${param.name}** (${param.location}): ${param.vulnerabilityPatterns.join(", ") || "No patterns"}\n`;
    });
    report += `\n`;

    report += `## Injection Points\n`;
    analysis.injectionPoints.forEach(ip => {
      report += `- **${ip.parameter}** - Risk: ${ip.riskScore}/100\n`;
      report += `  - Types: ${ip.vulnerabilityTypes.join(", ")}\n`;
      report += `  - CWE IDs: ${ip.cweIds.join(", ")}\n`;
    });
    report += `\n`;

    report += `## Vulnerability Chains\n`;
    analysis.vulnerabilityChains.forEach(chain => {
      report += `- ${chain.vulnerabilities.join(" → ")} (Risk: ${chain.combinedRiskScore}/100)\n`;
      report += `  - ${chain.exploitationPath}\n`;
    });

    return report;
  }
}

export default PathAnalyzer;
