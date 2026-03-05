import axios, { AxiosInstance } from "axios";
import { PathAnalyzer } from "./pathAnalyzer";
import { mapVulnerabilityToCWE, getCWEById } from "./cweDatabase";

interface ScannerConfig {
  timeout: number;
  retries: number;
  followRedirects: boolean;
  userAgent: string;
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

class AdvancedVulnerabilityScanner {
  private client: AxiosInstance;
  private config: ScannerConfig;

  constructor(config: Partial<ScannerConfig> = {}) {
    this.config = {
      timeout: 10000,
      retries: 2,
      followRedirects: true,
      userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
      ...config,
    };

    this.client = axios.create({
      timeout: this.config.timeout,
      maxRedirects: this.config.followRedirects ? 5 : 0,
      headers: {
        "User-Agent": this.config.userAgent,
      },
    });
  }

  /**
   * Verify target is reachable and responsive
   */
  async verifyTarget(targetUrl: string): Promise<boolean> {
    try {
      const response = await this.client.head(targetUrl, { validateStatus: () => true });
      return response.status < 400 || response.status === 401;
    } catch (error) {
      return false;
    }
  }

  /**
   * Test for SQL Injection vulnerabilities
   */
  async testSQLInjection(targetUrl: string): Promise<VulnerabilityFinding | null> {
    try {
      const baseUrl = new URL(targetUrl);
      const params = new URLSearchParams(baseUrl.search);

      let testParam = Array.from(params.keys())[0] || "id";
      const testPayloads = [
        "' OR '1'='1",
        "1' UNION SELECT NULL--",
        "1; DROP TABLE users--",
      ];

      for (const payload of testPayloads) {
        const testUrl = new URL(targetUrl);
        testUrl.searchParams.set(testParam, payload);

        const startTime = Date.now();
        const response = await this.client.get(testUrl.toString(), { validateStatus: () => true });
        const responseTime = Date.now() - startTime;

        const sqlErrorPatterns = [
          /sql syntax/i,
          /mysql_fetch/i,
          /warning.*mysql/i,
          /unclosed quotation mark/i,
          /quoted string not properly terminated/i,
          /ORA-\d+/i,
          /PostgreSQL/i,
        ];

        const hasSQLError = sqlErrorPatterns.some(pattern =>
          pattern.test(response.data)
        );

        if (response.status === 200 && hasSQLError) {
          return {
            id: `sql-injection-${Date.now()}`,
            name: "SQL Injection Vulnerability",
            severity: "critical",
            category: "Injection",
            description: "SQL injection vulnerability detected in query parameter",
            cvssScore: 9.8,
            confidence: "high",
            matched: true,
            vulnerableUrl: targetUrl,
            modifiedUrl: testUrl.toString(),
            payload,
            httpMethod: "GET",
            parameter: testParam,
            responseCode: response.status,
            responseTime,
            technicalDetails: "The application does not properly sanitize user input. SQL commands can be injected to bypass authentication or extract data.",
            evidence: `SQL error patterns detected in response: ${response.data.substring(0, 200)}`,
            remediation: "Use parameterized queries and prepared statements. Implement input validation and use ORM frameworks.",
            cveId: undefined,
          };
        }
      }

      return null;
    } catch (error) {
      return null;
    }
  }

  /**
   * Test for XSS vulnerabilities
   */
  async testXSS(targetUrl: string): Promise<VulnerabilityFinding | null> {
    try {
      const baseUrl = new URL(targetUrl);
      const params = new URLSearchParams(baseUrl.search);
      let testParam = Array.from(params.keys())[0] || "q";

      const xssPayloads = [
        "<script>alert('XSS')</script>",
        "<img src=x onerror=alert('XSS')>",
        "<svg onload=alert('XSS')>",
      ];

      for (const payload of xssPayloads) {
        const testUrl = new URL(targetUrl);
        testUrl.searchParams.set(testParam, payload);

        const startTime = Date.now();
        const response = await this.client.get(testUrl.toString(), { validateStatus: () => true });
        const responseTime = Date.now() - startTime;

        if (response.status === 200 && response.data.includes(payload)) {
          return {
            id: `xss-${Date.now()}`,
            name: "Reflected XSS Vulnerability",
            severity: "high",
            category: "XSS",
            description: "Reflected cross-site scripting vulnerability detected",
            cvssScore: 7.1,
            confidence: "high",
            matched: true,
            vulnerableUrl: targetUrl,
            modifiedUrl: testUrl.toString(),
            payload,
            httpMethod: "GET",
            parameter: testParam,
            responseCode: response.status,
            responseTime,
            technicalDetails: "User input is reflected in the response without proper encoding. Attackers can inject malicious scripts.",
            evidence: `Payload reflected in response: ${payload}`,
            remediation: "Implement output encoding using context-aware encoding. Use templating engines with auto-escaping.",
          };
        }
      }

      return null;
    } catch (error) {
      return null;
    }
  }

  /**
   * Test for Path Traversal vulnerabilities
   */
  async testPathTraversal(targetUrl: string): Promise<VulnerabilityFinding | null> {
    try {
      const baseUrl = new URL(targetUrl);
      const params = new URLSearchParams(baseUrl.search);
      let testParam = Array.from(params.keys())[0] || "file";

      const traversalPayloads = [
        "../../../etc/passwd",
        "..\\..\\..\\windows\\system32\\config\\sam",
      ];

      for (const payload of traversalPayloads) {
        const testUrl = new URL(targetUrl);
        testUrl.searchParams.set(testParam, payload);

        const startTime = Date.now();
        const response = await this.client.get(testUrl.toString(), { validateStatus: () => true });
        const responseTime = Date.now() - startTime;

        const sensitivePatterns = [
          /root:.*:0:0:/,
          /Administrator/,
          /\[drivers\]/,
        ];

        const hasSensitiveContent = sensitivePatterns.some(pattern =>
          pattern.test(response.data)
        );

        if (response.status === 200 && hasSensitiveContent) {
          return {
            id: `path-traversal-${Date.now()}`,
            name: "Path Traversal Vulnerability",
            severity: "high",
            category: "Path Traversal",
            description: "Directory traversal vulnerability detected",
            cvssScore: 7.5,
            confidence: "high",
            matched: true,
            vulnerableUrl: targetUrl,
            modifiedUrl: testUrl.toString(),
            payload,
            httpMethod: "GET",
            parameter: testParam,
            responseCode: response.status,
            responseTime,
            technicalDetails: "The application does not properly validate file paths, allowing access to files outside intended directories.",
            evidence: `Sensitive file content accessible: ${response.data.substring(0, 100)}`,
            remediation: "Implement strict path validation. Use whitelists for allowed files. Avoid user input in file paths.",
          };
        }
      }

      return null;
    } catch (error) {
      return null;
    }
  }

  /**
   * Test for weak security headers
   */
  async testWeakHeaders(targetUrl: string): Promise<VulnerabilityFinding | null> {
    try {
      const response = await this.client.head(targetUrl, { validateStatus: () => true });
      const headers = response.headers;

      const missingHeaders = [];
      const requiredHeaders = [
        "x-frame-options",
        "x-content-type-options",
        "strict-transport-security",
        "content-security-policy",
      ];

      for (const header of requiredHeaders) {
        if (!headers[header]) {
          missingHeaders.push(header);
        }
      }

      if (missingHeaders.length > 0) {
        return {
          id: `weak-headers-${Date.now()}`,
          name: "Missing Security Headers",
          severity: "medium",
          category: "Configuration",
          description: "Critical security headers are missing",
          cvssScore: 5.3,
          confidence: "high",
          matched: true,
          vulnerableUrl: targetUrl,
          httpMethod: "HEAD",
          parameter: "headers",
          responseCode: response.status,
          responseTime: 0,
          technicalDetails: `Missing headers: ${missingHeaders.join(", ")}. These headers help protect against clickjacking, MIME sniffing, and other attacks.`,
          evidence: `Missing: ${missingHeaders.join(", ")}`,
          remediation: "Add security headers: X-Frame-Options: DENY, X-Content-Type-Options: nosniff, HSTS, CSP",
        };
      }

      return null;
    } catch (error) {
      return null;
    }
  }

  /**
   * Test for exposed .git directory
   */
  async testExposedGit(targetUrl: string): Promise<VulnerabilityFinding | null> {
    try {
      const baseUrl = new URL(targetUrl);
      const gitUrl = new URL("/.git/config", baseUrl.origin);

      const response = await this.client.get(gitUrl.toString(), { validateStatus: () => true });

      if (response.status === 200 && response.data.includes("[core]")) {
        return {
          id: `exposed-git-${Date.now()}`,
          name: "Exposed Git Repository",
          severity: "high",
          category: "Information Disclosure",
          description: ".git directory is publicly accessible",
          cvssScore: 7.5,
          confidence: "high",
          matched: true,
          vulnerableUrl: gitUrl.toString(),
          httpMethod: "GET",
          parameter: "path",
          responseCode: response.status,
          responseTime: 0,
          technicalDetails: "The .git directory is accessible, allowing attackers to download the entire repository and access source code.",
          evidence: "Git config file accessible with repository information",
          remediation: "Configure web server to deny access to .git directories. Use .htaccess or web server rules.",
        };
      }

      return null;
    } catch (error) {
      return null;
    }
  }

  /**
   * Enrich finding with CWE and path analysis data
   */
  private enrichWithCWE(finding: VulnerabilityFinding, pathAnalysis: any): VulnerabilityFinding {
    const cweId = mapVulnerabilityToCWE(finding.category.toLowerCase().replace(" ", "-"));
    if (cweId) {
      const cweEntry = getCWEById(cweId);
      if (cweEntry) {
        finding.cweId = cweEntry.id;
        finding.cweName = cweEntry.name;
        finding.cweDescription = cweEntry.description;
        finding.remediation = cweEntry.remediationSteps.join("; ");
      }
    }

    const matchingInjectionPoints = pathAnalysis.injectionPoints.filter(
      (ip: any) => ip.parameter === finding.parameter
    );

    if (matchingInjectionPoints.length > 0) {
      const injectionPoint = matchingInjectionPoints[0];
      finding.injectionPoints = [injectionPoint.parameter];
      finding.attackVectors = injectionPoint.attackVectors;
      finding.pathAnalysis = {
        riskScore: injectionPoint.riskScore,
        parameterLocation: injectionPoint.location,
        parameterType: "string",
      };
    }

    if (pathAnalysis.vulnerabilityChains.length > 0) {
      finding.vulnerabilityChains = pathAnalysis.vulnerabilityChains.map(
        (chain: any) => chain.vulnerabilities.join(" -> ")
      );
    }

    return finding;
  }

  /**
   * Run all security tests on target with path analysis
   */
  async scan(targetUrl: string): Promise<VulnerabilityFinding[]> {
    const findings: VulnerabilityFinding[] = [];

    const isReachable = await this.verifyTarget(targetUrl);
    if (!isReachable) {
      throw new Error("Target URL is not reachable or returned 404/403");
    }

    const pathAnalysis = PathAnalyzer.analyzeURL(targetUrl);

    const [sqlInjection, xss, pathTraversal, weakHeaders, exposedGit] = await Promise.all([
      this.testSQLInjection(targetUrl),
      this.testXSS(targetUrl),
      this.testPathTraversal(targetUrl),
      this.testWeakHeaders(targetUrl),
      this.testExposedGit(targetUrl),
    ]);

    if (sqlInjection) findings.push(this.enrichWithCWE(sqlInjection, pathAnalysis));
    if (xss) findings.push(this.enrichWithCWE(xss, pathAnalysis));
    if (pathTraversal) findings.push(this.enrichWithCWE(pathTraversal, pathAnalysis));
    if (weakHeaders) findings.push(this.enrichWithCWE(weakHeaders, pathAnalysis));
    if (exposedGit) findings.push(this.enrichWithCWE(exposedGit, pathAnalysis));

    return findings;
  }
}

export { AdvancedVulnerabilityScanner, VulnerabilityFinding };
