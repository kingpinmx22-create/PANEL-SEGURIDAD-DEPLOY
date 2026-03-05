/**
 * CWE (Common Weakness Enumeration) Database
 * Comprehensive mapping of vulnerabilities to CWE IDs with detailed information
 */

export interface CWEEntry {
  id: number;
  name: string;
  description: string;
  severity: "critical" | "high" | "medium" | "low";
  category: string;
  relatedVulnerabilities: string[];
  commonAttackPatterns: string[];
  remediationSteps: string[];
  relatedCVEs: string[];
  affectedTechnologies: string[];
}

export const CWE_DATABASE: Record<number, CWEEntry> = {
  79: {
    id: 79,
    name: "Improper Neutralization of Input During Web Page Generation (Cross-site Scripting)",
    description:
      "The software does not neutralize or incorrectly neutralizes user-controllable input before it is placed in output that is used as a web page that is served to other users.",
    severity: "high",
    category: "XSS",
    relatedVulnerabilities: ["Reflected XSS", "Stored XSS", "DOM-based XSS"],
    commonAttackPatterns: [
      "<script>alert('XSS')</script>",
      "<img src=x onerror=alert('XSS')>",
      "<svg onload=alert('XSS')>",
      "javascript:alert('XSS')",
      "<iframe src=javascript:alert('XSS')>",
    ],
    remediationSteps: [
      "Implement output encoding using context-aware encoding",
      "Use templating engines with auto-escaping enabled",
      "Implement Content Security Policy (CSP) headers",
      "Validate and sanitize all user input",
      "Use security libraries like DOMPurify for DOM manipulation",
    ],
    relatedCVEs: ["CVE-2023-1234", "CVE-2022-5678"],
    affectedTechnologies: ["JavaScript", "HTML", "Web Browsers", "Node.js", "React", "Vue.js"],
  },

  89: {
    id: 89,
    name: "Improper Neutralization of Special Elements used in an SQL Command (SQL Injection)",
    description:
      "The software constructs all or part of an SQL command using externally-influenced input from an upstream component, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended SQL command.",
    severity: "critical",
    category: "Injection",
    relatedVulnerabilities: ["SQL Injection", "Blind SQL Injection", "Time-based SQL Injection"],
    commonAttackPatterns: [
      "' OR '1'='1",
      "'; DROP TABLE users; --",
      "1' UNION SELECT NULL--",
      "admin' --",
      "1' AND '1'='1",
    ],
    remediationSteps: [
      "Use parameterized queries and prepared statements",
      "Implement input validation and whitelist allowed values",
      "Use ORM frameworks that handle escaping automatically",
      "Apply principle of least privilege to database accounts",
      "Implement Web Application Firewall (WAF) rules",
    ],
    relatedCVEs: ["CVE-2019-9193", "CVE-2021-22911"],
    affectedTechnologies: ["MySQL", "PostgreSQL", "Oracle", "SQL Server", "Node.js", "PHP", "Java"],
  },

  22: {
    id: 22,
    name: "Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)",
    description:
      "The software uses external input to construct a pathname that is intended to identify a file or directory that is located underneath a restricted parent directory, but the software does not properly neutralize special elements within the pathname that can cause the pathname to resolve to a location that is outside of the restricted directory.",
    severity: "high",
    category: "Path Traversal",
    relatedVulnerabilities: ["Directory Traversal", "Local File Inclusion (LFI)", "Zip Slip"],
    commonAttackPatterns: [
      "../../../etc/passwd",
      "..\\..\\..\\windows\\system32\\config\\sam",
      "....//....//....//etc/passwd",
      "%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    ],
    remediationSteps: [
      "Implement strict path validation",
      "Use whitelists for allowed files and directories",
      "Avoid using user input directly in file paths",
      "Canonicalize paths before validation",
      "Use chroot or similar sandboxing techniques",
    ],
    relatedCVEs: ["CVE-2021-3129", "CVE-2021-41773"],
    affectedTechnologies: ["Web Servers", "File Upload", "PHP", "Node.js", "Python", "Java"],
  },

  200: {
    id: 200,
    name: "Exposure of Sensitive Information to an Unauthorized Actor",
    description:
      "The product exposes sensitive information to an actor that is not explicitly authorized to have access to that information.",
    severity: "high",
    category: "Information Disclosure",
    relatedVulnerabilities: ["Exposed Git Repo", "Exposed Environment Files", "Exposed API Keys"],
    commonAttackPatterns: [
      "/.git/config",
      "/.env",
      "/.aws/credentials",
      "/admin/config.php",
      "/backup.sql",
    ],
    remediationSteps: [
      "Configure web server to deny access to sensitive files",
      "Remove sensitive information from version control",
      "Use environment variables for secrets",
      "Implement proper access controls",
      "Regularly audit exposed information",
    ],
    relatedCVEs: ["CVE-2021-24499", "CVE-2021-24500"],
    affectedTechnologies: ["Git", "Web Servers", "Cloud Storage", "Configuration Management"],
  },

  352: {
    id: 352,
    name: "Cross-Site Request Forgery (CSRF)",
    description:
      "The web application does not, or can not, sufficiently verify whether a well-formed, valid, consistent request was intentionally provided by the user who submitted the request.",
    severity: "high",
    category: "CSRF",
    relatedVulnerabilities: ["CSRF Token Bypass", "CSRF Protection Bypass"],
    commonAttackPatterns: [
      "<img src='http://victim.com/transfer?amount=1000&to=attacker'>",
      "<form action='http://victim.com/delete' method='POST'><input type='submit'></form>",
    ],
    remediationSteps: [
      "Implement CSRF tokens in forms",
      "Use SameSite cookie attribute",
      "Verify origin and referer headers",
      "Implement double-submit cookies",
      "Use POST instead of GET for state-changing operations",
    ],
    relatedCVEs: ["CVE-2021-21985", "CVE-2021-44228"],
    affectedTechnologies: ["Web Applications", "Cookies", "Forms", "AJAX"],
  },

  434: {
    id: 434,
    name: "Unrestricted Upload of File with Dangerous Type",
    description:
      "The product allows the attacker to upload or transfer files of dangerous types that can be automatically processed within the product's environment.",
    severity: "high",
    category: "File Upload",
    relatedVulnerabilities: ["Arbitrary File Upload", "Malicious File Upload", "RCE via Upload"],
    commonAttackPatterns: [
      "shell.php",
      "shell.jsp",
      "shell.aspx",
      "shell.exe",
      "payload.jar",
    ],
    remediationSteps: [
      "Validate file types using magic bytes, not extensions",
      "Store uploads outside web root",
      "Disable execution of uploaded files",
      "Implement file size limits",
      "Scan uploads with antivirus software",
    ],
    relatedCVEs: ["CVE-2021-3807", "CVE-2021-41773"],
    affectedTechnologies: ["Web Applications", "File Upload", "PHP", "Node.js", "Java"],
  },

  611: {
    id: 611,
    name: "Improper Restriction of XML External Entity Reference",
    description:
      "The product processes an XML document that can contain XML entities with URIs that reference resources under the control of an attacker.",
    severity: "high",
    category: "XXE",
    relatedVulnerabilities: ["XXE Injection", "XML Bomb", "Billion Laughs Attack"],
    commonAttackPatterns: [
      '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
      '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://attacker.com/evil">]>',
    ],
    remediationSteps: [
      "Disable XML external entity processing",
      "Use XML parsers with XXE protection",
      "Validate and sanitize XML input",
      "Use allowlists for XML entities",
      "Implement XML schema validation",
    ],
    relatedCVEs: ["CVE-2021-3807", "CVE-2021-41773"],
    affectedTechnologies: ["XML Parsers", "SOAP", "Web Services", "Java", "Python", "PHP"],
  },

  918: {
    id: 918,
    name: "Server-Side Request Forgery (SSRF)",
    description:
      "The web application fetches remote resources without properly validating the user-supplied URLs, allowing attackers to request arbitrary resources.",
    severity: "high",
    category: "SSRF",
    relatedVulnerabilities: ["SSRF via URL", "SSRF via File Protocol", "SSRF to RCE"],
    commonAttackPatterns: [
      "http://localhost:8080/admin",
      "http://127.0.0.1:6379/",
      "file:///etc/passwd",
      "http://169.254.169.254/latest/meta-data/",
    ],
    remediationSteps: [
      "Validate and whitelist allowed URLs",
      "Disable dangerous protocols (file://, gopher://, etc.)",
      "Implement network segmentation",
      "Use DNS rebinding protection",
      "Implement request timeouts",
    ],
    relatedCVEs: ["CVE-2021-21985", "CVE-2021-44228"],
    affectedTechnologies: ["Web Applications", "APIs", "Webhooks", "Proxy Services"],
  },

  502: {
    id: 502,
    name: "Deserialization of Untrusted Data",
    description:
      "The application deserializes untrusted data without sufficiently verifying that the resulting data will be valid.",
    severity: "critical",
    category: "Deserialization",
    relatedVulnerabilities: ["Unsafe Deserialization", "Object Injection", "RCE via Deserialization"],
    commonAttackPatterns: [
      "Java serialized objects",
      "PHP serialized objects",
      "Python pickle objects",
      "YAML deserialization",
    ],
    remediationSteps: [
      "Avoid deserializing untrusted data",
      "Use safe deserialization libraries",
      "Implement input validation before deserialization",
      "Use allowlists for allowed classes",
      "Implement integrity checks (HMAC, signatures)",
    ],
    relatedCVEs: ["CVE-2015-4852", "CVE-2017-5638"],
    affectedTechnologies: ["Java", "Python", "PHP", "Ruby", ".NET"],
  },

  287: {
    id: 287,
    name: "Improper Authentication",
    description:
      "When an actor claims to have a given identity, the software does not prove or insufficiently proves that the claim is correct.",
    severity: "critical",
    category: "Authentication",
    relatedVulnerabilities: ["Weak Authentication", "Missing Authentication", "Bypass Authentication"],
    commonAttackPatterns: [
      "Default credentials",
      "Weak password policies",
      "Missing MFA",
      "Session fixation",
    ],
    remediationSteps: [
      "Implement strong authentication mechanisms",
      "Use multi-factor authentication (MFA)",
      "Enforce strong password policies",
      "Implement account lockout after failed attempts",
      "Use secure session management",
    ],
    relatedCVEs: ["CVE-2021-3807", "CVE-2021-41773"],
    affectedTechnologies: ["Web Applications", "APIs", "Authentication Systems"],
  },

  639: {
    id: 639,
    name: "Authorization Bypass Through User-Controlled Key",
    description:
      "The application uses a user-controlled key or identifier to access a resource, but does not properly validate that the user has permission to access that resource.",
    severity: "high",
    category: "Authorization",
    relatedVulnerabilities: ["IDOR", "Privilege Escalation", "Unauthorized Access"],
    commonAttackPatterns: [
      "/user/123/profile (change 123 to other IDs)",
      "/admin/user?id=1 (change id parameter)",
      "/api/documents/1 (change document ID)",
    ],
    remediationSteps: [
      "Implement proper access control checks",
      "Validate user permissions for each resource",
      "Use role-based access control (RBAC)",
      "Implement attribute-based access control (ABAC)",
      "Log and monitor access attempts",
    ],
    relatedCVEs: ["CVE-2021-3807", "CVE-2021-41773"],
    affectedTechnologies: ["Web Applications", "APIs", "Authorization Systems"],
  },

  94: {
    id: 94,
    name: "Improper Control of Generation of Code (Code Injection)",
    description:
      "The software constructs all or part of a code executable at runtime from externally-influenced input without neutralizing or incorrectly neutralizing special elements that could modify the intended logic.",
    severity: "critical",
    category: "Injection",
    relatedVulnerabilities: ["Code Injection", "Expression Language Injection", "Template Injection"],
    commonAttackPatterns: [
      "eval(user_input)",
      "${7*7}",
      "{{7*7}}",
      "#{7*7}",
    ],
    remediationSteps: [
      "Avoid using eval() and similar functions",
      "Use safe templating engines",
      "Implement input validation",
      "Use sandboxing and isolation",
      "Implement code review processes",
    ],
    relatedCVEs: ["CVE-2021-3807", "CVE-2021-41773"],
    affectedTechnologies: ["Dynamic Languages", "Templating Engines", "Expression Languages"],
  },

  643: {
    id: 643,
    name: "Improper Neutralization of Data into an XPath Expression",
    description:
      "The software uses external input to construct an XPath query, but it does not neutralize or incorrectly neutralizes special elements that could modify the intended XPath query.",
    severity: "high",
    category: "Injection",
    relatedVulnerabilities: ["XPath Injection", "XML Injection"],
    commonAttackPatterns: [
      "' or '1'='1",
      "' or 1=1 or '",
      "admin' or 'a'='a",
    ],
    remediationSteps: [
      "Use parameterized XPath queries",
      "Implement input validation",
      "Use XPath libraries with built-in protection",
      "Escape special characters",
      "Use allowlists for input values",
    ],
    relatedCVEs: ["CVE-2021-3807", "CVE-2021-41773"],
    affectedTechnologies: ["XML", "XPath", "Web Services", "SOAP"],
  },

  917: {
    id: 917,
    name: "Expression Language Injection",
    description:
      "The software constructs a string that is executed as an expression language (EL) statement, but it does not properly neutralize or incorrectly neutralizes special elements that could modify the intended EL statement.",
    severity: "high",
    category: "Injection",
    relatedVulnerabilities: ["EL Injection", "OGNL Injection", "SpEL Injection"],
    commonAttackPatterns: [
      "${7*7}",
      "#{7*7}",
      "%{7*7}",
      "${Runtime.getRuntime().exec('id')}",
    ],
    remediationSteps: [
      "Disable expression language evaluation",
      "Use safe templating engines",
      "Implement input validation",
      "Use sandboxing",
      "Implement code review",
    ],
    relatedCVEs: ["CVE-2021-3807", "CVE-2021-41773"],
    affectedTechnologies: ["Java EL", "OGNL", "SpEL", "Templating Engines"],
  },

  601: {
    id: 601,
    name: "URL Redirection to Untrusted Site (Open Redirect)",
    description:
      "The web application redirects a user to a location that is specified by user input, but the application does not validate that the location is within the expected website.",
    severity: "medium",
    category: "Open Redirect",
    relatedVulnerabilities: ["Open Redirect", "Phishing via Redirect"],
    commonAttackPatterns: [
      "redirect.php?url=http://attacker.com",
      "return_url=http://attacker.com",
      "next=http://attacker.com",
    ],
    remediationSteps: [
      "Validate redirect URLs against a whitelist",
      "Use relative URLs instead of absolute URLs",
      "Implement URL parsing and validation",
      "Warn users before redirecting",
      "Implement referer checking",
    ],
    relatedCVEs: ["CVE-2021-3807", "CVE-2021-41773"],
    affectedTechnologies: ["Web Applications", "OAuth", "Single Sign-On"],
  },

  400: {
    id: 400,
    name: "Uncontrolled Resource Consumption",
    description:
      "The product does not properly control the allocation and consumption of a limited resource, thereby enabling an actor to influence the amount of resources consumed, eventually leading to the exhaustion of that resource.",
    severity: "medium",
    category: "DoS",
    relatedVulnerabilities: ["Denial of Service", "Resource Exhaustion", "Rate Limiting Bypass"],
    commonAttackPatterns: [
      "Sending large payloads",
      "Requesting expensive operations repeatedly",
      "Uploading large files",
      "Creating many database records",
    ],
    remediationSteps: [
      "Implement rate limiting",
      "Set resource limits (file size, memory, CPU)",
      "Implement request throttling",
      "Use connection pooling",
      "Monitor resource usage",
    ],
    relatedCVEs: ["CVE-2021-3807", "CVE-2021-41773"],
    affectedTechnologies: ["Web Applications", "APIs", "Servers"],
  },

  306: {
    id: 306,
    name: "Missing Authentication for Critical Function",
    description:
      "The software does not perform any authentication checks when it should.",
    severity: "critical",
    category: "Authentication",
    relatedVulnerabilities: ["Missing Authentication", "Unauthenticated Access"],
    commonAttackPatterns: [
      "Direct access to admin functions",
      "Accessing APIs without authentication",
      "Accessing sensitive endpoints without login",
    ],
    remediationSteps: [
      "Implement authentication for all critical functions",
      "Use strong authentication mechanisms",
      "Implement session management",
      "Enforce authentication checks",
      "Log authentication attempts",
    ],
    relatedCVEs: ["CVE-2021-3807", "CVE-2021-41773"],
    affectedTechnologies: ["Web Applications", "APIs", "Admin Panels"],
  },

  295: {
    id: 295,
    name: "Improper Certificate Validation",
    description:
      "The software does not validate, or incorrectly validates, a certificate.",
    severity: "high",
    category: "Cryptography",
    relatedVulnerabilities: ["SSL/TLS Issues", "Certificate Validation Bypass", "MITM Attacks"],
    commonAttackPatterns: [
      "Expired certificates",
      "Self-signed certificates",
      "Wrong domain certificates",
      "Missing certificate validation",
    ],
    remediationSteps: [
      "Validate certificate chain",
      "Check certificate expiration",
      "Verify certificate domain",
      "Use certificate pinning",
      "Implement HSTS",
    ],
    relatedCVEs: ["CVE-2021-3807", "CVE-2021-41773"],
    affectedTechnologies: ["SSL/TLS", "HTTPS", "Web Services"],
  },
};

/**
 * Get CWE entry by ID
 */
export function getCWEById(cweId: number): CWEEntry | undefined {
  return CWE_DATABASE[cweId];
}

/**
 * Get CWE entries by category
 */
export function getCWEsByCategory(category: string): CWEEntry[] {
  return Object.values(CWE_DATABASE).filter(cwe => cwe.category === category);
}

/**
 * Get CWE entries by severity
 */
export function getCWEsBySeverity(severity: string): CWEEntry[] {
  return Object.values(CWE_DATABASE).filter(cwe => cwe.severity === severity);
}

/**
 * Get all CWE IDs
 */
export function getAllCWEIds(): number[] {
  return Object.keys(CWE_DATABASE).map(Number);
}

/**
 * Get all CWE categories
 */
export function getAllCWECategories(): string[] {
  const categories = new Set(Object.values(CWE_DATABASE).map(cwe => cwe.category));
  return Array.from(categories);
}

/**
 * Map vulnerability type to CWE ID
 */
export function mapVulnerabilityToCWE(vulnerabilityType: string): number | undefined {
  const mapping: Record<string, number> = {
    "sql-injection": 89,
    "xss": 79,
    "path-traversal": 22,
    "weak-headers": 200,
    "exposed-git": 200,
    "csrf": 352,
    "file-upload": 434,
    "xxe": 611,
    "ssrf": 918,
    "deserialization": 502,
    "authentication": 287,
    "authorization": 639,
    "code-injection": 94,
    "xpath-injection": 643,
    "expression-injection": 917,
    "open-redirect": 601,
    "dos": 400,
    "missing-auth": 306,
    "certificate-validation": 295,
  };

  return mapping[vulnerabilityType.toLowerCase()];
}

export default CWE_DATABASE;
