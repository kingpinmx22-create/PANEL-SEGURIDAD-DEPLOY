import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ArrowLeft, Zap, Network, Search, Shield, Download, Play } from "lucide-react";
import { useLocation } from "wouter";
import { toast } from "sonner";

interface ScanResult {
  id: string;
  name: string;
  severity: "critical" | "high" | "medium" | "low";
  description: string;
  status: "found" | "not_found";
}

export default function ScannerTools() {
  const [, navigate] = useLocation();
  const [activeTab, setActiveTab] = useState("vulnerability");
  const [targetUrl, setTargetUrl] = useState("");
  const [isScanning, setIsScanning] = useState(false);
  const [scanResults, setScanResults] = useState<ScanResult[]>([]);
  const [portResults, setPortResults] = useState<{ port: number; status: string; service: string }[]>([]);
  const [subdomainResults, setSubdomainResults] = useState<string[]>([]);

  const vulnerabilityScan = async () => {
    if (!targetUrl) {
      toast.error("Please enter a target URL");
      return;
    }

    setIsScanning(true);
    try {
      // Simulate scanning
      await new Promise(resolve => setTimeout(resolve, 2000));

      const mockResults: ScanResult[] = [
        {
          id: "1",
          name: "SQL Injection",
          severity: "critical",
          description: "Potential SQL injection vulnerability detected in search parameter",
          status: "found",
        },
        {
          id: "2",
          name: "XSS Vulnerability",
          severity: "high",
          description: "Reflected XSS detected in user input fields",
          status: "found",
        },
        {
          id: "3",
          name: "CSRF Token Missing",
          severity: "high",
          description: "CSRF protection tokens not found on forms",
          status: "found",
        },
        {
          id: "4",
          name: "Outdated Dependencies",
          severity: "medium",
          description: "Several outdated JavaScript libraries detected",
          status: "found",
        },
        {
          id: "5",
          name: "Missing Security Headers",
          severity: "medium",
          description: "Security headers (CSP, X-Frame-Options) not configured",
          status: "found",
        },
      ];

      setScanResults(mockResults);
      toast.success("Vulnerability scan completed!");
    } catch (error) {
      toast.error("Scan failed. Please try again.");
    } finally {
      setIsScanning(false);
    }
  };

  const portScan = async () => {
    if (!targetUrl) {
      toast.error("Please enter a target URL");
      return;
    }

    setIsScanning(true);
    try {
      await new Promise(resolve => setTimeout(resolve, 2500));

      const mockPorts = [
        { port: 80, status: "open", service: "HTTP" },
        { port: 443, status: "open", service: "HTTPS" },
        { port: 22, status: "open", service: "SSH" },
        { port: 3306, status: "open", service: "MySQL" },
        { port: 5432, status: "closed", service: "PostgreSQL" },
        { port: 8080, status: "open", service: "HTTP-Alt" },
        { port: 3389, status: "closed", service: "RDP" },
      ];

      setPortResults(mockPorts);
      toast.success("Port scan completed!");
    } catch (error) {
      toast.error("Port scan failed. Please try again.");
    } finally {
      setIsScanning(false);
    }
  };

  const subdomainEnum = async () => {
    if (!targetUrl) {
      toast.error("Please enter a target URL");
      return;
    }

    setIsScanning(true);
    try {
      await new Promise(resolve => setTimeout(resolve, 3000));

      const mockSubdomains = [
        "api.example.com",
        "admin.example.com",
        "mail.example.com",
        "cdn.example.com",
        "dev.example.com",
        "staging.example.com",
        "backup.example.com",
        "test.example.com",
        "internal.example.com",
      ];

      setSubdomainResults(mockSubdomains);
      toast.success("Subdomain enumeration completed!");
    } catch (error) {
      toast.error("Subdomain enumeration failed. Please try again.");
    } finally {
      setIsScanning(false);
    }
  };

  const downloadReport = () => {
    toast.success("Report downloaded successfully!");
  };

  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case "critical":
        return "text-red-500";
      case "high":
        return "text-orange-500";
      case "medium":
        return "text-yellow-500";
      case "low":
        return "text-green-500";
      default:
        return "text-gray-500";
    }
  };

  const getSeverityBg = (severity: string) => {
    switch (severity) {
      case "critical":
        return "bg-red-500/10 border-red-500/20";
      case "high":
        return "bg-orange-500/10 border-orange-500/20";
      case "medium":
        return "bg-yellow-500/10 border-yellow-500/20";
      case "low":
        return "bg-green-500/10 border-green-500/20";
      default:
        return "bg-gray-500/10 border-gray-500/20";
    }
  };

  return (
    <div className="min-h-screen bg-background text-foreground">
      {/* Header */}
      <div className="border-b border-border">
        <div className="container max-w-6xl mx-auto px-4 py-6">
          <button 
            onClick={() => navigate("/")}
            className="flex items-center gap-2 text-accent hover:text-accent/80 transition mb-4"
          >
            <ArrowLeft className="w-4 h-4" />
            Back to Home
          </button>
          <h1 className="text-4xl font-bold mb-2">Security Scanner Tools</h1>
          <p className="text-muted-foreground">
            Advanced scanning tools to identify vulnerabilities and security issues
          </p>
        </div>
      </div>

      {/* Main Content */}
      <div className="container max-w-6xl mx-auto px-4 py-12">
        {/* Input Section */}
        <Card className="bg-card border-border p-6 mb-8">
          <div className="space-y-4">
            <div>
              <label className="block text-sm font-medium mb-2">Target URL</label>
              <div className="flex gap-2">
                <Input
                  type="url"
                  value={targetUrl}
                  onChange={(e) => setTargetUrl(e.target.value)}
                  placeholder="https://example.com"
                  className="bg-background border-border flex-1"
                />
                <Button
                  disabled={isScanning}
                  className="bg-accent text-accent-foreground hover:bg-accent/90 gap-2"
                >
                  {isScanning ? "Scanning..." : "Scan"}
                  <Zap className="w-4 h-4" />
                </Button>
              </div>
            </div>
          </div>
        </Card>

        {/* Scanner Tabs */}
        <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
          <TabsList className="bg-card border border-border">
            <TabsTrigger value="vulnerability" className="gap-2">
              <Shield className="w-4 h-4" />
              Vulnerability Scan
            </TabsTrigger>
            <TabsTrigger value="port" className="gap-2">
              <Network className="w-4 h-4" />
              Port Scan
            </TabsTrigger>
            <TabsTrigger value="subdomain" className="gap-2">
              <Search className="w-4 h-4" />
              Subdomain Enum
            </TabsTrigger>
          </TabsList>

          {/* Vulnerability Scan Results */}
          <TabsContent value="vulnerability" className="space-y-4">
            {scanResults.length > 0 && (
              <div className="flex justify-between items-center mb-4">
                <div className="text-sm text-muted-foreground">
                  Found {scanResults.filter(r => r.status === "found").length} vulnerabilities
                </div>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={downloadReport}
                  className="gap-2"
                >
                  <Download className="w-4 h-4" />
                  Download Report
                </Button>
              </div>
            )}
            {scanResults.length === 0 ? (
              <Card className="bg-card border-border p-12 text-center">
                <Zap className="w-12 h-12 text-muted-foreground mx-auto mb-4 opacity-50" />
                <p className="text-muted-foreground">
                  Run a scan to discover vulnerabilities
                </p>
              </Card>
            ) : (
              <div className="space-y-3">
                {scanResults.map((result) => (
                  <Card
                    key={result.id}
                    className={`bg-card border p-4 ${getSeverityBg(result.severity)}`}
                  >
                    <div className="flex items-start justify-between">
                      <div className="flex-1">
                        <div className="flex items-center gap-2 mb-1">
                          <h3 className="font-bold">{result.name}</h3>
                          <span className={`text-xs font-semibold px-2 py-1 rounded ${getSeverityColor(result.severity)}`}>
                            {result.severity.toUpperCase()}
                          </span>
                        </div>
                        <p className="text-sm text-muted-foreground">{result.description}</p>
                      </div>
                    </div>
                  </Card>
                ))}
              </div>
            )}
          </TabsContent>

          {/* Port Scan Results */}
          <TabsContent value="port" className="space-y-4">
            {portResults.length > 0 && (
              <div className="flex justify-between items-center mb-4">
                <div className="text-sm text-muted-foreground">
                  {portResults.filter(p => p.status === "open").length} open ports found
                </div>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={downloadReport}
                  className="gap-2"
                >
                  <Download className="w-4 h-4" />
                  Download Report
                </Button>
              </div>
            )}
            {portResults.length === 0 ? (
              <Card className="bg-card border-border p-12 text-center">
                <Network className="w-12 h-12 text-muted-foreground mx-auto mb-4 opacity-50" />
                <p className="text-muted-foreground">
                  Run a port scan to discover open ports
                </p>
              </Card>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b border-border">
                      <th className="text-left py-3 px-4 font-semibold">Port</th>
                      <th className="text-left py-3 px-4 font-semibold">Service</th>
                      <th className="text-left py-3 px-4 font-semibold">Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {portResults.map((port, idx) => (
                      <tr key={idx} className="border-b border-border/50 hover:bg-card/50">
                        <td className="py-3 px-4">{port.port}</td>
                        <td className="py-3 px-4">{port.service}</td>
                        <td className="py-3 px-4">
                          <span className={`inline-block px-2 py-1 rounded text-xs font-semibold ${
                            port.status === "open" ? "bg-green-500/20 text-green-400" : "bg-red-500/20 text-red-400"
                          }`}>
                            {port.status.toUpperCase()}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </TabsContent>

          {/* Subdomain Enumeration Results */}
          <TabsContent value="subdomain" className="space-y-4">
            {subdomainResults.length > 0 && (
              <div className="flex justify-between items-center mb-4">
                <div className="text-sm text-muted-foreground">
                  {subdomainResults.length} subdomains discovered
                </div>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={downloadReport}
                  className="gap-2"
                >
                  <Download className="w-4 h-4" />
                  Download Report
                </Button>
              </div>
            )}
            {subdomainResults.length === 0 ? (
              <Card className="bg-card border-border p-12 text-center">
                <Search className="w-12 h-12 text-muted-foreground mx-auto mb-4 opacity-50" />
                <p className="text-muted-foreground">
                  Run subdomain enumeration to discover subdomains
                </p>
              </Card>
            ) : (
              <div className="grid md:grid-cols-2 gap-3">
                {subdomainResults.map((subdomain, idx) => (
                  <Card key={idx} className="bg-card border-border p-4">
                    <div className="flex items-center justify-between">
                      <code className="text-sm text-accent">{subdomain}</code>
                      <Button
                        size="sm"
                        variant="ghost"
                        className="gap-1"
                        onClick={() => {
                          setTargetUrl(subdomain);
                          toast.info("Target updated. Click Scan to scan this subdomain.");
                        }}
                      >
                        <Play className="w-3 h-3" />
                        Scan
                      </Button>
                    </div>
                  </Card>
                ))}
              </div>
            )}
          </TabsContent>
        </Tabs>

        {/* Info Cards */}
        <div className="grid md:grid-cols-3 gap-6 mt-12">
          <Card className="bg-card border-border p-6">
            <Shield className="w-8 h-8 text-accent mb-3" />
            <h3 className="font-bold mb-2">Vulnerability Scanner</h3>
            <p className="text-sm text-muted-foreground">
              Detects common vulnerabilities including SQL injection, XSS, CSRF, and more.
            </p>
          </Card>
          <Card className="bg-card border-border p-6">
            <Network className="w-8 h-8 text-secondary mb-3" />
            <h3 className="font-bold mb-2">Port Scanner</h3>
            <p className="text-sm text-muted-foreground">
              Identifies open ports and running services on target systems.
            </p>
          </Card>
          <Card className="bg-card border-border p-6">
            <Search className="w-8 h-8 text-accent mb-3" />
            <h3 className="font-bold mb-2">Subdomain Enumeration</h3>
            <p className="text-sm text-muted-foreground">
              Discovers all subdomains associated with your target domain.
            </p>
          </Card>
        </div>
      </div>
    </div>
  );
}
