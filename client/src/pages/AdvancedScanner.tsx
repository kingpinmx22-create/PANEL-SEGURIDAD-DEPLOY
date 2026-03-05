import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Checkbox } from "@/components/ui/checkbox";
import { ArrowLeft, Zap, Network, Search, Shield, Download, Play, Settings, Loader2, AlertCircle, CheckCircle2, Copy } from "lucide-react";
import { useLocation } from "wouter";
import { toast } from "sonner";
import { trpc } from "@/lib/trpc";

interface VulnerabilityResult {
  id: string;
  name: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  category: string;
  description: string;
  matched: boolean;
  evidence?: string;
  remediation?: string;
  vulnerableUrl?: string;
  payload?: string;
  modifiedUrl?: string;
  httpMethod?: string;
  parameter?: string;
  responseCode?: number;
  responseTime?: number;
  technicalDetails?: string;
  cveId?: string;
  cvssScore?: number;
}

export default function AdvancedScanner() {
  const [, navigate] = useLocation();
  const [targetUrl, setTargetUrl] = useState("");
  const [isScanning, setIsScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState(0);
  const [vulnerabilities, setVulnerabilities] = useState<VulnerabilityResult[]>([]);
  const [expandedVulnerability, setExpandedVulnerability] = useState<string | null>(null);
  
  const scanMutation = trpc.scanner.scan.useMutation();

  const runVulnerabilityScan = async () => {
    if (!targetUrl) {
      toast.error("Please enter a target URL");
      return;
    }

    setIsScanning(true);
    setScanProgress(0);

    try {
      const progressInterval = setInterval(() => {
        setScanProgress(prev => {
          if (prev >= 90) {
            clearInterval(progressInterval);
            return 90;
          }
          return prev + Math.random() * 20;
        });
      }, 300);

      const result = await scanMutation.mutateAsync({
        targetUrl,
      });

      clearInterval(progressInterval);
      setScanProgress(100);

      if (result.success) {
        setVulnerabilities(result.vulnerabilities);
        toast.success(result.message);
      }
    } catch (error: any) {
      toast.error(error?.message || "Scan failed. Please try again.");
    } finally {
      setIsScanning(false);
      setScanProgress(0);
    }
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    toast.success("Copied to clipboard!");
  };

  const downloadReport = () => {
    const report = {
      target: targetUrl,
      timestamp: new Date().toISOString(),
      vulnerabilities: vulnerabilities,
      summary: {
        total: vulnerabilities.length,
        critical: vulnerabilities.filter(v => v.severity === "critical").length,
        high: vulnerabilities.filter(v => v.severity === "high").length,
        medium: vulnerabilities.filter(v => v.severity === "medium").length,
        low: vulnerabilities.filter(v => v.severity === "low").length,
      },
    };

    const dataStr = JSON.stringify(report, null, 2);
    const dataBlob = new Blob([dataStr], { type: "application/json" });
    const url = URL.createObjectURL(dataBlob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `scan-report-${Date.now()}.json`;
    link.click();
    toast.success("Report downloaded successfully!");
  };

  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case "critical":
        return "text-red-500 bg-red-500/10 border-red-500/30";
      case "high":
        return "text-orange-500 bg-orange-500/10 border-orange-500/30";
      case "medium":
        return "text-yellow-500 bg-yellow-500/10 border-yellow-500/30";
      case "low":
        return "text-green-500 bg-green-500/10 border-green-500/30";
      case "info":
        return "text-blue-500 bg-blue-500/10 border-blue-500/30";
      default:
        return "text-gray-500 bg-gray-500/10 border-gray-500/30";
    }
  };

  const getSeverityBadgeColor = (severity: string) => {
    switch (severity) {
      case "critical":
        return "bg-red-500/20 text-red-400 border border-red-500/30";
      case "high":
        return "bg-orange-500/20 text-orange-400 border border-orange-500/30";
      case "medium":
        return "bg-yellow-500/20 text-yellow-400 border border-yellow-500/30";
      case "low":
        return "bg-green-500/20 text-green-400 border border-green-500/30";
      default:
        return "bg-gray-500/20 text-gray-400 border border-gray-500/30";
    }
  };

  return (
    <div className="min-h-screen bg-background text-foreground">
      {/* Header */}
      <div className="border-b border-border">
        <div className="container max-w-7xl mx-auto px-4 py-6">
          <button
            onClick={() => navigate("/")}
            className="flex items-center gap-2 text-accent hover:text-accent/80 transition mb-4"
          >
            <ArrowLeft className="w-4 h-4" />
            Back to Home
          </button>
          <h1 className="text-4xl font-bold mb-2">Advanced Vulnerability Scanner</h1>
          <p className="text-muted-foreground">
            Free vulnerability scanning with comprehensive template coverage. Scan for security issues across all vulnerability categories.
          </p>
        </div>
      </div>

      {/* Main Content */}
      <div className="container max-w-7xl mx-auto px-4 py-12">
        {/* Scan Input */}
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
                  disabled={isScanning}
                />
                <Button
                  onClick={runVulnerabilityScan}
                  disabled={isScanning}
                  className="bg-accent text-accent-foreground hover:bg-accent/90 gap-2"
                >
                  {isScanning ? (
                    <>
                      <Loader2 className="w-4 h-4 animate-spin" />
                      Scanning...
                    </>
                  ) : (
                    <>
                      <Zap className="w-4 h-4" />
                      Start Scan
                    </>
                  )}
                </Button>
              </div>
              <p className="text-xs text-muted-foreground mt-2">
                Scans all vulnerability categories automatically
              </p>
            </div>

            {isScanning && (
              <div className="space-y-2">
                <div className="flex justify-between text-sm">
                  <span>Scanning target for vulnerabilities...</span>
                  <span>{Math.round(scanProgress)}%</span>
                </div>
                <div className="w-full bg-secondary/20 rounded-full h-2">
                  <div
                    className="bg-accent h-2 rounded-full transition-all"
                    style={{ width: `${scanProgress}%` }}
                  />
                </div>
              </div>
            )}
          </div>
        </Card>

        {/* Results Section */}
        <div className="space-y-6">
          {vulnerabilities.length > 0 && (
            <div className="flex justify-between items-center">
              <div>
                <h2 className="text-2xl font-bold mb-2">Scan Results</h2>
                <div className="flex gap-4 text-sm">
                  <div className="flex items-center gap-2">
                    <span className="font-medium">Total:</span>
                    <span className="text-accent">{vulnerabilities.length}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="font-medium">Critical:</span>
                    <span className="text-red-400">{vulnerabilities.filter(v => v.severity === "critical").length}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="font-medium">High:</span>
                    <span className="text-orange-400">{vulnerabilities.filter(v => v.severity === "high").length}</span>
                  </div>
                </div>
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

          {/* Vulnerability Cards */}
          {vulnerabilities.length > 0 ? (
            <div className="space-y-4">
              {vulnerabilities.map((vuln) => (
                <Card
                  key={vuln.id}
                  className={`bg-card border cursor-pointer transition-all hover:border-accent/50 ${getSeverityColor(vuln.severity)}`}
                  onClick={() => setExpandedVulnerability(expandedVulnerability === vuln.id ? null : vuln.id)}
                >
                  <div className="p-6">
                    {/* Header */}
                    <div className="flex items-start justify-between mb-4">
                      <div className="flex-1">
                        <div className="flex items-center gap-3 mb-2">
                          <h3 className="text-lg font-bold">{vuln.name}</h3>
                          <span className={`px-2 py-1 rounded text-xs font-medium ${getSeverityBadgeColor(vuln.severity)}`}>
                            {vuln.severity.toUpperCase()}
                          </span>
                          {vuln.cvssScore && (
                            <span className="text-xs font-medium text-muted-foreground">
                              CVSS: {vuln.cvssScore}/10
                            </span>
                          )}
                        </div>
                        <p className="text-sm text-muted-foreground">{vuln.category}</p>
                      </div>
                      <div className="text-2xl">
                        {expandedVulnerability === vuln.id ? "−" : "+"}
                      </div>
                    </div>

                    {/* Collapsed Summary */}
                    {expandedVulnerability !== vuln.id && (
                      <p className="text-sm text-muted-foreground line-clamp-2">
                        {vuln.description}
                      </p>
                    )}

                    {/* Expanded Details */}
                    {expandedVulnerability === vuln.id && (
                      <div className="space-y-4 mt-4 border-t border-border pt-4">
                        {/* Description */}
                        <div>
                          <h4 className="text-sm font-semibold mb-2">Description</h4>
                          <p className="text-sm text-muted-foreground">{vuln.description}</p>
                        </div>

                        {/* Vulnerable URL */}
                        {vuln.vulnerableUrl && (
                          <div>
                            <h4 className="text-sm font-semibold mb-2">Vulnerable URL</h4>
                            <div className="flex items-center gap-2 bg-background/50 p-2 rounded border border-border">
                              <code className="text-xs flex-1 break-all">{vuln.vulnerableUrl}</code>
                              <button
                                onClick={(e) => {
                                  e.stopPropagation();
                                  copyToClipboard(vuln.vulnerableUrl || "");
                                }}
                                className="text-accent hover:text-accent/80"
                              >
                                <Copy className="w-4 h-4" />
                              </button>
                            </div>
                          </div>
                        )}

                        {/* Modified URL with Payload */}
                        {vuln.modifiedUrl && (
                          <div>
                            <h4 className="text-sm font-semibold mb-2">Modified URL (with Payload)</h4>
                            <div className="flex items-center gap-2 bg-background/50 p-2 rounded border border-border">
                              <code className="text-xs flex-1 break-all">{vuln.modifiedUrl}</code>
                              <button
                                onClick={(e) => {
                                  e.stopPropagation();
                                  copyToClipboard(vuln.modifiedUrl || "");
                                }}
                                className="text-accent hover:text-accent/80"
                              >
                                <Copy className="w-4 h-4" />
                              </button>
                            </div>
                          </div>
                        )}

                        {/* Payload */}
                        {vuln.payload && (
                          <div>
                            <h4 className="text-sm font-semibold mb-2">Payload</h4>
                            <div className="flex items-center gap-2 bg-background/50 p-2 rounded border border-border">
                              <code className="text-xs flex-1 break-all font-mono">{vuln.payload}</code>
                              <button
                                onClick={(e) => {
                                  e.stopPropagation();
                                  copyToClipboard(vuln.payload || "");
                                }}
                                className="text-accent hover:text-accent/80"
                              >
                                <Copy className="w-4 h-4" />
                              </button>
                            </div>
                          </div>
                        )}

                        {/* Technical Details Grid */}
                        {(vuln.httpMethod || vuln.parameter || vuln.responseCode || vuln.responseTime) && (
                          <div>
                            <h4 className="text-sm font-semibold mb-2">Technical Details</h4>
                            <div className="grid grid-cols-2 gap-2 text-sm">
                              {vuln.httpMethod && (
                                <div className="bg-background/50 p-2 rounded border border-border">
                                  <span className="text-muted-foreground">HTTP Method:</span>
                                  <span className="ml-2 font-mono">{vuln.httpMethod}</span>
                                </div>
                              )}
                              {vuln.parameter && (
                                <div className="bg-background/50 p-2 rounded border border-border">
                                  <span className="text-muted-foreground">Parameter:</span>
                                  <span className="ml-2 font-mono">{vuln.parameter}</span>
                                </div>
                              )}
                              {vuln.responseCode && (
                                <div className="bg-background/50 p-2 rounded border border-border">
                                  <span className="text-muted-foreground">Response Code:</span>
                                  <span className="ml-2 font-mono">{vuln.responseCode}</span>
                                </div>
                              )}
                              {vuln.responseTime && (
                                <div className="bg-background/50 p-2 rounded border border-border">
                                  <span className="text-muted-foreground">Response Time:</span>
                                  <span className="ml-2 font-mono">{vuln.responseTime}ms</span>
                                </div>
                              )}
                            </div>
                          </div>
                        )}

                        {/* Technical Explanation */}
                        {vuln.technicalDetails && (
                          <div>
                            <h4 className="text-sm font-semibold mb-2">Technical Explanation</h4>
                            <p className="text-sm text-muted-foreground bg-background/50 p-3 rounded border border-border">
                              {vuln.technicalDetails}
                            </p>
                          </div>
                        )}

                        {/* Evidence */}
                        {vuln.evidence && (
                          <div>
                            <h4 className="text-sm font-semibold mb-2">Evidence</h4>
                            <p className="text-sm text-muted-foreground bg-background/50 p-3 rounded border border-border">
                              {vuln.evidence}
                            </p>
                          </div>
                        )}

                        {/* Remediation */}
                        {vuln.remediation && (
                          <div>
                            <h4 className="text-sm font-semibold mb-2">Remediation</h4>
                            <p className="text-sm text-muted-foreground bg-background/50 p-3 rounded border border-border">
                              {vuln.remediation}
                            </p>
                          </div>
                        )}

                        {/* CVE ID */}
                        {vuln.cveId && (
                          <div className="bg-background/50 p-3 rounded border border-border">
                            <span className="text-sm font-semibold">CVE ID:</span>
                            <span className="ml-2 text-sm font-mono text-accent">{vuln.cveId}</span>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                </Card>
              ))}
            </div>
          ) : !isScanning && targetUrl ? (
            <Card className="bg-card border-border p-12 text-center">
              <Shield className="w-12 h-12 text-muted-foreground mx-auto mb-4 opacity-50" />
              <h3 className="text-lg font-semibold mb-2">No vulnerabilities found</h3>
              <p className="text-muted-foreground">
                The target appears to be secure based on the scan results.
              </p>
            </Card>
          ) : null}
        </div>
      </div>
    </div>
  );
}
