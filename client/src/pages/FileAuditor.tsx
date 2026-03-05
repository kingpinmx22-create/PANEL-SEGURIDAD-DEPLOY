"use client";

import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  AlertTriangle,
  Loader2,
  Copy,
  Shield,
  Database,
  Code2,
  Archive,
  Download,
} from "lucide-react";
import { toast } from "sonner";
import { trpc } from "@/lib/trpc";

interface ExposedFile {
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

interface AuditResult {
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

export default function FileAuditor() {
  const [domain, setDomain] = useState("");
  const [isAuditing, setIsAuditing] = useState(false);
  const [auditResult, setAuditResult] = useState<AuditResult | null>(null);
  const [expandedFile, setExpandedFile] = useState<string | null>(null);

  const auditMutation = trpc.scanner.auditSensitiveFiles.useMutation();

  const runAudit = async () => {
    if (!domain) {
      toast.error("Please enter a domain");
      return;
    }

    setIsAuditing(true);

    try {
      const result = await auditMutation.mutateAsync({
        domain,
      });

      if (result.success) {
        setAuditResult(result.data);
        toast.success(result.message);
      }
    } catch (error: any) {
      toast.error(error?.message || "Audit failed. Please try again.");
    } finally {
      setIsAuditing(false);
    }
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    toast.success("Copied to clipboard!");
  };

  const getRiskColor = (level: string) => {
    switch (level) {
      case "CRITICAL":
        return "text-red-500 bg-red-500/10 border-red-500/30";
      case "HIGH":
        return "text-orange-500 bg-orange-500/10 border-orange-500/30";
      case "MEDIUM":
        return "text-yellow-500 bg-yellow-500/10 border-yellow-500/30";
      case "LOW":
        return "text-green-500 bg-green-500/10 border-green-500/30";
      default:
        return "text-gray-500 bg-gray-500/10 border-gray-500/30";
    }
  };

  const getFileIcon = (fileType: string) => {
    switch (fileType) {
      case "database":
        return <Database className="w-5 h-5 text-red-400" />;
      case "source-code":
        return <Code2 className="w-5 h-5 text-purple-400" />;
      case "backup":
        return <Shield className="w-5 h-5 text-orange-400" />;
      case "compressed":
        return <Archive className="w-5 h-5 text-blue-400" />;
      default:
        return <AlertTriangle className="w-5 h-5 text-gray-400" />;
    }
  };

  const downloadReport = () => {
    if (!auditResult) return;

    const report = {
      domain: auditResult.domain,
      timestamp: new Date(auditResult.timestamp).toISOString(),
      summary: {
        totalFilesFound: auditResult.totalFilesFound,
        critical: auditResult.criticalCount,
        high: auditResult.highCount,
        medium: auditResult.mediumCount,
        low: auditResult.lowCount,
      },
      exposedFiles: auditResult.exposedFiles,
      crawledUrls: auditResult.crawledUrls,
    };

    const dataStr = JSON.stringify(report, null, 2);
    const dataBlob = new Blob([dataStr], { type: "application/json" });
    const url = URL.createObjectURL(dataBlob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `file-audit-${auditResult.domain}-${Date.now()}.json`;
    link.click();
    toast.success("Report downloaded!");
  };

  return (
    <div className="space-y-6">
      {/* Input Section */}
      <Card className="bg-card border-border p-6">
        <h3 className="text-lg font-semibold mb-4">Sensitive File Audit</h3>
        <p className="text-sm text-muted-foreground mb-4">
          Scan for exposed backups, compressed files, and sensitive data. Performs 6-phase analysis:
          crawling, compression detection, backup enumeration, access validation, risk analysis, and reporting.
        </p>
        <div className="space-y-4">
          <div>
            <label className="block text-sm font-medium mb-2">Target Domain</label>
            <div className="flex gap-2">
              <Input
                type="text"
                value={domain}
                onChange={(e) => setDomain(e.target.value)}
                placeholder="example.com or https://example.com"
                className="bg-background border-border flex-1"
                disabled={isAuditing}
              />
              <Button
                onClick={runAudit}
                disabled={isAuditing}
                className="bg-accent text-accent-foreground hover:bg-accent/90 gap-2"
              >
                {isAuditing ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin" />
                    Auditing...
                  </>
                ) : (
                  <>
                    <Shield className="w-4 h-4" />
                    Start Audit
                  </>
                )}
              </Button>
            </div>
          </div>
        </div>
      </Card>

      {/* Results Section */}
      {auditResult && (
        <div className="space-y-6">
          {/* Summary Stats */}
          <Card className="bg-card border-border p-6">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-lg font-semibold">Audit Summary</h3>
              <Button
                size="sm"
                variant="outline"
                onClick={downloadReport}
                className="gap-2"
              >
                <Download className="w-4 h-4" />
                Download Report
              </Button>
            </div>
            <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
              <div className="bg-secondary/20 p-4 rounded-lg">
                <div className="text-2xl font-bold text-accent">
                  {auditResult.totalFilesFound}
                </div>
                <div className="text-xs text-muted-foreground">Total Files</div>
              </div>
              <div className="bg-red-500/10 p-4 rounded-lg border border-red-500/30">
                <div className="text-2xl font-bold text-red-400">
                  {auditResult.criticalCount}
                </div>
                <div className="text-xs text-red-400">Critical</div>
              </div>
              <div className="bg-orange-500/10 p-4 rounded-lg border border-orange-500/30">
                <div className="text-2xl font-bold text-orange-400">
                  {auditResult.highCount}
                </div>
                <div className="text-xs text-orange-400">High</div>
              </div>
              <div className="bg-yellow-500/10 p-4 rounded-lg border border-yellow-500/30">
                <div className="text-2xl font-bold text-yellow-400">
                  {auditResult.mediumCount}
                </div>
                <div className="text-xs text-yellow-400">Medium</div>
              </div>
              <div className="bg-green-500/10 p-4 rounded-lg border border-green-500/30">
                <div className="text-2xl font-bold text-green-400">
                  {auditResult.lowCount}
                </div>
                <div className="text-xs text-green-400">Low</div>
              </div>
            </div>
          </Card>

          {/* Exposed Files */}
          {auditResult.exposedFiles.length > 0 && (
            <Card className="bg-card border-border p-6">
              <h3 className="text-lg font-semibold mb-4">
                Exposed Files ({auditResult.exposedFiles.length})
              </h3>
              <div className="space-y-3 max-h-96 overflow-y-auto">
                {auditResult.exposedFiles.map((file) => (
                  <div
                    key={file.id}
                    className={`p-4 rounded-lg border cursor-pointer transition ${getRiskColor(
                      file.riskLevel
                    )}`}
                    onClick={() =>
                      setExpandedFile(
                        expandedFile === file.id ? null : file.id
                      )
                    }
                  >
                    <div className="flex items-start gap-3">
                      {getFileIcon(file.fileType)}
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center gap-2 mb-1">
                          <span className="font-mono text-sm truncate">
                            {file.filename}
                          </span>
                          <span className="text-xs px-2 py-1 bg-black/20 rounded">
                            {file.riskLevel}
                          </span>
                        </div>
                        <div className="text-xs opacity-75 truncate">
                          {file.url}
                        </div>

                        {expandedFile === file.id && (
                          <div className="mt-3 pt-3 border-t border-current/20 space-y-2 text-xs">
                            <div>
                              <strong>Type:</strong> {file.fileType}
                            </div>
                            <div>
                              <strong>Status:</strong> {file.statusCode}
                            </div>
                            <div>
                              <strong>Accessible:</strong>{" "}
                              {file.isPubliclyAccessible ? "Yes ⚠️" : "No"}
                            </div>
                            <div>
                              <strong>Impact:</strong> {file.impact}
                            </div>
                            <div>
                              <strong>Remediation:</strong> {file.remediation}
                            </div>
                            <div>
                              <strong>Discovery:</strong> {file.discoveryMethod}
                            </div>
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={(e) => {
                                e.stopPropagation();
                                copyToClipboard(file.url);
                              }}
                              className="mt-2 gap-2"
                            >
                              <Copy className="w-3 h-3" />
                              Copy URL
                            </Button>
                          </div>
                        )}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </Card>
          )}

          {/* Crawled URLs */}
          {auditResult.crawledUrls.length > 0 && (
            <Card className="bg-card border-border p-6">
              <h3 className="text-lg font-semibold mb-4">
                Crawled URLs ({auditResult.crawledUrls.length})
              </h3>
              <div className="space-y-2 max-h-48 overflow-y-auto">
                {auditResult.crawledUrls.slice(0, 20).map((url, idx) => (
                  <div
                    key={idx}
                    className="p-2 bg-secondary/20 rounded text-xs font-mono truncate hover:bg-secondary/30 transition"
                  >
                    {url}
                  </div>
                ))}
                {auditResult.crawledUrls.length > 20 && (
                  <div className="text-xs text-muted-foreground p-2">
                    ... and {auditResult.crawledUrls.length - 20} more URLs
                  </div>
                )}
              </div>
            </Card>
          )}
        </div>
      )}

      {/* Empty State */}
      {!auditResult && !isAuditing && (
        <Card className="bg-secondary/20 border-border p-12 text-center">
          <Shield className="w-12 h-12 text-muted-foreground mx-auto mb-4 opacity-50" />
          <p className="text-muted-foreground">
            Enter a domain and click "Start Audit" to scan for exposed files
          </p>
        </Card>
      )}
    </div>
  );
}
