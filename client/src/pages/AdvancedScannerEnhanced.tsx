"use client";

import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  ArrowLeft,
  Zap,
  Network,
  Search,
  Shield,
  Download,
  Loader2,
  AlertCircle,
  CheckCircle2,
  Copy,
  Globe,
  Server,
  Zap as ZapIcon,
} from "lucide-react";
import { useLocation } from "wouter";
import { toast } from "sonner";
import { trpc } from "@/lib/trpc";
import AdvancedScanner from "./AdvancedScanner";
import FileAuditor from "./FileAuditor";

interface ReconnaissanceData {
  domain: string;
  subdomains: string[];
  endpoints: string[];
  technologies: string[];
  cloudProviders: string[];
  cdnProviders: string[];
  adminPanels: string[];
  apiEndpoints: string[];
}

interface RedTeamScanResult {
  domain: string;
  reconnaissance: ReconnaissanceData;
  vulnerabilities: any[];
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

export default function AdvancedScannerEnhanced() {
  const [, navigate] = useLocation();
  const [activeTab, setActiveTab] = useState("vulnerability");
  const [targetUrl, setTargetUrl] = useState("");
  const [isScanning, setIsScanning] = useState(false);
  const [redTeamResult, setRedTeamResult] = useState<RedTeamScanResult | null>(null);

  const redTeamScanMutation = trpc.scanner.redTeamScan.useMutation();

  const runRedTeamScan = async () => {
    if (!targetUrl) {
      toast.error("Please enter a target URL");
      return;
    }

    setIsScanning(true);

    try {
      const result = await redTeamScanMutation.mutateAsync({
        targetUrl,
      });

      if (result.success) {
        setRedTeamResult(result.data);
        toast.success(result.message);
      }
    } catch (error: any) {
      toast.error(error?.message || "Red Team scan failed. Please try again.");
    } finally {
      setIsScanning(false);
    }
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    toast.success("Copied to clipboard!");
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
          <h1 className="text-4xl font-bold mb-2">Security Scanner Suite</h1>
          <p className="text-muted-foreground">
            Professional vulnerability scanning and Red Team reconnaissance tools
          </p>
        </div>
      </div>

      {/* Tabs */}
      <div className="container max-w-7xl mx-auto px-4 py-8">
        <Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
          <TabsList className="grid w-full grid-cols-3 bg-secondary/20 border border-border">
            <TabsTrigger value="vulnerability" className="gap-2">
              <Shield className="w-4 h-4" />
              Vulnerability Scanner
            </TabsTrigger>
            <TabsTrigger value="redteam" className="gap-2">
              <Globe className="w-4 h-4" />
              Red Team Reconnaissance
            </TabsTrigger>
            <TabsTrigger value="fileaudit" className="gap-2">
              <Shield className="w-4 h-4" />
              File Auditor
            </TabsTrigger>
          </TabsList>

          {/* Vulnerability Scanner Tab */}
          <TabsContent value="vulnerability" className="space-y-6">
            <AdvancedScanner />
          </TabsContent>

          {/* Red Team Tab */}
          <TabsContent value="redteam" className="space-y-6">
            <Card className="bg-card border-border p-6">
              <div className="space-y-4">
                <div>
                  <label className="block text-sm font-medium mb-2">Target Domain</label>
                  <div className="flex gap-2">
                    <Input
                      type="text"
                      value={targetUrl}
                      onChange={(e) => setTargetUrl(e.target.value)}
                      placeholder="example.com or https://example.com"
                      className="bg-background border-border flex-1"
                      disabled={isScanning}
                    />
                    <Button
                      onClick={runRedTeamScan}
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
                          <ZapIcon className="w-4 h-4" />
                          Start Red Team Scan
                        </>
                      )}
                    </Button>
                  </div>
                  <p className="text-xs text-muted-foreground mt-2">
                    Performs comprehensive reconnaissance including subdomain enumeration, endpoint discovery, and technology detection
                  </p>
                </div>
              </div>
            </Card>

            {/* Red Team Results */}
            {redTeamResult && (
              <div className="space-y-6">
                {/* Summary */}
                <Card className="bg-card border-border p-6">
                  <h3 className="text-lg font-semibold mb-4">Scan Summary</h3>
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                    <div className="bg-secondary/20 p-4 rounded-lg">
                      <div className="text-2xl font-bold text-accent">
                        {redTeamResult.summary.totalSubdomainsFound}
                      </div>
                      <div className="text-sm text-muted-foreground">Subdomains Found</div>
                    </div>
                    <div className="bg-secondary/20 p-4 rounded-lg">
                      <div className="text-2xl font-bold text-blue-400">
                        {redTeamResult.summary.totalEndpointsFound}
                      </div>
                      <div className="text-sm text-muted-foreground">Endpoints Found</div>
                    </div>
                    <div className="bg-secondary/20 p-4 rounded-lg">
                      <div className="text-2xl font-bold text-orange-400">
                        {redTeamResult.summary.totalVulnerabilities}
                      </div>
                      <div className="text-sm text-muted-foreground">Vulnerabilities</div>
                    </div>
                    <div className="bg-secondary/20 p-4 rounded-lg">
                      <div className="text-2xl font-bold text-red-400">
                        {redTeamResult.summary.criticalCount}
                      </div>
                      <div className="text-sm text-muted-foreground">Critical Issues</div>
                    </div>
                  </div>
                </Card>

                {/* Subdomains */}
                {redTeamResult.reconnaissance.subdomains.length > 0 && (
                  <Card className="bg-card border-border p-6">
                    <h3 className="text-lg font-semibold mb-4 flex items-center gap-2">
                      <Globe className="w-5 h-5 text-accent" />
                      Discovered Subdomains ({redTeamResult.reconnaissance.subdomains.length})
                    </h3>
                    <div className="space-y-2 max-h-64 overflow-y-auto">
                      {redTeamResult.reconnaissance.subdomains.map((subdomain, idx) => (
                        <div
                          key={idx}
                          className="flex items-center justify-between p-3 bg-secondary/20 rounded-lg border border-border/50 hover:border-accent/50 transition"
                        >
                          <code className="text-sm text-foreground">{subdomain}</code>
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => copyToClipboard(subdomain)}
                          >
                            <Copy className="w-4 h-4" />
                          </Button>
                        </div>
                      ))}
                    </div>
                  </Card>
                )}

                {/* Endpoints */}
                {redTeamResult.reconnaissance.endpoints.length > 0 && (
                  <Card className="bg-card border-border p-6">
                    <h3 className="text-lg font-semibold mb-4 flex items-center gap-2">
                      <Server className="w-5 h-5 text-blue-400" />
                      Discovered Endpoints ({redTeamResult.reconnaissance.endpoints.length})
                    </h3>
                    <div className="space-y-2 max-h-64 overflow-y-auto">
                      {redTeamResult.reconnaissance.endpoints.map((endpoint, idx) => (
                        <div
                          key={idx}
                          className="flex items-center justify-between p-3 bg-secondary/20 rounded-lg border border-border/50 hover:border-accent/50 transition"
                        >
                          <code className="text-sm text-foreground">{endpoint}</code>
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => copyToClipboard(endpoint)}
                          >
                            <Copy className="w-4 h-4" />
                          </Button>
                        </div>
                      ))}
                    </div>
                  </Card>
                )}

                {/* Technologies */}
                {redTeamResult.reconnaissance.technologies.length > 0 && (
                  <Card className="bg-card border-border p-6">
                    <h3 className="text-lg font-semibold mb-4">Detected Technologies</h3>
                    <div className="flex flex-wrap gap-2">
                      {redTeamResult.reconnaissance.technologies.map((tech, idx) => (
                        <div
                          key={idx}
                          className="px-3 py-1 bg-accent/20 text-accent rounded-full text-sm border border-accent/30"
                        >
                          {tech}
                        </div>
                      ))}
                    </div>
                  </Card>
                )}

                {/* Cloud Providers */}
                {redTeamResult.reconnaissance.cloudProviders.length > 0 && (
                  <Card className="bg-card border-border p-6">
                    <h3 className="text-lg font-semibold mb-4">Cloud Infrastructure</h3>
                    <div className="flex flex-wrap gap-2">
                      {redTeamResult.reconnaissance.cloudProviders.map((provider, idx) => (
                        <div
                          key={idx}
                          className="px-3 py-1 bg-blue-500/20 text-blue-400 rounded-full text-sm border border-blue-500/30"
                        >
                          {provider}
                        </div>
                      ))}
                    </div>
                  </Card>
                )}

                {/* Admin Panels */}
                {redTeamResult.reconnaissance.adminPanels.length > 0 && (
                  <Card className="bg-card border-border p-6 border-red-500/30 bg-red-500/5">
                    <h3 className="text-lg font-semibold mb-4 text-red-400">
                      ⚠️ Admin Panels Detected
                    </h3>
                    <div className="space-y-2">
                      {redTeamResult.reconnaissance.adminPanels.map((panel, idx) => (
                        <div
                          key={idx}
                          className="p-3 bg-red-500/10 rounded-lg border border-red-500/30 text-red-400 text-sm"
                        >
                          {panel}
                        </div>
                      ))}
                    </div>
                  </Card>
                )}
              </div>            )}
          </TabsContent>

          {/* File Auditor Tab */}
          <TabsContent value="fileaudit" className="space-y-6">
            <FileAuditor />
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}
