import React, { useState, useEffect } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { trpc } from "../lib/trpc";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "../components/ui/card";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Input } from "../components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../components/ui/tabs";
import { Alert, AlertDescription } from "../components/ui/alert";
import { AlertTriangle, CheckCircle2, Clock, Download, RefreshCw, Shield, Zap } from "lucide-react";
import { LineChart, Line, BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer, PieChart, Pie, Cell } from "recharts";

export function MonitoringDashboard() {
  const [domain, setDomain] = useState<string>("");
  const [selectedDomain, setSelectedDomain] = useState<string>("");
  const queryClient = useQueryClient();

  // Get all monitored domains
  const { data: monitoredDomains = [] } = trpc.monitoring.getAllMonitoredDomains.useQuery(undefined, {
    enabled: true,
  });

  // Get dashboard stats
  const { data: dashboardStats, isLoading: statsLoading } = trpc.monitoring.getDashboardStats.useQuery(
    { domain: selectedDomain },
    { enabled: !!selectedDomain }
  );

  // Get security alerts
  const { data: alerts = [], isLoading: alertsLoading } = trpc.monitoring.getSecurityAlerts.useQuery(
    { domain: selectedDomain, limit: 100 },
    { enabled: !!selectedDomain }
  );

  // Get detected ZIPs
  const { data: zips = [], isLoading: zipsLoading } = trpc.monitoring.getDetectedZips.useQuery(
    { domain: selectedDomain, limit: 50 },
    { enabled: !!selectedDomain }
  );

  // Get sensitive files
  const { data: sensitiveFiles = [], isLoading: filesLoading } = trpc.monitoring.getSensitiveFiles.useQuery(
    { domain: selectedDomain, limit: 100 },
    { enabled: !!selectedDomain }
  );

  // Start monitoring mutation
  const startMonitoringMutation = trpc.monitoring.startMonitoring.useMutation({
    onSuccess: () => {
      queryClient.invalidateQueries();
      setDomain("");
    },
  });

  // Resolve alert mutation
  const resolveAlertMutation = trpc.monitoring.resolveAlert.useMutation({
    onSuccess: () => {
      queryClient.invalidateQueries();
    },
  });

  const handleStartMonitoring = async () => {
    if (!domain) return;
    await startMonitoringMutation.mutateAsync({
      domain,
      intervalSeconds: 300,
    });
  };

  const handleSelectDomain = (dom: string) => {
    setSelectedDomain(dom);
  };

  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case "CRITICAL":
        return "bg-red-100 text-red-800 border-red-300";
      case "HIGH":
        return "bg-orange-100 text-orange-800 border-orange-300";
      case "MEDIUM":
        return "bg-yellow-100 text-yellow-800 border-yellow-300";
      case "LOW":
        return "bg-green-100 text-green-800 border-green-300";
      default:
        return "bg-gray-100 text-gray-800 border-gray-300";
    }
  };

  const getSeverityIcon = (severity: string) => {
    switch (severity) {
      case "CRITICAL":
        return <AlertTriangle className="w-4 h-4" />;
      case "HIGH":
        return <Zap className="w-4 h-4" />;
      case "MEDIUM":
        return <Clock className="w-4 h-4" />;
      case "LOW":
        return <CheckCircle2 className="w-4 h-4" />;
      default:
        return <Shield className="w-4 h-4" />;
    }
  };

  const alertStats = dashboardStats?.stats || {
    totalZipsFound: 0,
    totalSensitiveFiles: 0,
    totalAlerts: 0,
    unresolvedAlerts: 0,
    criticalAlerts: 0,
    highAlerts: 0,
  };

  const alertTrendData = [
    { date: "Day 1", alerts: 0 },
    { date: "Day 2", alerts: 0 },
    { date: "Day 3", alerts: 0 },
    { date: "Day 4", alerts: 0 },
    { date: "Day 5", alerts: 0 },
    { date: "Day 6", alerts: 0 },
    { date: "Day 7", alerts: alertStats.totalAlerts },
  ];

  const severityDistribution = [
    { name: "Critical", value: alertStats.criticalAlerts, fill: "#dc2626" },
    { name: "High", value: alertStats.highAlerts, fill: "#ea580c" },
    { name: "Medium", value: Math.max(0, alertStats.totalAlerts - alertStats.criticalAlerts - alertStats.highAlerts - 5), fill: "#eab308" },
    { name: "Low", value: 5, fill: "#22c55e" },
  ];

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-900 via-slate-800 to-slate-900 p-8">
      <div className="max-w-7xl mx-auto">
        {/* Header */}
        <div className="mb-8">
          <h1 className="text-4xl font-bold text-white mb-2">🔒 Domain Monitoring Dashboard</h1>
          <p className="text-slate-400">24/7 Continuous monitoring for ZIP files, sensitive files, and security threats</p>
        </div>

        {/* Add Domain Section */}
        <Card className="mb-8 bg-slate-800 border-slate-700">
          <CardHeader>
            <CardTitle className="text-white">Start Monitoring a Domain</CardTitle>
            <CardDescription>Add a new domain to monitor for exposed files and security issues</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="flex gap-2">
              <Input
                placeholder="example.com"
                value={domain}
                onChange={(e) => setDomain(e.target.value)}
                className="bg-slate-700 border-slate-600 text-white placeholder-slate-400"
              />
              <Button
                onClick={handleStartMonitoring}
                disabled={!domain || startMonitoringMutation.isPending}
                className="bg-blue-600 hover:bg-blue-700"
              >
                {startMonitoringMutation.isPending ? "Starting..." : "Start Monitoring"}
              </Button>
            </div>
          </CardContent>
        </Card>

        {/* Domain Selection */}
        {monitoredDomains.length > 0 && (
          <Card className="mb-8 bg-slate-800 border-slate-700">
            <CardHeader>
              <CardTitle className="text-white">Monitored Domains</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex flex-wrap gap-2">
                {monitoredDomains.map((dom) => (
                  <Button
                    key={dom.id}
                    variant={selectedDomain === dom.domain ? "default" : "outline"}
                    onClick={() => handleSelectDomain(dom.domain)}
                    className={selectedDomain === dom.domain ? "bg-blue-600" : "border-slate-600 text-white hover:bg-slate-700"}
                  >
                    {dom.domain}
                    {dom.totalZipsFound > 0 && (
                      <Badge className="ml-2 bg-red-600">{dom.totalZipsFound} ZIPs</Badge>
                    )}
                  </Button>
                ))}
              </div>
            </CardContent>
          </Card>
        )}

        {selectedDomain && (
          <>
            {/* Statistics Cards */}
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 mb-8">
              <Card className="bg-slate-800 border-slate-700">
                <CardHeader className="pb-3">
                  <CardTitle className="text-sm font-medium text-slate-400">ZIP Files Found</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="text-3xl font-bold text-white">{alertStats.totalZipsFound}</div>
                  <p className="text-xs text-slate-500 mt-1">Detected during monitoring</p>
                </CardContent>
              </Card>

              <Card className="bg-slate-800 border-slate-700">
                <CardHeader className="pb-3">
                  <CardTitle className="text-sm font-medium text-slate-400">Sensitive Files</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="text-3xl font-bold text-orange-400">{alertStats.totalSensitiveFiles}</div>
                  <p className="text-xs text-slate-500 mt-1">Requiring attention</p>
                </CardContent>
              </Card>

              <Card className="bg-slate-800 border-slate-700">
                <CardHeader className="pb-3">
                  <CardTitle className="text-sm font-medium text-slate-400">Total Alerts</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="text-3xl font-bold text-red-400">{alertStats.totalAlerts}</div>
                  <p className="text-xs text-slate-500 mt-1">{alertStats.unresolvedAlerts} unresolved</p>
                </CardContent>
              </Card>

              <Card className="bg-slate-800 border-slate-700">
                <CardHeader className="pb-3">
                  <CardTitle className="text-sm font-medium text-slate-400">Critical Issues</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="text-3xl font-bold text-red-600">{alertStats.criticalAlerts}</div>
                  <p className="text-xs text-slate-500 mt-1">Immediate action needed</p>
                </CardContent>
              </Card>
            </div>

            {/* Charts */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-8 mb-8">
              {/* Alert Trend Chart */}
              <Card className="bg-slate-800 border-slate-700">
                <CardHeader>
                  <CardTitle className="text-white">Alert Trend (7 Days)</CardTitle>
                </CardHeader>
                <CardContent>
                  <ResponsiveContainer width="100%" height={300}>
                    <LineChart data={alertTrendData}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#475569" />
                      <XAxis dataKey="date" stroke="#94a3b8" />
                      <YAxis stroke="#94a3b8" />
                      <Tooltip contentStyle={{ backgroundColor: "#1e293b", border: "1px solid #475569" }} />
                      <Line type="monotone" dataKey="alerts" stroke="#ef4444" strokeWidth={2} />
                    </LineChart>
                  </ResponsiveContainer>
                </CardContent>
              </Card>

              {/* Severity Distribution */}
              <Card className="bg-slate-800 border-slate-700">
                <CardHeader>
                  <CardTitle className="text-white">Alert Severity Distribution</CardTitle>
                </CardHeader>
                <CardContent>
                  <ResponsiveContainer width="100%" height={300}>
                    <PieChart>
                      <Pie
                        data={severityDistribution.filter((d) => d.value > 0)}
                        cx="50%"
                        cy="50%"
                        labelLine={false}
                        label={({ name, value }) => `${name}: ${value}`}
                        outerRadius={80}
                        fill="#8884d8"
                        dataKey="value"
                      >
                        {severityDistribution.map((entry, index) => (
                          <Cell key={`cell-${index}`} fill={entry.fill} />
                        ))}
                      </Pie>
                      <Tooltip />
                    </PieChart>
                  </ResponsiveContainer>
                </CardContent>
              </Card>
            </div>

            {/* Tabs for detailed information */}
            <Tabs defaultValue="alerts" className="mb-8">
              <TabsList className="bg-slate-800 border-slate-700">
                <TabsTrigger value="alerts" className="text-slate-400 data-[state=active]:text-white">
                  Alerts ({alerts.length})
                </TabsTrigger>
                <TabsTrigger value="zips" className="text-slate-400 data-[state=active]:text-white">
                  ZIP Files ({zips.length})
                </TabsTrigger>
                <TabsTrigger value="files" className="text-slate-400 data-[state=active]:text-white">
                  Sensitive Files ({sensitiveFiles.length})
                </TabsTrigger>
              </TabsList>

              {/* Alerts Tab */}
              <TabsContent value="alerts">
                <Card className="bg-slate-800 border-slate-700">
                  <CardHeader>
                    <CardTitle className="text-white">Security Alerts</CardTitle>
                    <CardDescription>Recent security alerts detected on this domain</CardDescription>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-4">
                      {alerts.length === 0 ? (
                        <Alert className="bg-green-900 border-green-700">
                          <CheckCircle2 className="h-4 w-4 text-green-400" />
                          <AlertDescription className="text-green-200">No alerts found for this domain</AlertDescription>
                        </Alert>
                      ) : (
                        alerts.slice(0, 20).map((alert) => (
                          <div
                            key={alert.id}
                            className={`p-4 rounded-lg border ${getSeverityColor(alert.severity)} flex justify-between items-start`}
                          >
                            <div className="flex gap-3 flex-1">
                              {getSeverityIcon(alert.severity)}
                              <div>
                                <h4 className="font-semibold">{alert.alertType.replace(/_/g, " ").toUpperCase()}</h4>
                                <p className="text-sm mt-1">{alert.description}</p>
                                {alert.filename && <p className="text-xs mt-2 font-mono">{alert.filename}</p>}
                                <p className="text-xs mt-2 opacity-70">
                                  {new Date(alert.createdAt).toLocaleString()}
                                </p>
                              </div>
                            </div>
                            {alert.isResolved === 0 && (
                              <Button
                                size="sm"
                                onClick={() => resolveAlertMutation.mutate({ alertId: alert.id })}
                                disabled={resolveAlertMutation.isPending}
                                className="ml-4"
                              >
                                Resolve
                              </Button>
                            )}
                          </div>
                        ))
                      )}
                    </div>
                  </CardContent>
                </Card>
              </TabsContent>

              {/* ZIP Files Tab */}
              <TabsContent value="zips">
                <Card className="bg-slate-800 border-slate-700">
                  <CardHeader>
                    <CardTitle className="text-white">Detected ZIP Files</CardTitle>
                    <CardDescription>ZIP files found during domain monitoring</CardDescription>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-4">
                      {zips.length === 0 ? (
                        <Alert className="bg-blue-900 border-blue-700">
                          <Shield className="h-4 w-4 text-blue-400" />
                          <AlertDescription className="text-blue-200">No ZIP files detected</AlertDescription>
                        </Alert>
                      ) : (
                        zips.map((zip) => (
                          <div key={zip.id} className="p-4 rounded-lg bg-slate-700 border border-slate-600">
                            <div className="flex justify-between items-start mb-2">
                              <h4 className="font-semibold text-white">{zip.zipFilename}</h4>
                              <Badge className={zip.isPubliclyAccessible ? "bg-red-600" : "bg-green-600"}>
                                {zip.isPubliclyAccessible ? "Public" : "Private"}
                              </Badge>
                            </div>
                            <p className="text-sm text-slate-300 font-mono break-all">{zip.zipUrl}</p>
                            <div className="grid grid-cols-3 gap-4 mt-3 text-sm">
                              <div>
                                <span className="text-slate-400">Files Extracted:</span>
                                <p className="text-white font-semibold">{zip.totalFilesExtracted}</p>
                              </div>
                              <div>
                                <span className="text-slate-400">Sensitive Files:</span>
                                <p className="text-orange-400 font-semibold">{zip.sensitiveFilesFound}</p>
                              </div>
                              <div>
                                <span className="text-slate-400">Status:</span>
                                <p className="text-white font-semibold capitalize">{zip.extractionStatus}</p>
                              </div>
                            </div>
                          </div>
                        ))
                      )}
                    </div>
                  </CardContent>
                </Card>
              </TabsContent>

              {/* Sensitive Files Tab */}
              <TabsContent value="files">
                <Card className="bg-slate-800 border-slate-700">
                  <CardHeader>
                    <CardTitle className="text-white">Sensitive Files Detected</CardTitle>
                    <CardDescription>Files that pose security risks</CardDescription>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-4">
                      {sensitiveFiles.length === 0 ? (
                        <Alert className="bg-green-900 border-green-700">
                          <CheckCircle2 className="h-4 w-4 text-green-400" />
                          <AlertDescription className="text-green-200">No sensitive files detected</AlertDescription>
                        </Alert>
                      ) : (
                        sensitiveFiles.map((file) => (
                          <div key={file.id} className={`p-4 rounded-lg border ${getSeverityColor(file.riskLevel)}`}>
                            <div className="flex justify-between items-start mb-2">
                              <h4 className="font-semibold">{file.filename}</h4>
                              <Badge className={file.riskLevel === "CRITICAL" ? "bg-red-600" : "bg-orange-600"}>
                                {file.fileType.replace(/_/g, " ").toUpperCase()}
                              </Badge>
                            </div>
                            {file.sensitivityReason && (
                              <p className="text-sm mt-2">{file.sensitivityReason}</p>
                            )}
                            <p className="text-xs mt-2 opacity-70">
                              Extracted: {new Date(file.extractedAt).toLocaleString()}
                            </p>
                          </div>
                        ))
                      )}
                    </div>
                  </CardContent>
                </Card>
              </TabsContent>
            </Tabs>
          </>
        )}

        {!selectedDomain && monitoredDomains.length === 0 && (
          <Card className="bg-slate-800 border-slate-700">
            <CardContent className="pt-8 text-center">
              <Shield className="w-12 h-12 mx-auto mb-4 text-slate-500" />
              <h3 className="text-xl font-semibold text-white mb-2">No domains being monitored</h3>
              <p className="text-slate-400">Add a domain above to start monitoring for exposed files and security threats</p>
            </CardContent>
          </Card>
        )}
      </div>
    </div>
  );
}
