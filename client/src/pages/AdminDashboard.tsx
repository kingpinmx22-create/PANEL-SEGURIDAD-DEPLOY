import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Lock, LogOut, AlertCircle, CheckCircle2, Clock, TrendingUp, Users, Shield, Download, Trash2, Eye, EyeOff } from "lucide-react";
import { toast } from "sonner";

interface BugSubmission {
  id: string;
  title: string;
  reporter: string;
  severity: "critical" | "high" | "medium" | "low";
  status: "new" | "reviewing" | "fixed" | "rejected";
  date: string;
  reward?: number;
}

interface BlockedIP {
  id: string;
  ip: string;
  reason: string;
  blockedAt: string;
}

export default function AdminDashboard() {
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [username, setUsername] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [activeTab, setActiveTab] = useState("submissions");
  const [filterStatus, setFilterStatus] = useState("all");
  const [blockedIPs, setBlockedIPs] = useState<BlockedIP[]>([
    {
      id: "1",
      ip: "192.168.1.100",
      reason: "Malicious activity detected",
      blockedAt: "2026-03-01",
    },
    {
      id: "2",
      ip: "10.0.0.50",
      reason: "Spam submissions",
      blockedAt: "2026-02-28",
    },
  ]);
  const [newBlockIP, setNewBlockIP] = useState("");
  const [blockReason, setBlockReason] = useState("");

  const mockSubmissions: BugSubmission[] = [
    {
      id: "1",
      title: "SQL Injection in Login Form",
      reporter: "security.hunter@example.com",
      severity: "critical",
      status: "reviewing",
      date: "2026-03-04",
      reward: 5000,
    },
    {
      id: "2",
      title: "XSS Vulnerability in Comments",
      reporter: "bug.finder@example.com",
      severity: "high",
      status: "new",
      date: "2026-03-03",
    },
    {
      id: "3",
      title: "CSRF Token Missing",
      reporter: "researcher@example.com",
      severity: "high",
      status: "fixed",
      date: "2026-03-02",
      reward: 2000,
    },
    {
      id: "4",
      title: "Outdated Dependencies",
      reporter: "dev.security@example.com",
      severity: "medium",
      status: "reviewing",
      date: "2026-03-01",
    },
  ];

  const handleLogin = (e: React.FormEvent) => {
    e.preventDefault();
    
    // Hardcoded credentials for demo
    const validUsername = "reifherufg348f38";
    const validApiKey = "Q3hn5q8juIh9ZbcRrhu6sLmjcnIcIvmfq1hYuessxeNvF/MjoTukTXoe6XdCZgHsLE8p7HoHHymQIBo/YxkmhNl8KdfYaFHlpfv7bGKH+DMriuQmwWqan5s5X5qz0SONt454d+Bz32tv2f6KBylxMSpWzRzYBfF4oufSY1K3gpwxJCzX+hpSAJ190QdzMauJnG42zwP/012671+F81jswoBidGijlitw3JNc4xrQvpwND26Byu9TbTDFHIUAgSiNHjUnDyjLGnmZbMrjuxoWAw==";

    if (username === validUsername && apiKey === validApiKey) {
      setIsAuthenticated(true);
      toast.success("Authentication successful!");
      setUsername("");
      setApiKey("");
    } else {
      toast.error("Invalid credentials. Please try again.");
    }
  };

  const handleLogout = () => {
    setIsAuthenticated(false);
    setUsername("");
    setApiKey("");
    toast.success("Logged out successfully");
  };

  const handleBlockIP = () => {
    if (!newBlockIP || !blockReason) {
      toast.error("Please fill in all fields");
      return;
    }

    const newBlock: BlockedIP = {
      id: String(blockedIPs.length + 1),
      ip: newBlockIP,
      reason: blockReason,
      blockedAt: new Date().toISOString().split("T")[0],
    };

    setBlockedIPs([...blockedIPs, newBlock]);
    setNewBlockIP("");
    setBlockReason("");
    toast.success(`IP ${newBlockIP} has been blocked`);
  };

  const handleUnblockIP = (id: string) => {
    const ip = blockedIPs.find(b => b.id === id)?.ip;
    setBlockedIPs(blockedIPs.filter(b => b.id !== id));
    toast.success(`IP ${ip} has been unblocked`);
  };

  const handleExportReport = () => {
    toast.success("Report exported successfully!");
  };

  const getStatusColor = (status: string) => {
    switch (status) {
      case "new":
        return "bg-blue-500/20 text-blue-400 border-blue-500/30";
      case "reviewing":
        return "bg-yellow-500/20 text-yellow-400 border-yellow-500/30";
      case "fixed":
        return "bg-green-500/20 text-green-400 border-green-500/30";
      case "rejected":
        return "bg-red-500/20 text-red-400 border-red-500/30";
      default:
        return "bg-gray-500/20 text-gray-400 border-gray-500/30";
    }
  };

  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case "critical":
        return "text-red-400";
      case "high":
        return "text-orange-400";
      case "medium":
        return "text-yellow-400";
      case "low":
        return "text-green-400";
      default:
        return "text-gray-400";
    }
  };

  const filteredSubmissions = filterStatus === "all" 
    ? mockSubmissions 
    : mockSubmissions.filter(s => s.status === filterStatus);

  const stats = {
    total: mockSubmissions.length,
    new: mockSubmissions.filter(s => s.status === "new").length,
    critical: mockSubmissions.filter(s => s.severity === "critical").length,
    totalRewards: mockSubmissions.reduce((sum, s) => sum + (s.reward || 0), 0),
  };

  if (!isAuthenticated) {
    return (
      <div className="min-h-screen bg-background text-foreground flex items-center justify-center p-4">
        <Card className="bg-card border-border max-w-md w-full p-8 space-y-6">
          <div className="text-center space-y-2">
            <Lock className="w-12 h-12 text-accent mx-auto" />
            <h1 className="text-2xl font-bold">Admin Access</h1>
            <p className="text-sm text-muted-foreground">
              Dual Authentication Required
            </p>
          </div>

          <form onSubmit={handleLogin} className="space-y-4">
            <div>
              <label className="block text-sm font-medium mb-2">Username</label>
              <Input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="Enter username"
                className="bg-background border-border"
                autoComplete="off"
              />
            </div>

            <div>
              <label className="block text-sm font-medium mb-2">API Key</label>
              <div className="relative">
                <Input
                  type={showPassword ? "text" : "password"}
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  placeholder="Enter API key"
                  className="bg-background border-border pr-10"
                  autoComplete="off"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <Button
              type="submit"
              className="w-full bg-accent text-accent-foreground hover:bg-accent/90"
            >
              Authenticate
            </Button>
          </form>

          <div className="bg-card/50 border border-border rounded p-4 text-xs text-muted-foreground space-y-1">
            <p className="flex items-center gap-2">
              <AlertCircle className="w-4 h-4 text-accent flex-shrink-0" />
              This is a secure admin area
            </p>
            <p>Only authorized personnel can access this dashboard</p>
          </div>
        </Card>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-background text-foreground">
      {/* Header */}
      <div className="border-b border-border bg-card/50">
        <div className="container max-w-7xl mx-auto px-4 py-4 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <Shield className="w-8 h-8 text-accent" />
            <h1 className="text-2xl font-bold">Admin Dashboard</h1>
          </div>
          <Button
            onClick={handleLogout}
            variant="outline"
            className="gap-2 border-border hover:bg-card"
          >
            <LogOut className="w-4 h-4" />
            Logout
          </Button>
        </div>
      </div>

      {/* Stats */}
      <div className="container max-w-7xl mx-auto px-4 py-8">
        <div className="grid md:grid-cols-4 gap-4 mb-8">
          <Card className="bg-card border-border p-6">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-muted-foreground mb-1">Total Submissions</p>
                <p className="text-3xl font-bold">{stats.total}</p>
              </div>
              <TrendingUp className="w-8 h-8 text-accent opacity-50" />
            </div>
          </Card>
          <Card className="bg-card border-border p-6">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-muted-foreground mb-1">New Reports</p>
                <p className="text-3xl font-bold text-blue-400">{stats.new}</p>
              </div>
              <AlertCircle className="w-8 h-8 text-blue-400 opacity-50" />
            </div>
          </Card>
          <Card className="bg-card border-border p-6">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-muted-foreground mb-1">Critical Issues</p>
                <p className="text-3xl font-bold text-red-400">{stats.critical}</p>
              </div>
              <AlertCircle className="w-8 h-8 text-red-400 opacity-50" />
            </div>
          </Card>
          <Card className="bg-card border-border p-6">
            <div className="flex items-center justify-between">
              <div>
                <p className="text-sm text-muted-foreground mb-1">Total Rewards Paid</p>
                <p className="text-3xl font-bold text-secondary">${stats.totalRewards.toLocaleString()}</p>
              </div>
              <Users className="w-8 h-8 text-secondary opacity-50" />
            </div>
          </Card>
        </div>

        {/* Tabs */}
        <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
          <TabsList className="bg-card border border-border">
            <TabsTrigger value="submissions">Bug Submissions</TabsTrigger>
            <TabsTrigger value="ip-blocking">IP Blocking</TabsTrigger>
          </TabsList>

          {/* Submissions Tab */}
          <TabsContent value="submissions" className="space-y-4">
            <div className="flex flex-col md:flex-row gap-4 items-start md:items-center justify-between">
              <div className="flex gap-2">
                <Select value={filterStatus} onValueChange={setFilterStatus}>
                  <SelectTrigger className="w-40 bg-card border-border">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent className="bg-card border-border">
                    <SelectItem value="all">All Status</SelectItem>
                    <SelectItem value="new">New</SelectItem>
                    <SelectItem value="reviewing">Reviewing</SelectItem>
                    <SelectItem value="fixed">Fixed</SelectItem>
                    <SelectItem value="rejected">Rejected</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <Button
                onClick={handleExportReport}
                variant="outline"
                className="gap-2 border-border hover:bg-card"
              >
                <Download className="w-4 h-4" />
                Export Report
              </Button>
            </div>

            <div className="space-y-3">
              {filteredSubmissions.map((submission) => (
                <Card key={submission.id} className="bg-card border-border p-4 hover:border-accent/50 transition">
                  <div className="flex items-start justify-between gap-4">
                    <div className="flex-1">
                      <div className="flex items-center gap-2 mb-2">
                        <h3 className="font-bold">{submission.title}</h3>
                        <span className={`text-xs font-semibold px-2 py-1 rounded ${getSeverityColor(submission.severity)}`}>
                          {submission.severity.toUpperCase()}
                        </span>
                      </div>
                      <div className="grid md:grid-cols-2 gap-2 text-sm text-muted-foreground mb-3">
                        <p>Reporter: {submission.reporter}</p>
                        <p>Date: {submission.date}</p>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className={`text-xs font-semibold px-2 py-1 rounded border ${getStatusColor(submission.status)}`}>
                          {submission.status.toUpperCase()}
                        </span>
                        {submission.reward && (
                          <span className="text-xs font-semibold text-secondary">
                            Reward: ${submission.reward.toLocaleString()}
                          </span>
                        )}
                      </div>
                    </div>
                    <div className="flex gap-2">
                      <Button size="sm" variant="outline" className="border-border">
                        View
                      </Button>
                      <Button size="sm" variant="outline" className="border-border">
                        Edit
                      </Button>
                    </div>
                  </div>
                </Card>
              ))}
            </div>
          </TabsContent>

          {/* IP Blocking Tab */}
          <TabsContent value="ip-blocking" className="space-y-6">
            <Card className="bg-card border-border p-6">
              <h3 className="font-bold mb-4">Add Blocked IP</h3>
              <div className="space-y-4">
                <div>
                  <label className="block text-sm font-medium mb-2">IP Address</label>
                  <Input
                    type="text"
                    value={newBlockIP}
                    onChange={(e) => setNewBlockIP(e.target.value)}
                    placeholder="e.g., 192.168.1.100"
                    className="bg-background border-border"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium mb-2">Reason</label>
                  <Input
                    type="text"
                    value={blockReason}
                    onChange={(e) => setBlockReason(e.target.value)}
                    placeholder="e.g., Malicious activity detected"
                    className="bg-background border-border"
                  />
                </div>
                <Button
                  onClick={handleBlockIP}
                  className="bg-accent text-accent-foreground hover:bg-accent/90"
                >
                  Block IP
                </Button>
              </div>
            </Card>

            <div className="space-y-3">
              <h3 className="font-bold">Blocked IPs ({blockedIPs.length})</h3>
              {blockedIPs.map((block) => (
                <Card key={block.id} className="bg-card border-border p-4">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="font-mono font-semibold text-accent">{block.ip}</p>
                      <p className="text-sm text-muted-foreground">{block.reason}</p>
                      <p className="text-xs text-muted-foreground mt-1">Blocked: {block.blockedAt}</p>
                    </div>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => handleUnblockIP(block.id)}
                      className="border-destructive text-destructive hover:bg-destructive/10 gap-2"
                    >
                      <Trash2 className="w-4 h-4" />
                      Unblock
                    </Button>
                  </div>
                </Card>
              ))}
            </div>
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}
