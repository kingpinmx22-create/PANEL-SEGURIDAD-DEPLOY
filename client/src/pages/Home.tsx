import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Shield, Zap, Download, ArrowRight, CheckCircle2, Code2, Gauge } from "lucide-react";
import { useLocation } from "wouter";

export default function Home() {
  const [, navigate] = useLocation();

  const features = [
    {
      icon: Shield,
      title: "Template-Based Scanning",
      description: "Powered by Nuclei templates and open-source security templates for comprehensive vulnerability detection.",
    },
    {
      icon: Zap,
      title: "Free & Unlimited",
      description: "No limits, no premium features. Scan as many targets as you need without any restrictions.",
    },
    {
      icon: Download,
      title: "Detailed Reports",
      description: "Export comprehensive vulnerability reports in JSON format with remediation guidance.",
    },
    {
      icon: Code2,
      title: "Custom Templates",
      description: "Load templates from any URL. Support for Nuclei, Burp Suite, and custom security templates.",
    },
    {
      icon: Gauge,
      title: "Advanced Analysis",
      description: "Detect security issues including CVEs, misconfigurations, weak headers, and more.",
    },
    {
      icon: CheckCircle2,
      title: "Real-Time Results",
      description: "Get instant vulnerability detection with detailed evidence and remediation steps.",
    },
  ];

  const templateCategories = [
    { name: "CVE Detection", count: "1000+" },
    { name: "Web Vulnerabilities", count: "500+" },
    { name: "Misconfigurations", count: "300+" },
    { name: "Security Headers", count: "200+" },
    { name: "Exposure Detection", count: "150+" },
    { name: "Authentication", count: "100+" },
  ];

  return (
    <div className="min-h-screen bg-background text-foreground">
      {/* Hero Section */}
      <div className="border-b border-border">
        <div className="container max-w-6xl mx-auto px-4 py-20">
          <div className="max-w-3xl">
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-accent/10 border border-accent/20 mb-6">
              <Shield className="w-4 h-4 text-accent" />
              <span className="text-sm text-accent font-medium">Advanced Vulnerability Scanner</span>
            </div>
            <h1 className="text-5xl md:text-6xl font-bold mb-6 leading-tight">
              Free Vulnerability Scanning Powered by Nuclei Templates
            </h1>
            <p className="text-xl text-muted-foreground mb-8">
              Comprehensive security scanning with template-based detection. No limits, no premium features. Scan unlimited targets and get detailed reports with remediation guidance.
            </p>
            <div className="flex gap-4 flex-wrap">
              <Button
                onClick={() => navigate("/scanner")}
                className="bg-accent text-accent-foreground hover:bg-accent/90 gap-2 px-6 py-6 text-lg"
              >
                Start Scanning Now
                <ArrowRight className="w-5 h-5" />
              </Button>
              <Button
                variant="outline"
                className="border-border hover:bg-card px-6 py-6 text-lg"
              >
                View Documentation
              </Button>
            </div>
          </div>
        </div>
      </div>

      {/* Features Grid */}
      <div className="container max-w-6xl mx-auto px-4 py-20">
        <div className="mb-12">
          <h2 className="text-3xl font-bold mb-4">Powerful Security Scanning</h2>
          <p className="text-muted-foreground text-lg">
            Comprehensive vulnerability detection with advanced features and unlimited scanning capabilities.
          </p>
        </div>
        <div className="grid md:grid-cols-3 gap-6">
          {features.map((feature, idx) => {
            const Icon = feature.icon;
            return (
              <Card key={idx} className="bg-card border-border p-6 hover:border-accent/50 transition">
                <Icon className="w-10 h-10 text-accent mb-4" />
                <h3 className="font-bold text-lg mb-2">{feature.title}</h3>
                <p className="text-muted-foreground text-sm">{feature.description}</p>
              </Card>
            );
          })}
        </div>
      </div>

      {/* Template Categories */}
      <div className="bg-card/50 border-y border-border">
        <div className="container max-w-6xl mx-auto px-4 py-20">
          <div className="mb-12">
            <h2 className="text-3xl font-bold mb-4">Extensive Template Library</h2>
            <p className="text-muted-foreground text-lg">
              Access thousands of security templates for comprehensive vulnerability detection.
            </p>
          </div>
          <div className="grid md:grid-cols-3 gap-6">
            {templateCategories.map((category, idx) => (
              <Card key={idx} className="bg-background border-border p-6 text-center hover:border-accent/50 transition">
                <p className="text-3xl font-bold text-accent mb-2">{category.count}</p>
                <p className="text-muted-foreground">{category.name}</p>
              </Card>
            ))}
          </div>
        </div>
      </div>

      {/* How It Works */}
      <div className="container max-w-6xl mx-auto px-4 py-20">
        <div className="mb-12">
          <h2 className="text-3xl font-bold mb-4">How It Works</h2>
          <p className="text-muted-foreground text-lg">
            Simple three-step process to scan your targets for vulnerabilities.
          </p>
        </div>
        <div className="grid md:grid-cols-3 gap-8">
          <div className="relative">
            <div className="absolute top-0 left-0 w-12 h-12 rounded-full bg-accent/20 border-2 border-accent flex items-center justify-center">
              <span className="font-bold text-accent">1</span>
            </div>
            <div className="ml-16">
              <h3 className="font-bold text-lg mb-2">Enter Target URL</h3>
              <p className="text-muted-foreground">
                Provide the URL or domain you want to scan for vulnerabilities.
              </p>
            </div>
          </div>
          <div className="relative">
            <div className="absolute top-0 left-0 w-12 h-12 rounded-full bg-accent/20 border-2 border-accent flex items-center justify-center">
              <span className="font-bold text-accent">2</span>
            </div>
            <div className="ml-16">
              <h3 className="font-bold text-lg mb-2">Select Templates</h3>
              <p className="text-muted-foreground">
                Choose from thousands of security templates or load custom ones from URLs.
              </p>
            </div>
          </div>
          <div className="relative">
            <div className="absolute top-0 left-0 w-12 h-12 rounded-full bg-accent/20 border-2 border-accent flex items-center justify-center">
              <span className="font-bold text-accent">3</span>
            </div>
            <div className="ml-16">
              <h3 className="font-bold text-lg mb-2">Get Results</h3>
              <p className="text-muted-foreground">
                Receive detailed vulnerability reports with remediation guidance.
              </p>
            </div>
          </div>
        </div>
      </div>

      {/* CTA Section */}
      <div className="bg-accent/5 border-y border-border">
        <div className="container max-w-6xl mx-auto px-4 py-20 text-center">
          <h2 className="text-4xl font-bold mb-4">Ready to Scan?</h2>
          <p className="text-muted-foreground text-lg mb-8 max-w-2xl mx-auto">
            Start scanning your targets now with our advanced vulnerability scanner. No registration required, completely free.
          </p>
          <Button
            onClick={() => navigate("/scanner")}
            className="bg-accent text-accent-foreground hover:bg-accent/90 gap-2 px-8 py-6 text-lg"
          >
            Launch Scanner
            <Zap className="w-5 h-5" />
          </Button>
        </div>
      </div>

      {/* Footer */}
      <div className="border-t border-border">
        <div className="container max-w-6xl mx-auto px-4 py-12">
          <div className="grid md:grid-cols-4 gap-8 mb-8">
            <div>
              <h3 className="font-bold mb-4">Scanner</h3>
              <ul className="space-y-2 text-sm text-muted-foreground">
                <li><a href="#" className="hover:text-foreground transition">Vulnerability Scan</a></li>
                <li><a href="#" className="hover:text-foreground transition">Template Library</a></li>
                <li><a href="#" className="hover:text-foreground transition">Custom Templates</a></li>
              </ul>
            </div>
            <div>
              <h3 className="font-bold mb-4">Resources</h3>
              <ul className="space-y-2 text-sm text-muted-foreground">
                <li><a href="#" className="hover:text-foreground transition">Documentation</a></li>
                <li><a href="#" className="hover:text-foreground transition">API Reference</a></li>
                <li><a href="#" className="hover:text-foreground transition">Templates</a></li>
              </ul>
            </div>
            <div>
              <h3 className="font-bold mb-4">Community</h3>
              <ul className="space-y-2 text-sm text-muted-foreground">
                <li><a href="#" className="hover:text-foreground transition">GitHub</a></li>
                <li><a href="#" className="hover:text-foreground transition">Discord</a></li>
                <li><a href="#" className="hover:text-foreground transition">Twitter</a></li>
              </ul>
            </div>
            <div>
              <h3 className="font-bold mb-4">Legal</h3>
              <ul className="space-y-2 text-sm text-muted-foreground">
                <li><a href="#" className="hover:text-foreground transition">Privacy Policy</a></li>
                <li><a href="#" className="hover:text-foreground transition">Terms of Service</a></li>
                <li><a href="#" className="hover:text-foreground transition">License</a></li>
              </ul>
            </div>
          </div>
          <div className="border-t border-border pt-8 text-center text-sm text-muted-foreground">
            <p>&copy; 2026 Advanced Vulnerability Scanner. All rights reserved. Powered by Nuclei Templates.</p>
          </div>
        </div>
      </div>
    </div>
  );
}
