import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Upload, ArrowLeft, CheckCircle2, AlertCircle } from "lucide-react";
import { useLocation } from "wouter";
import { trpc } from "@/lib/trpc";
import { toast } from "sonner";

export default function BugSubmission() {
  const [, navigate] = useLocation();
  const [formData, setFormData] = useState({
    title: "",
    description: "",
    severity: "medium",
    pocDetails: "",
    affectedUrl: "",
    email: "",
  });
  const [files, setFiles] = useState<File[]>([]);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [submitted, setSubmitted] = useState(false);

  const handleInputChange = (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) => {
    const { name, value } = e.target;
    setFormData(prev => ({ ...prev, [name]: value }));
  };

  const handleSeverityChange = (value: string) => {
    setFormData(prev => ({ ...prev, severity: value }));
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files) {
      const newFiles = Array.from(e.target.files);
      const totalSize = files.reduce((sum, f) => sum + f.size, 0) + newFiles.reduce((sum, f) => sum + f.size, 0);
      
      if (totalSize > 100 * 1024 * 1024) {
        toast.error("Total file size cannot exceed 100MB");
        return;
      }
      
      setFiles(prev => [...prev, ...newFiles]);
    }
  };

  const removeFile = (index: number) => {
    setFiles(prev => prev.filter((_, i) => i !== index));
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    
    if (!formData.title || !formData.description || !formData.email) {
      toast.error("Please fill in all required fields");
      return;
    }

    setIsSubmitting(true);
    try {
      // Simulate submission - in real implementation, this would call a tRPC mutation
      await new Promise(resolve => setTimeout(resolve, 1500));
      
      setSubmitted(true);
      toast.success("Bug report submitted successfully!");
      
      setTimeout(() => {
        navigate("/");
      }, 3000);
    } catch (error) {
      toast.error("Failed to submit bug report. Please try again.");
    } finally {
      setIsSubmitting(false);
    }
  };

  if (submitted) {
    return (
      <div className="min-h-screen bg-background text-foreground flex items-center justify-center p-4">
        <Card className="bg-card border-border max-w-md w-full p-8 text-center space-y-6">
          <div className="flex justify-center">
            <CheckCircle2 className="w-16 h-16 text-secondary" />
          </div>
          <div>
            <h2 className="text-2xl font-bold mb-2">Thank You!</h2>
            <p className="text-muted-foreground">
              Your bug report has been submitted successfully. Our team will review it shortly.
            </p>
          </div>
          <div className="text-sm text-muted-foreground">
            Redirecting to home page...
          </div>
        </Card>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-background text-foreground">
      {/* Header */}
      <div className="border-b border-border">
        <div className="container max-w-4xl mx-auto px-4 py-6">
          <button 
            onClick={() => navigate("/")}
            className="flex items-center gap-2 text-accent hover:text-accent/80 transition mb-4"
          >
            <ArrowLeft className="w-4 h-4" />
            Back to Home
          </button>
          <h1 className="text-4xl font-bold mb-2">Report a Vulnerability</h1>
          <p className="text-muted-foreground">
            Help us improve security by reporting vulnerabilities responsibly
          </p>
        </div>
      </div>

      {/* Main Content */}
      <div className="container max-w-4xl mx-auto px-4 py-12">
        <div className="grid lg:grid-cols-3 gap-8">
          {/* Form */}
          <div className="lg:col-span-2">
            <form onSubmit={handleSubmit} className="space-y-6">
              {/* Title */}
              <div>
                <label className="block text-sm font-medium mb-2">
                  Vulnerability Title *
                </label>
                <Input
                  type="text"
                  name="title"
                  value={formData.title}
                  onChange={handleInputChange}
                  placeholder="e.g., SQL Injection in Login Form"
                  className="bg-card border-border"
                />
              </div>

              {/* Affected URL */}
              <div>
                <label className="block text-sm font-medium mb-2">
                  Affected URL *
                </label>
                <Input
                  type="url"
                  name="affectedUrl"
                  value={formData.affectedUrl}
                  onChange={handleInputChange}
                  placeholder="https://example.com/vulnerable-endpoint"
                  className="bg-card border-border"
                />
              </div>

              {/* Description */}
              <div>
                <label className="block text-sm font-medium mb-2">
                  Description *
                </label>
                <Textarea
                  name="description"
                  value={formData.description}
                  onChange={handleInputChange}
                  placeholder="Provide a detailed description of the vulnerability..."
                  rows={6}
                  className="bg-card border-border resize-none"
                />
              </div>

              {/* Severity */}
              <div>
                <label className="block text-sm font-medium mb-2">
                  Severity Level *
                </label>
                <Select value={formData.severity} onValueChange={handleSeverityChange}>
                  <SelectTrigger className="bg-card border-border">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent className="bg-card border-border">
                    <SelectItem value="low">Low</SelectItem>
                    <SelectItem value="medium">Medium</SelectItem>
                    <SelectItem value="high">High</SelectItem>
                    <SelectItem value="critical">Critical</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              {/* PoC Details */}
              <div>
                <label className="block text-sm font-medium mb-2">
                  Proof of Concept Details
                </label>
                <Textarea
                  name="pocDetails"
                  value={formData.pocDetails}
                  onChange={handleInputChange}
                  placeholder="Step-by-step instructions to reproduce the vulnerability..."
                  rows={4}
                  className="bg-card border-border resize-none"
                />
              </div>

              {/* Email */}
              <div>
                <label className="block text-sm font-medium mb-2">
                  Contact Email *
                </label>
                <Input
                  type="email"
                  name="email"
                  value={formData.email}
                  onChange={handleInputChange}
                  placeholder="your.email@example.com"
                  className="bg-card border-border"
                />
              </div>

              {/* File Upload */}
              <div>
                <label className="block text-sm font-medium mb-2">
                  Attachments
                </label>
                <div className="border-2 border-dashed border-border rounded-lg p-8 text-center hover:border-accent/50 transition cursor-pointer">
                  <input
                    type="file"
                    multiple
                    onChange={handleFileChange}
                    className="hidden"
                    id="file-upload"
                    accept=".pdf,.png,.jpg,.jpeg,.gif,.zip,.txt,.log"
                  />
                  <label htmlFor="file-upload" className="cursor-pointer">
                    <Upload className="w-8 h-8 text-accent mx-auto mb-2" />
                    <p className="text-sm font-medium">Click to upload or drag and drop</p>
                    <p className="text-xs text-muted-foreground mt-1">
                      PNG, JPG, PDF, ZIP, TXT up to 100MB total
                    </p>
                  </label>
                </div>

                {/* File List */}
                {files.length > 0 && (
                  <div className="mt-4 space-y-2">
                    {files.map((file, idx) => (
                      <div key={idx} className="flex items-center justify-between bg-card border border-border rounded p-3">
                        <span className="text-sm truncate">{file.name}</span>
                        <button
                          type="button"
                          onClick={() => removeFile(idx)}
                          className="text-destructive hover:text-destructive/80 text-xs"
                        >
                          Remove
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Submit Button */}
              <Button
                type="submit"
                disabled={isSubmitting}
                className="w-full bg-accent text-accent-foreground hover:bg-accent/90 h-12 text-base"
              >
                {isSubmitting ? "Submitting..." : "Submit Report"}
              </Button>
            </form>
          </div>

          {/* Sidebar */}
          <div className="space-y-6">
            {/* Guidelines */}
            <Card className="bg-card border-border p-6">
              <h3 className="font-bold mb-4 flex items-center gap-2">
                <AlertCircle className="w-5 h-5 text-accent" />
                Guidelines
              </h3>
              <ul className="space-y-3 text-sm text-muted-foreground">
                <li className="flex gap-2">
                  <span className="text-accent flex-shrink-0">•</span>
                  <span>Be clear and concise in your description</span>
                </li>
                <li className="flex gap-2">
                  <span className="text-accent flex-shrink-0">•</span>
                  <span>Include steps to reproduce the issue</span>
                </li>
                <li className="flex gap-2">
                  <span className="text-accent flex-shrink-0">•</span>
                  <span>Provide proof of concept if possible</span>
                </li>
                <li className="flex gap-2">
                  <span className="text-accent flex-shrink-0">•</span>
                  <span>Do not include sensitive data</span>
                </li>
                <li className="flex gap-2">
                  <span className="text-accent flex-shrink-0">•</span>
                  <span>Allow 30 days for review</span>
                </li>
              </ul>
            </Card>

            {/* Severity Info */}
            <Card className="bg-card border-border p-6">
              <h3 className="font-bold mb-4">Severity Levels</h3>
              <div className="space-y-2 text-sm">
                <div className="flex items-center gap-2">
                  <div className="w-3 h-3 rounded-full bg-green-500"></div>
                  <span>Low: Minor issues</span>
                </div>
                <div className="flex items-center gap-2">
                  <div className="w-3 h-3 rounded-full bg-yellow-500"></div>
                  <span>Medium: Moderate impact</span>
                </div>
                <div className="flex items-center gap-2">
                  <div className="w-3 h-3 rounded-full bg-orange-500"></div>
                  <span>High: Significant risk</span>
                </div>
                <div className="flex items-center gap-2">
                  <div className="w-3 h-3 rounded-full bg-red-500"></div>
                  <span>Critical: Severe threat</span>
                </div>
              </div>
            </Card>

            {/* Reward Info */}
            <Card className="bg-gradient-to-br from-accent/10 to-secondary/10 border border-accent/20 p-6">
              <h3 className="font-bold mb-2">Potential Rewards</h3>
              <div className="space-y-1 text-sm">
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Low:</span>
                  <span className="font-semibold">$100 - $500</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Medium:</span>
                  <span className="font-semibold">$500 - $2,500</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">High:</span>
                  <span className="font-semibold">$2,500 - $10,000</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Critical:</span>
                  <span className="font-semibold">$10,000+</span>
                </div>
              </div>
            </Card>
          </div>
        </div>
      </div>
    </div>
  );
}
