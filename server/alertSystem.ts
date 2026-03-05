import { getDb } from "./db";
import { securityAlerts, InsertSecurityAlert } from "../drizzle/schema";
import { eq, and } from "drizzle-orm";

/**
 * Alert System - Manages security alerts and notifications
 */
export class AlertSystem {
  private static instance: AlertSystem;
  private alertListeners: Map<string, Function[]> = new Map();

  private constructor() {}

  static getInstance(): AlertSystem {
    if (!AlertSystem.instance) {
      AlertSystem.instance = new AlertSystem();
    }
    return AlertSystem.instance;
  }

  /**
   * Create a new security alert
   */
  async createAlert(alert: InsertSecurityAlert): Promise<number> {
    const db = await getDb();
    if (!db) throw new Error("Database not available");

    const result = await db.insert(securityAlerts).values(alert);
    const alertId = (result as any).insertId;

    // Trigger alert listeners
    this.triggerAlert(alert.domain, {
      id: alertId,
      ...alert,
    });

    return alertId;
  }

  /**
   * Register alert listener for a domain
   */
  onAlert(domain: string, callback: Function): void {
    if (!this.alertListeners.has(domain)) {
      this.alertListeners.set(domain, []);
    }
    this.alertListeners.get(domain)!.push(callback);
  }

  /**
   * Remove alert listener
   */
  offAlert(domain: string, callback: Function): void {
    const listeners = this.alertListeners.get(domain);
    if (listeners) {
      const index = listeners.indexOf(callback);
      if (index > -1) {
        listeners.splice(index, 1);
      }
    }
  }

  /**
   * Trigger alert listeners
   */
  private triggerAlert(domain: string, alert: any): void {
    const listeners = this.alertListeners.get(domain) || [];
    listeners.forEach((callback) => {
      try {
        callback(alert);
      } catch (error) {
        console.error("[AlertSystem] Error in alert listener:", error);
      }
    });
  }

  /**
   * Get alert severity color
   */
  getSeverityColor(severity: string): string {
    switch (severity) {
      case "CRITICAL":
        return "#dc2626"; // red
      case "HIGH":
        return "#ea580c"; // orange
      case "MEDIUM":
        return "#eab308"; // yellow
      case "LOW":
        return "#22c55e"; // green
      default:
        return "#6b7280"; // gray
    }
  }

  /**
   * Get alert type description
   */
  getAlertTypeDescription(alertType: string): string {
    const descriptions: Record<string, string> = {
      private_key_detected: "Private cryptographic key detected",
      certificate_detected: "SSL/TLS certificate detected",
      sensitive_text_detected: "Sensitive text content detected",
      config_file_detected: "Configuration file with potential credentials",
      database_dump_detected: "Database dump or backup file detected",
      source_code_detected: "Source code with sensitive information",
    };
    return descriptions[alertType] || "Unknown alert type";
  }

  /**
   * Get recommended actions for alert
   */
  getRecommendedActions(alertType: string, severity: string): string[] {
    const actions: Record<string, string[]> = {
      private_key_detected: [
        "Immediately revoke the exposed private key",
        "Generate a new key pair",
        "Update all systems using this key",
        "Audit logs for unauthorized access",
        "Implement key rotation policy",
      ],
      certificate_detected: [
        "Review certificate validity and usage",
        "Check for unauthorized certificate usage",
        "Monitor certificate expiration",
        "Implement certificate pinning",
      ],
      config_file_detected: [
        "Remove sensitive configuration from public access",
        "Rotate all exposed credentials",
        "Implement environment variable management",
        "Use secrets management system",
      ],
      database_dump_detected: [
        "Remove database dump from public access",
        "Audit database for unauthorized access",
        "Notify affected users",
        "Implement database access controls",
        "Enable database encryption",
      ],
      source_code_detected: [
        "Review source code for hardcoded secrets",
        "Implement pre-commit hooks to prevent secret commits",
        "Rotate all exposed credentials",
        "Use secrets management system",
      ],
    };

    return actions[alertType] || ["Review and remediate the exposed file"];
  }

  /**
   * Send email notification (placeholder for actual implementation)
   */
  async sendEmailNotification(
    email: string,
    domain: string,
    alertType: string,
    severity: string,
    filename: string
  ): Promise<boolean> {
    try {
      // In a real implementation, this would send an actual email
      // For now, we'll just log it
      console.log(`[AlertSystem] Email notification would be sent to ${email}:`);
      console.log(`  Domain: ${domain}`);
      console.log(`  Alert Type: ${alertType}`);
      console.log(`  Severity: ${severity}`);
      console.log(`  File: ${filename}`);

      // TODO: Implement actual email sending using nodemailer or similar
      // const transporter = nodemailer.createTransport({...});
      // await transporter.sendMail({
      //   to: email,
      //   subject: `Security Alert: ${alertType} detected on ${domain}`,
      //   html: this.generateEmailTemplate(domain, alertType, severity, filename)
      // });

      return true;
    } catch (error) {
      console.error("[AlertSystem] Failed to send email notification:", error);
      return false;
    }
  }

  /**
   * Generate email template
   */
  private generateEmailTemplate(
    domain: string,
    alertType: string,
    severity: string,
    filename: string
  ): string {
    const description = this.getAlertTypeDescription(alertType);
    const actions = this.getRecommendedActions(alertType, severity);

    return `
      <html>
        <body style="font-family: Arial, sans-serif; color: #333;">
          <h2>Security Alert: ${description}</h2>
          <p><strong>Domain:</strong> ${domain}</p>
          <p><strong>Severity:</strong> <span style="color: ${this.getSeverityColor(severity)};">${severity}</span></p>
          <p><strong>File:</strong> ${filename}</p>
          
          <h3>Recommended Actions:</h3>
          <ul>
            ${actions.map((action) => `<li>${action}</li>`).join("")}
          </ul>
          
          <p>Please take immediate action to remediate this security issue.</p>
        </body>
      </html>
    `;
  }

  /**
   * Send Slack notification (placeholder)
   */
  async sendSlackNotification(
    webhookUrl: string,
    domain: string,
    alertType: string,
    severity: string,
    filename: string
  ): Promise<boolean> {
    try {
      // In a real implementation, this would send to Slack
      console.log(`[AlertSystem] Slack notification would be sent to webhook:`);
      console.log(`  Domain: ${domain}`);
      console.log(`  Alert Type: ${alertType}`);
      console.log(`  Severity: ${severity}`);
      console.log(`  File: ${filename}`);

      // TODO: Implement actual Slack integration
      // const axios = require('axios');
      // await axios.post(webhookUrl, {
      //   text: `🚨 Security Alert on ${domain}`,
      //   attachments: [{
      //     color: this.getSeverityColor(severity),
      //     fields: [...]
      //   }]
      // });

      return true;
    } catch (error) {
      console.error("[AlertSystem] Failed to send Slack notification:", error);
      return false;
    }
  }

  /**
   * Send webhook notification
   */
  async sendWebhookNotification(
    webhookUrl: string,
    domain: string,
    alertType: string,
    severity: string,
    filename: string,
    details: string
  ): Promise<boolean> {
    try {
      const axios = require("axios");
      const payload = {
        timestamp: new Date().toISOString(),
        domain,
        alertType,
        severity,
        filename,
        details,
        description: this.getAlertTypeDescription(alertType),
        recommendedActions: this.getRecommendedActions(alertType, severity),
      };

      await axios.post(webhookUrl, payload, {
        timeout: 5000,
      });

      return true;
    } catch (error) {
      console.error("[AlertSystem] Failed to send webhook notification:", error);
      return false;
    }
  }

  /**
   * Get alert statistics for a domain
   */
  async getAlertStats(domain: string): Promise<{
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    resolved: number;
    unresolved: number;
  }> {
    const db = await getDb();
    if (!db) throw new Error("Database not available");

    const alerts = await db.select().from(securityAlerts).where(eq(securityAlerts.domain, domain));

    return {
      total: alerts.length,
      critical: alerts.filter((a) => a.severity === "CRITICAL").length,
      high: alerts.filter((a) => a.severity === "HIGH").length,
      medium: alerts.filter((a) => a.severity === "MEDIUM").length,
      low: alerts.filter((a) => a.severity === "LOW").length,
      resolved: alerts.filter((a) => a.isResolved === 1).length,
      unresolved: alerts.filter((a) => a.isResolved === 0).length,
    };
  }

  /**
   * Get alert trends (last 7 days)
   */
  async getAlertTrends(domain: string): Promise<Array<{ date: string; count: number }>> {
    const db = await getDb();
    if (!db) throw new Error("Database not available");

    const alerts = await db.select().from(securityAlerts).where(eq(securityAlerts.domain, domain));

    // Group by date
    const trends: Record<string, number> = {};
    alerts.forEach((alert) => {
      const date = new Date(alert.createdAt).toISOString().split("T")[0];
      trends[date] = (trends[date] || 0) + 1;
    });

    return Object.entries(trends)
      .map(([date, count]) => ({ date, count }))
      .sort((a, b) => a.date.localeCompare(b.date));
  }

  /**
   * Get top alert types
   */
  async getTopAlertTypes(domain: string, limit: number = 5): Promise<Array<{ type: string; count: number }>> {
    const db = await getDb();
    if (!db) throw new Error("Database not available");

    const alerts = await db.select().from(securityAlerts).where(eq(securityAlerts.domain, domain));

    // Count by type
    const typeCounts: Record<string, number> = {};
    alerts.forEach((alert) => {
      typeCounts[alert.alertType] = (typeCounts[alert.alertType] || 0) + 1;
    });

    return Object.entries(typeCounts)
      .map(([type, count]) => ({ type, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, limit);
  }
}

export const alertSystem = AlertSystem.getInstance();
