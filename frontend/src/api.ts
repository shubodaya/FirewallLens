export const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || "http://localhost:8000";

export type Vendor = "generic" | "fortinet" | "sonicwall" | "cisco" | "paloalto" | "checkpoint";
export type Severity = "low" | "medium" | "high" | "critical";

export type Rule = {
  rule_id: string;
  name: string;
  action: string;
  source_zone: string;
  source: string;
  destination_zone: string;
  destination: string;
  service: string;
  protocol: string;
  port: string;
  enabled: boolean;
  logging: boolean;
  description: string;
  hit_count: number | null;
  last_used: string;
  created_by: string;
  created_date: string;
  risk_score: number;
};

export type Finding = {
  finding_id: string;
  finding_type: string;
  title: string;
  severity: Severity;
  affected_rule_ids: string[];
  evidence: string;
  explanation: string;
  impact: string;
  recommended_fix: string;
  safer_example_rule?: string | null;
  confidence: number;
};

export type RemediationItem = {
  priority: number;
  severity: Severity;
  finding_type: string;
  affected_rule_ids: string[];
  action: string;
  validation: string;
};

export type AuditSummary = {
  id: number;
  title: string;
  vendor: string;
  created_at: string;
  total_rules: number;
  total_findings: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  average_risk_score: number;
};

export type AuditResult = AuditSummary & {
  executive_summary: string;
  rules: Rule[];
  findings: Finding[];
  remediation_plan: RemediationItem[];
  highest_risk_rules: Rule[];
};

async function parseResponse<T>(response: Response): Promise<T> {
  if (!response.ok) {
    let message = `Request failed with status ${response.status}`;
    try {
      const payload = await response.json();
      message = payload.detail || message;
    } catch {
      // Response body is not JSON.
    }
    throw new Error(message);
  }
  return response.json() as Promise<T>;
}

export async function analyseRules(input: {
  title: string;
  vendor: Vendor;
  rulesText: string;
  file?: File | null;
}): Promise<AuditResult> {
  if (input.file) {
    const form = new FormData();
    form.append("title", input.title);
    form.append("vendor", input.vendor);
    form.append("file", input.file);
    form.append("rules_text", input.rulesText);
    return parseResponse<AuditResult>(
      await fetch(`${API_BASE_URL}/api/audits/analyse`, {
        method: "POST",
        body: form
      })
    );
  }

  return parseResponse<AuditResult>(
    await fetch(`${API_BASE_URL}/api/audits/analyse`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title: input.title,
        vendor: input.vendor,
        rules_text: input.rulesText
      })
    })
  );
}

export async function getAudits(): Promise<AuditSummary[]> {
  return parseResponse<AuditSummary[]>(await fetch(`${API_BASE_URL}/api/audits`));
}

export async function getAudit(id: string): Promise<AuditResult> {
  return parseResponse<AuditResult>(await fetch(`${API_BASE_URL}/api/audits/${id}`));
}

export async function downloadReport(id: number, title: string): Promise<void> {
  const response = await fetch(`${API_BASE_URL}/api/audits/${id}/report`);
  if (!response.ok) {
    throw new Error(`Report download failed with status ${response.status}`);
  }
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `${title.toLowerCase().replace(/[^a-z0-9]+/g, "-") || "firewalllens-audit"}.md`;
  link.click();
  URL.revokeObjectURL(url);
}
