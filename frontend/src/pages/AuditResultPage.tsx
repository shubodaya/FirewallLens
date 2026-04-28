import { ArrowLeft, Download, RefreshCw } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";

import { downloadReport, getAudit, type AuditResult } from "../api";
import FindingsTable from "../components/FindingsTable";
import RemediationPanel from "../components/RemediationPanel";
import RiskSummaryCards from "../components/RiskSummaryCards";
import RuleTable from "../components/RuleTable";

function RiskBreakdown({ audit }: { audit: AuditResult }) {
  const rows = [
    { label: "Critical", value: audit.critical_count, className: "bg-red-600" },
    { label: "High", value: audit.high_count, className: "bg-orange-500" },
    { label: "Medium", value: audit.medium_count, className: "bg-amber-500" },
    { label: "Low", value: audit.low_count, className: "bg-green-600" }
  ];
  const max = Math.max(...rows.map((row) => row.value), 1);
  return (
    <section className="rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
      <h2 className="text-lg font-semibold text-slate-950">Risk Breakdown</h2>
      <div className="mt-4 space-y-3">
        {rows.map((row) => (
          <div className="grid grid-cols-[88px_1fr_40px] items-center gap-3 text-sm" key={row.label}>
            <span className="font-medium text-slate-600">{row.label}</span>
            <div className="h-3 overflow-hidden rounded-full bg-slate-100">
              <div className={`h-full rounded-full ${row.className}`} style={{ width: `${(row.value / max) * 100}%` }} />
            </div>
            <span className="text-right font-semibold text-slate-800">{row.value}</span>
          </div>
        ))}
      </div>
    </section>
  );
}

export default function AuditResultPage() {
  const { id } = useParams();
  const [audit, setAudit] = useState<AuditResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [downloadError, setDownloadError] = useState("");

  useEffect(() => {
    let mounted = true;
    async function loadAudit() {
      if (!id) return;
      setLoading(true);
      setError("");
      try {
        const result = await getAudit(id);
        if (mounted) setAudit(result);
      } catch (err) {
        if (mounted) setError(err instanceof Error ? err.message : "Unable to load audit.");
      } finally {
        if (mounted) setLoading(false);
      }
    }
    loadAudit();
    return () => {
      mounted = false;
    };
  }, [id]);

  const created = useMemo(() => (audit ? new Date(audit.created_at).toLocaleString() : ""), [audit]);

  async function handleDownload() {
    if (!audit) return;
    setDownloadError("");
    try {
      await downloadReport(audit.id, audit.title);
    } catch (err) {
      setDownloadError(err instanceof Error ? err.message : "Unable to download report.");
    }
  }

  if (loading) {
    return (
      <main className="page-shell grid place-items-center p-8">
        <div className="flex items-center gap-3 rounded-lg border border-slate-200 bg-white px-5 py-4 text-sm font-semibold text-slate-700 shadow-sm">
          <RefreshCw aria-hidden className="h-4 w-4 animate-spin text-teal-700" />
          Loading audit result
        </div>
      </main>
    );
  }

  if (error || !audit) {
    return (
      <main className="page-shell grid place-items-center p-8">
        <div className="max-w-lg rounded-lg border border-red-200 bg-white p-6 shadow-sm">
          <h1 className="text-xl font-bold text-slate-950">Audit unavailable</h1>
          <p className="mt-2 text-sm text-red-700">{error || "No audit data was returned."}</p>
          <Link className="button-secondary mt-4" to="/">Back to Analyse Another Rule Set</Link>
        </div>
      </main>
    );
  }

  return (
    <main className="page-shell">
      <div className="mx-auto flex w-full max-w-7xl flex-col gap-6 px-4 py-6 sm:px-6 lg:px-8">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <Link className="button-secondary w-full sm:w-auto" to="/">
            <ArrowLeft aria-hidden className="h-4 w-4" />
            Back to Analyse Another Rule Set
          </Link>
          <button className="button-primary w-full sm:w-auto" onClick={handleDownload}>
            <Download aria-hidden className="h-4 w-4" />
            Download Markdown Report
          </button>
        </div>

        <header className="rounded-lg border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
            <div>
              <p className="text-sm font-semibold uppercase tracking-normal text-teal-700">{audit.vendor}</p>
              <h1 className="mt-1 text-3xl font-bold text-slate-950">{audit.title}</h1>
              <p className="mt-2 text-sm text-slate-500">Created {created}</p>
            </div>
            <div className="rounded-md border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-700">
              Audit ID <span className="font-mono font-semibold">{audit.id}</span>
            </div>
          </div>
          <p className="mt-4 max-w-5xl text-sm leading-6 text-slate-700">{audit.executive_summary}</p>
          {downloadError && <p className="mt-3 text-sm font-medium text-red-700">{downloadError}</p>}
        </header>

        <RiskSummaryCards audit={audit} />

        <div className="grid gap-6 lg:grid-cols-[1fr_360px]">
          <RiskBreakdown audit={audit} />
          <section className="rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
            <h2 className="text-lg font-semibold text-slate-950">Highest Risk Rules</h2>
            <div className="mt-4 space-y-3">
              {audit.highest_risk_rules.map((rule) => (
                <div className="flex items-center justify-between gap-3 border-b border-slate-100 pb-3 last:border-0 last:pb-0" key={rule.rule_id}>
                  <div>
                    <p className="font-semibold text-slate-900">{rule.name || `Rule ${rule.rule_id}`}</p>
                    <p className="font-mono text-xs text-slate-500">{rule.source} → {rule.destination} {rule.port}</p>
                  </div>
                  <span className="rounded-md bg-slate-100 px-2 py-1 text-sm font-bold text-slate-800">{rule.risk_score}</span>
                </div>
              ))}
            </div>
          </section>
        </div>

        <FindingsTable findings={audit.findings} />
        <RemediationPanel items={audit.remediation_plan} />
        <RuleTable rules={audit.rules} />
      </div>
    </main>
  );
}
