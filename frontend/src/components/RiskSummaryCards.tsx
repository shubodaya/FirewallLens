import { AlertTriangle, BarChart3, FileWarning, ShieldAlert, Table2 } from "lucide-react";

import type { AuditResult } from "../api";

const cardBase = "rounded-lg border border-slate-200 bg-white p-4 shadow-sm";

export default function RiskSummaryCards({ audit }: { audit: Pick<AuditResult, "total_rules" | "total_findings" | "critical_count" | "high_count" | "average_risk_score"> }) {
  const cards = [
    { label: "Total rules", value: audit.total_rules, icon: Table2, color: "text-slate-700" },
    { label: "Total findings", value: audit.total_findings, icon: FileWarning, color: "text-slate-700" },
    { label: "Critical", value: audit.critical_count, icon: ShieldAlert, color: "text-red-600" },
    { label: "High", value: audit.high_count, icon: AlertTriangle, color: "text-orange-600" },
    { label: "Average risk", value: audit.average_risk_score, icon: BarChart3, color: "text-teal-700" }
  ];

  return (
    <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
      {cards.map((card) => {
        const Icon = card.icon;
        return (
          <div className={cardBase} key={card.label}>
            <div className="flex items-center justify-between gap-3">
              <p className="text-sm font-medium text-slate-500">{card.label}</p>
              <Icon aria-hidden className={`h-5 w-5 ${card.color}`} />
            </div>
            <p className="mt-3 text-3xl font-bold text-slate-950">{card.value}</p>
          </div>
        );
      })}
    </div>
  );
}
