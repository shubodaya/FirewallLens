import { CheckCircle2 } from "lucide-react";

import type { RemediationItem } from "../api";
import SeverityBadge from "./SeverityBadge";

export default function RemediationPanel({ items }: { items: RemediationItem[] }) {
  return (
    <section className="rounded-lg border border-slate-200 bg-white shadow-sm">
      <div className="border-b border-slate-200 p-4">
        <h2 className="text-lg font-semibold text-slate-950">Remediation Plan</h2>
        <p className="text-sm text-slate-500">Prioritized actions ordered by severity.</p>
      </div>
      <div className="divide-y divide-slate-200">
        {items.map((item) => (
          <div className="grid gap-3 p-4 lg:grid-cols-[72px_120px_1fr]" key={`${item.priority}-${item.finding_type}-${item.affected_rule_ids.join("-")}`}>
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-600">
              <CheckCircle2 aria-hidden className="h-4 w-4 text-teal-700" />
              #{item.priority}
            </div>
            <div><SeverityBadge severity={item.severity} /></div>
            <div>
              <p className="font-semibold text-slate-950">{item.finding_type.replace(/_/g, " ")}</p>
              <p className="mt-1 text-sm text-slate-700">{item.action}</p>
              <p className="mt-2 text-xs text-slate-500">Rules {item.affected_rule_ids.join(", ")}. {item.validation}</p>
            </div>
          </div>
        ))}
        {!items.length && <p className="p-4 text-sm text-slate-500">No remediation actions were generated.</p>}
      </div>
    </section>
  );
}
