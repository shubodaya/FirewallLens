import { ExternalLink } from "lucide-react";
import { Link } from "react-router-dom";

import type { AuditSummary } from "../api";

export default function AuditHistory({ audits }: { audits: AuditSummary[] }) {
  return (
    <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white shadow-sm">
      <table className="min-w-full divide-y divide-slate-200">
        <thead className="table-header">
          <tr>
            <th className="px-4 py-3">Audit</th>
            <th className="px-4 py-3">Vendor</th>
            <th className="px-4 py-3">Created</th>
            <th className="px-4 py-3">Rules</th>
            <th className="px-4 py-3">Findings</th>
            <th className="px-4 py-3">Critical/High</th>
            <th className="px-4 py-3">Risk</th>
            <th className="px-4 py-3">Open</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-200 text-sm">
          {audits.map((audit) => (
            <tr key={audit.id}>
              <td className="min-w-64 px-4 py-3 font-semibold text-slate-950">{audit.title}</td>
              <td className="px-4 py-3 capitalize text-slate-700">{audit.vendor}</td>
              <td className="px-4 py-3 text-slate-700">{new Date(audit.created_at).toLocaleString()}</td>
              <td className="px-4 py-3 text-slate-700">{audit.total_rules}</td>
              <td className="px-4 py-3 text-slate-700">{audit.total_findings}</td>
              <td className="px-4 py-3 text-slate-700">{audit.critical_count}/{audit.high_count}</td>
              <td className="px-4 py-3 font-semibold text-slate-900">{audit.average_risk_score}</td>
              <td className="px-4 py-3">
                <Link className="button-secondary px-3 py-1.5" to={`/audit/${audit.id}`}>
                  <ExternalLink aria-hidden className="h-4 w-4" />
                  Open
                </Link>
              </td>
            </tr>
          ))}
          {!audits.length && (
            <tr>
              <td className="px-4 py-8 text-center text-slate-500" colSpan={8}>No audits match the current filters.</td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}
