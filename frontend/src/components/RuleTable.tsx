import type { Rule } from "../api";

function riskClass(score: number) {
  if (score >= 90) return "bg-red-50 text-red-700";
  if (score >= 70) return "bg-orange-50 text-orange-700";
  if (score >= 40) return "bg-amber-50 text-amber-700";
  return "bg-green-50 text-green-700";
}

export default function RuleTable({ rules }: { rules: Rule[] }) {
  return (
    <section className="rounded-lg border border-slate-200 bg-white shadow-sm">
      <div className="border-b border-slate-200 p-4">
        <h2 className="text-lg font-semibold text-slate-950">Parsed Rules</h2>
        <p className="text-sm text-slate-500">Normalized policy fields used by the audit engine.</p>
      </div>
      <div className="overflow-x-auto">
        <table className="min-w-full divide-y divide-slate-200">
          <thead className="table-header">
            <tr>
              <th className="px-4 py-3">Risk</th>
              <th className="px-4 py-3">Rule</th>
              <th className="px-4 py-3">Action</th>
              <th className="px-4 py-3">Source</th>
              <th className="px-4 py-3">Destination</th>
              <th className="px-4 py-3">Service</th>
              <th className="px-4 py-3">Port</th>
              <th className="px-4 py-3">Logging</th>
              <th className="px-4 py-3">Hits</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 text-sm">
            {rules.map((rule) => (
              <tr key={rule.rule_id} className="align-top">
                <td className="px-4 py-3">
                  <span className={`inline-flex min-w-12 justify-center rounded-md px-2 py-1 text-xs font-bold ${riskClass(rule.risk_score)}`}>
                    {rule.risk_score}
                  </span>
                </td>
                <td className="min-w-48 px-4 py-3">
                  <p className="font-semibold text-slate-950">{rule.name || "Unnamed rule"}</p>
                  <p className="mt-1 font-mono text-xs text-slate-500">ID {rule.rule_id}</p>
                </td>
                <td className="px-4 py-3 capitalize text-slate-700">{rule.action}</td>
                <td className="min-w-44 px-4 py-3 font-mono text-xs text-slate-700">{rule.source}</td>
                <td className="min-w-44 px-4 py-3 font-mono text-xs text-slate-700">{rule.destination}</td>
                <td className="px-4 py-3 text-slate-700">{rule.service}</td>
                <td className="px-4 py-3 font-mono text-xs text-slate-700">{rule.port}</td>
                <td className="px-4 py-3 text-slate-700">{rule.logging ? "Enabled" : "Disabled"}</td>
                <td className="px-4 py-3 text-slate-700">{rule.hit_count ?? "-"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
