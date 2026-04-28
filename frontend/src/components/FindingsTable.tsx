import { Search } from "lucide-react";
import { useMemo, useState } from "react";

import type { Finding, Severity } from "../api";
import SeverityBadge from "./SeverityBadge";

const severities: Array<Severity | "all"> = ["all", "critical", "high", "medium", "low"];

export default function FindingsTable({ findings }: { findings: Finding[] }) {
  const [severity, setSeverity] = useState<Severity | "all">("all");
  const [type, setType] = useState("all");
  const [search, setSearch] = useState("");

  const types = useMemo(() => ["all", ...Array.from(new Set(findings.map((finding) => finding.finding_type))).sort()], [findings]);

  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase();
    return findings.filter((finding) => {
      const matchesSeverity = severity === "all" || finding.severity === severity;
      const matchesType = type === "all" || finding.finding_type === type;
      const searchable = [
        finding.title,
        finding.finding_type,
        finding.evidence,
        finding.affected_rule_ids.join(" ")
      ]
        .join(" ")
        .toLowerCase();
      return matchesSeverity && matchesType && (!query || searchable.includes(query));
    });
  }, [findings, search, severity, type]);

  return (
    <section className="rounded-lg border border-slate-200 bg-white shadow-sm">
      <div className="border-b border-slate-200 p-4">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h2 className="text-lg font-semibold text-slate-950">Findings</h2>
            <p className="text-sm text-slate-500">{filtered.length} of {findings.length} findings shown</p>
          </div>
          <div className="grid gap-2 sm:grid-cols-3 lg:w-[760px]">
            <label className="relative">
              <Search aria-hidden className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
              <input
                className="control pl-9"
                placeholder="Search rule ID, type, evidence"
                value={search}
                onChange={(event) => setSearch(event.target.value)}
              />
            </label>
            <select className="control" value={severity} onChange={(event) => setSeverity(event.target.value as Severity | "all")}>
              {severities.map((item) => (
                <option key={item} value={item}>{item === "all" ? "All severities" : item}</option>
              ))}
            </select>
            <select className="control" value={type} onChange={(event) => setType(event.target.value)}>
              {types.map((item) => (
                <option key={item} value={item}>{item === "all" ? "All finding types" : item}</option>
              ))}
            </select>
          </div>
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="min-w-full divide-y divide-slate-200">
          <thead className="table-header">
            <tr>
              <th className="px-4 py-3">Severity</th>
              <th className="px-4 py-3">Finding</th>
              <th className="px-4 py-3">Rules</th>
              <th className="px-4 py-3">Evidence</th>
              <th className="px-4 py-3">Recommended fix</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 text-sm">
            {filtered.map((finding) => (
              <tr key={finding.finding_id} className="align-top">
                <td className="whitespace-nowrap px-4 py-3"><SeverityBadge severity={finding.severity} /></td>
                <td className="min-w-56 px-4 py-3">
                  <p className="font-semibold text-slate-950">{finding.title}</p>
                  <p className="mt-1 text-xs text-slate-500">{finding.finding_type}</p>
                </td>
                <td className="px-4 py-3 font-mono text-xs text-slate-700">{finding.affected_rule_ids.join(", ")}</td>
                <td className="min-w-72 px-4 py-3 text-slate-700">{finding.evidence}</td>
                <td className="min-w-80 px-4 py-3 text-slate-700">{finding.recommended_fix}</td>
              </tr>
            ))}
            {!filtered.length && (
              <tr>
                <td className="px-4 py-8 text-center text-sm text-slate-500" colSpan={5}>
                  No findings match the current filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
