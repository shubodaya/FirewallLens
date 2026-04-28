import { ArrowLeft, RefreshCw, Search } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";

import { getAudits, type AuditSummary } from "../api";
import AuditHistory from "../components/AuditHistory";

export default function AuditHistoryPage() {
  const [audits, setAudits] = useState<AuditSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [vendor, setVendor] = useState("all");
  const [severity, setSeverity] = useState("all");
  const [search, setSearch] = useState("");

  useEffect(() => {
    let mounted = true;
    async function loadAudits() {
      try {
        const result = await getAudits();
        if (mounted) setAudits(result);
      } catch (err) {
        if (mounted) setError(err instanceof Error ? err.message : "Unable to load audit history.");
      } finally {
        if (mounted) setLoading(false);
      }
    }
    loadAudits();
    return () => {
      mounted = false;
    };
  }, []);

  const vendors = useMemo(() => ["all", ...Array.from(new Set(audits.map((audit) => audit.vendor))).sort()], [audits]);
  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase();
    return audits.filter((audit) => {
      const matchesVendor = vendor === "all" || audit.vendor === vendor;
      const matchesSearch = !query || `${audit.title} ${audit.vendor}`.toLowerCase().includes(query);
      const matchesSeverity =
        severity === "all" ||
        (severity === "critical" && audit.critical_count > 0) ||
        (severity === "high" && audit.high_count > 0) ||
        (severity === "medium" && audit.medium_count > 0) ||
        (severity === "low" && audit.low_count > 0);
      return matchesVendor && matchesSearch && matchesSeverity;
    });
  }, [audits, search, severity, vendor]);

  return (
    <main className="page-shell">
      <div className="mx-auto flex w-full max-w-7xl flex-col gap-6 px-4 py-6 sm:px-6 lg:px-8">
        <div className="flex flex-col gap-4 border-b border-slate-300 pb-6 lg:flex-row lg:items-end lg:justify-between">
          <div>
            <Link className="button-secondary mb-4" to="/">
              <ArrowLeft aria-hidden className="h-4 w-4" />
              Back to Analyse Another Rule Set
            </Link>
            <h1 className="text-3xl font-bold text-slate-950">Audit History</h1>
            <p className="mt-2 text-sm text-slate-600">Saved firewall policy reviews from the local SQLite database.</p>
          </div>
          <div className="grid gap-2 sm:grid-cols-3 lg:w-[720px]">
            <label className="relative">
              <Search aria-hidden className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
              <input className="control pl-9" placeholder="Search audits" value={search} onChange={(event) => setSearch(event.target.value)} />
            </label>
            <select className="control" value={vendor} onChange={(event) => setVendor(event.target.value)}>
              {vendors.map((item) => <option key={item} value={item}>{item === "all" ? "All vendors" : item}</option>)}
            </select>
            <select className="control" value={severity} onChange={(event) => setSeverity(event.target.value)}>
              {["all", "critical", "high", "medium", "low"].map((item) => (
                <option key={item} value={item}>{item === "all" ? "Any severity" : item}</option>
              ))}
            </select>
          </div>
        </div>

        {loading && (
          <div className="flex items-center gap-3 rounded-lg border border-slate-200 bg-white px-5 py-4 text-sm font-semibold text-slate-700 shadow-sm">
            <RefreshCw aria-hidden className="h-4 w-4 animate-spin text-teal-700" />
            Loading audit history
          </div>
        )}

        {error && <div className="rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm font-medium text-red-700">{error}</div>}

        {!loading && !error && <AuditHistory audits={filtered} />}
      </div>
    </main>
  );
}
