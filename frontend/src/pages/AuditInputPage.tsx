import { Clock3, FileSearch, History, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";

import { analyseRules, type Vendor } from "../api";
import RuleUpload, { sampleRules } from "../components/RuleUpload";

export default function AuditInputPage() {
  const navigate = useNavigate();
  const [title, setTitle] = useState("Risky Any-Any Internet Exposure");
  const [vendor, setVendor] = useState<Vendor>("generic");
  const [rulesText, setRulesText] = useState(sampleRules["Risky Any-Any Internet Exposure"]);
  const [file, setFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function submit() {
    setLoading(true);
    setError("");
    try {
      const audit = await analyseRules({ title, vendor, rulesText, file });
      navigate(`/audit/${audit.id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Audit analysis failed.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="page-shell">
      <div className="mx-auto flex w-full max-w-7xl flex-col gap-6 px-4 py-6 sm:px-6 lg:px-8">
        <header className="flex flex-col gap-5 border-b border-slate-300 pb-6 lg:flex-row lg:items-end lg:justify-between">
          <div className="max-w-3xl">
            <div className="mb-3 inline-flex items-center gap-2 rounded-md border border-teal-200 bg-teal-50 px-3 py-1 text-sm font-semibold text-teal-800">
              <ShieldCheck aria-hidden className="h-4 w-4" />
              Firewall Rule Risk Analyzer
            </div>
            <h1 className="text-4xl font-bold text-slate-950 sm:text-5xl">FirewallLens</h1>
            <p className="mt-3 max-w-2xl text-base leading-7 text-slate-600">
              Analyse firewall rules for any-any access, broad exposure, duplicate policies, shadowed entries, stale rules,
              missing logging, weak documentation, and remediation priorities.
            </p>
          </div>
          <Link className="button-secondary w-full sm:w-auto" to="/history">
            <History aria-hidden className="h-4 w-4" />
            Audit History
          </Link>
        </header>

        <section className="grid gap-3 md:grid-cols-3">
          {[
            {
              icon: FileSearch,
              title: "Normalize",
              body: "CSV or JSON policy exports are mapped into a common schema for consistent review."
            },
            {
              icon: ShieldCheck,
              title: "Detect",
              body: "The engine checks least privilege, risky services, duplicate rules, policy shadowing, and hygiene gaps."
            },
            {
              icon: Clock3,
              title: "Report",
              body: "Audit history, remediation actions, and a Markdown report are saved for review evidence."
            }
          ].map((item) => {
            const Icon = item.icon;
            return (
              <div className="rounded-lg border border-slate-200 bg-white p-4 shadow-sm" key={item.title}>
                <Icon aria-hidden className="h-6 w-6 text-teal-700" />
                <h2 className="mt-3 text-base font-semibold text-slate-950">{item.title}</h2>
                <p className="mt-1 text-sm leading-6 text-slate-600">{item.body}</p>
              </div>
            );
          })}
        </section>

        {error && (
          <div className="rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm font-medium text-red-700">
            {error}
          </div>
        )}

        <RuleUpload
          title={title}
          vendor={vendor}
          rulesText={rulesText}
          file={file}
          loading={loading}
          onTitleChange={setTitle}
          onVendorChange={setVendor}
          onRulesTextChange={setRulesText}
          onFileChange={setFile}
          onSubmit={submit}
        />
      </div>
    </main>
  );
}
