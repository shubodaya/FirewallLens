import { FileUp, PlayCircle } from "lucide-react";
import type { ChangeEvent } from "react";

import type { Vendor } from "../api";

export const sampleRules: Record<string, string> = {
  "Any-any and stale access": `rule_id,name,action,source_zone,source,destination_zone,destination,service,protocol,port,enabled,logging,description,hit_count,last_used,created_by,created_date
1,Emergency temporary allow,allow,any,any,any,any,any,any,any,true,false,,1245,2026-03-01,netops,2025-12-12
2,,allow,wan,0.0.0.0/0,dmz,10.10.5.20,HTTPS,tcp,443,true,false,,42,2026-01-15,app-team,2025-12-20
3,Legacy FTP exception,allow,wan,any,dmz,10.10.8.10,FTP,tcp,21,true,true,Legacy partner transfer,0,2025-01-15,netops,2024-01-01`,
  "Exposed admin services": `rule_id,name,action,source_zone,source,destination_zone,destination,service,protocol,port,enabled,logging,description,hit_count,last_used,created_by,created_date
100,Internet SSH to jump host,allow,wan,0.0.0.0/0,dmz,10.50.1.10,SSH,tcp,22,true,false,Temporary vendor SSH access,79,2026-04-01,infra,2026-02-05
101,Internet RDP to server,allow,wan,any,inside,10.60.3.25,RDP,tcp,3389,true,false,Emergency remote desktop,12,2026-03-21,windows-team,2026-01-10
102,Public SMB exposure,allow,wan,any,inside,10.60.4.20,SMB,tcp,445,true,true,Legacy file drop,5,2026-02-12,file-services,2025-11-11`,
  "Duplicate and conflicting rules": `rule_id,name,action,source_zone,source,destination_zone,destination,service,protocol,port,enabled,logging,description,hit_count,last_used,created_by,created_date
10,App web allow,allow,app,10.1.10.0/24,dmz,10.2.20.10,HTTPS,tcp,443,true,true,Approved application web path,1053,2026-04-20,secops,2026-01-02
11,Duplicate app web allow,allow,app,10.1.10.0/24,dmz,10.2.20.10,HTTPS,tcp,443,true,true,Duplicate of rule 10,998,2026-04-18,secops,2026-01-03
12,Conflicting app web deny,deny,app,10.1.10.0/24,dmz,10.2.20.10,HTTPS,tcp,443,true,true,Old deny retained below allow,0,2025-09-10,secops,2025-03-01`,
  "Shadowed rules": `rule_id,name,action,source_zone,source,destination_zone,destination,service,protocol,port,enabled,logging,description,hit_count,last_used,created_by,created_date
1,Broad data center allow,allow,inside,any,datacenter,10.0.0.0/8,any,any,any,true,true,Broad legacy interzone policy,90211,2026-04-25,network-team,2022-01-10
10,Shadowed payroll HTTPS,allow,inside,192.168.1.0/24,datacenter,10.0.1.5,HTTPS,tcp,443,true,true,Specific rule covered by rule 1,42,2026-04-18,payroll,2025-07-01`,
  "Clean baseline": `rule_id,name,action,source_zone,source,destination_zone,destination,service,protocol,port,enabled,logging,description,hit_count,last_used,created_by,created_date
200,User web to CRM,allow,user,10.10.20.0/24,app,10.30.10.15,HTTPS,tcp,443,true,true,CRM access approved CHG-1042 owner crm-team review 2026-10-01,43211,2026-04-27,crm-team,2026-01-15
201,App API to database,allow,app,10.30.10.15,db,10.40.1.10,PostgreSQL,tcp,5432,true,true,Application database path approved CHG-1043 owner app-team review 2026-10-01,12550,2026-04-25,app-team,2026-01-16
203,Deny user to database,deny,user,10.10.20.0/24,db,10.40.1.0/24,any,any,any,true,true,Default deny user direct database access,342,2026-04-27,security,2026-01-20`
};

const vendors: Vendor[] = ["generic", "fortinet", "sonicwall", "cisco", "paloalto", "checkpoint"];

type Props = {
  title: string;
  vendor: Vendor;
  rulesText: string;
  file: File | null;
  loading: boolean;
  onTitleChange: (value: string) => void;
  onVendorChange: (value: Vendor) => void;
  onRulesTextChange: (value: string) => void;
  onFileChange: (file: File | null) => void;
  onSubmit: () => void;
};

export default function RuleUpload({
  title,
  vendor,
  rulesText,
  file,
  loading,
  onTitleChange,
  onVendorChange,
  onRulesTextChange,
  onFileChange,
  onSubmit
}: Props) {
  function selectSample(event: ChangeEvent<HTMLSelectElement>) {
    const sample = sampleRules[event.target.value];
    if (sample) {
      onRulesTextChange(sample);
      onTitleChange(event.target.value);
      onFileChange(null);
    }
  }

  return (
    <section className="rounded-lg border border-slate-200 bg-white p-5 shadow-soft">
      <div className="grid gap-4 lg:grid-cols-2">
        <label className="block">
          <span className="mb-1 block text-sm font-semibold text-slate-700">Audit title</span>
          <input className="control" value={title} onChange={(event) => onTitleChange(event.target.value)} />
        </label>
        <label className="block">
          <span className="mb-1 block text-sm font-semibold text-slate-700">Firewall vendor</span>
          <select className="control capitalize" value={vendor} onChange={(event) => onVendorChange(event.target.value as Vendor)}>
            {vendors.map((item) => <option key={item} value={item}>{item}</option>)}
          </select>
        </label>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-[1fr_240px]">
        <label className="block">
          <span className="mb-1 block text-sm font-semibold text-slate-700">CSV rules</span>
          <textarea
            className="control min-h-80 font-mono text-xs leading-5"
            value={rulesText}
            onChange={(event) => onRulesTextChange(event.target.value)}
            placeholder="Paste CSV with headers such as rule_id,name,action,source,destination,service,protocol,port,enabled,logging,description"
          />
        </label>
        <div className="space-y-4">
          <label className="block">
            <span className="mb-1 block text-sm font-semibold text-slate-700">Sample rules</span>
            <select className="control" defaultValue="" onChange={selectSample}>
              <option value="" disabled>Select a sample</option>
              {Object.keys(sampleRules).map((sample) => <option value={sample} key={sample}>{sample}</option>)}
            </select>
          </label>

          <label className="flex min-h-36 cursor-pointer flex-col items-center justify-center gap-3 rounded-lg border border-dashed border-slate-300 bg-slate-50 p-4 text-center transition hover:border-teal-600 hover:bg-teal-50">
            <FileUp aria-hidden className="h-7 w-7 text-teal-700" />
            <span className="text-sm font-semibold text-slate-700">{file ? file.name : "Upload CSV file"}</span>
            <span className="text-xs text-slate-500">File input overrides pasted text for the audit run.</span>
            <input className="hidden" type="file" accept=".csv,text/csv,application/json" onChange={(event) => onFileChange(event.target.files?.[0] ?? null)} />
          </label>

          <button className="button-primary w-full py-3" disabled={loading || (!rulesText.trim() && !file)} onClick={onSubmit}>
            <PlayCircle aria-hidden className="h-5 w-5" />
            {loading ? "Analysing rules..." : "Analyse Rules"}
          </button>
        </div>
      </div>
    </section>
  );
}
