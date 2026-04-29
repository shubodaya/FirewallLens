import { FileUp, PlayCircle } from "lucide-react";
import type { ChangeEvent } from "react";

import type { Vendor } from "../api";

const csvHeader =
  "rule_id,name,action,source_zone,source,destination_zone,destination,service,protocol,port,enabled,logging,description,hit_count,last_used,created_by,created_date";

function csv(rows: string[]) {
  return [csvHeader, ...rows].join("\n");
}

export const sampleRules: Record<string, string> = {
  "Risky Any-Any Internet Exposure": csv([
    "RISK-001,Emergency global permit,allow,untrust,any,any,any,any,any,any,true,false,Emergency breakglass rule without scope,18422,2026-04-20,netops,2026-04-18",
    "RISK-002,Legacy migration permit,allow,untrust,0.0.0.0/0,any,any,any,any,any,true,false,Migration shortcut left enabled,951,2026-04-12,netops,2026-03-01",
    "RISK-003,Partner inbound all ports,allow,internet,0.0.0.0/0,inside,10.44.0.0/15,any,any,any,true,false,Partner testing broad inbound access,305,2026-04-10,vendor-access,2026-02-15",
    "RISK-004,Public admin HTTPS,allow,wan,any,mgmt,10.90.0.10,HTTPS,tcp,443,true,false,Firewall manager exposed from internet,77,2026-04-23,network-team,2026-02-22",
    "RISK-005,Internet to internal RDP,allow,wan,0.0.0.0/0,server,10.25.8.20,RDP,tcp,3389,true,false,Temporary support RDP,41,2026-04-01,windows-team,2026-01-18",
    "RISK-006,Open outbound any,allow,inside,10.0.0.0/8,internet,any,any,any,any,true,true,Legacy outbound blanket access,225000,2026-04-27,network-team,2024-07-01",
    "RISK-007,Guest unrestricted egress,allow,guest,172.31.0.0/12,any,any,any,any,any,true,false,Guest network unrestricted egress,12122,2026-04-16,helpdesk,2025-09-10",
    "RISK-008,Broad DMZ HTTPS,allow,internet,0.0.0.0/0,dmz,10.10.10.0/24,HTTPS,tcp,443,true,true,Public web tier exposure,8920,2026-04-28,web-team,2026-01-05",
    "RISK-009,Internet database test,allow,wan,any,db,10.70.3.15,MySQL,tcp,3306,true,false,Database test access from internet,14,2026-04-22,data-team,2026-04-01",
    "RISK-010,Cleanup deny private to mgmt,deny,inside,10.20.0.0/16,mgmt,10.90.0.0/24,any,any,any,true,true,Explicit deny after broad permits,322,2026-04-24,security,2026-01-12"
  ]),
  "Exposed Administrative Services": csv([
    "ADMIN-001,Vendor SSH from internet,allow,wan,0.0.0.0/0,dmz,10.50.1.10,SSH,tcp,22,true,false,Vendor emergency SSH,79,2026-04-23,infra,2026-02-05",
    "ADMIN-002,Helpdesk RDP from anywhere,allow,wan,any,server,10.60.3.25,RDP,tcp,3389,true,false,Remote desktop support path,112,2026-04-21,windows-team,2026-01-10",
    "ADMIN-003,Telnet router console,allow,wan,0.0.0.0/0,network,10.90.2.5,Telnet,tcp,23,true,true,Legacy router console,9,2026-03-18,network-team,2025-09-01",
    "ADMIN-004,WinRM HTTP broad VPN,allow,vpn,0.0.0.0/0,server,10.61.2.0/24,WinRM,tcp,5985,true,false,WinRM allowed from broad VPN pool,33,2026-04-16,windows-team,2025-12-01",
    "ADMIN-005,WinRM HTTPS broad VPN,allow,vpn,any,server,10.61.3.0/24,WinRM,tcp,5986,true,true,Server automation from broad source,144,2026-04-20,windows-team,2026-01-12",
    "ADMIN-006,Public SMB drop,allow,internet,any,file,10.62.4.20,SMB,tcp,445,true,true,Legacy file drop exposed to public source,6,2026-04-05,file-services,2025-11-11",
    "ADMIN-007,Firewall admin portal,allow,wan,any,mgmt,10.90.0.1,HTTPS,tcp,8443,true,false,Firewall admin portal from internet,8,2026-04-03,network-team,2025-10-10",
    "ADMIN-008,Approved jumpbox SSH,allow,mgmt,10.99.10.25,server,10.60.0.0/24,SSH,tcp,22,true,true,Approved jumpbox SSH,268,2026-04-28,infra,2026-01-02",
    "ADMIN-009,SOC controlled RDP,allow,mgmt,10.99.20.0/24,server,10.60.5.15,RDP,tcp,3389,true,true,SOC controlled RDP access,83,2026-04-26,soc,2026-02-02",
    "ADMIN-010,Backup appliance SMB,allow,backup,10.88.1.10,file,10.62.4.20,SMB,tcp,445,true,true,Backup appliance file share access,599,2026-04-28,backup-team,2026-01-18"
  ]),
  "Duplicate and Conflicting Rules": csv([
    "DUP-100,CRM web allow,allow,app,10.1.10.0/24,dmz,10.2.20.10,HTTPS,tcp,443,true,true,Approved CRM frontend path,1053,2026-04-20,secops,2026-01-02",
    "DUP-101,CRM web duplicate one,allow,app,10.1.10.0/24,dmz,10.2.20.10,HTTPS,tcp,443,true,true,Duplicate of CRM web allow,998,2026-04-18,secops,2026-01-03",
    "DUP-102,CRM web duplicate two,allow,app,10.1.10.0/24,dmz,10.2.20.10,HTTPS,tcp,443,true,true,Second duplicate retained after migration,877,2026-04-17,secops,2026-01-04",
    "DUP-103,CRM web deny conflict,deny,app,10.1.10.0/24,dmz,10.2.20.10,HTTPS,tcp,443,true,true,Old deny retained below allow,42,2026-04-15,secops,2025-03-01",
    "DUP-104,Partner API allow,allow,partner,198.51.100.24,dmz,10.2.21.15,HTTPS,tcp,443,true,true,Partner API approved access,205,2026-04-10,api-team,2026-02-01",
    "DUP-105,Partner API deny conflict,deny,partner,198.51.100.24,dmz,10.2.21.15,HTTPS,tcp,443,true,true,Conflicting deny from previous change,12,2026-03-30,api-team,2025-11-20",
    "DUP-106,DNS resolver allow,allow,user,10.10.0.0/16,shared,10.5.5.53,DNS,udp,53,true,true,User DNS resolver path,54321,2026-04-28,network-team,2026-01-08",
    "DUP-107,DNS resolver duplicate,allow,user,10.10.0.0/16,shared,10.5.5.53,DNS,udp,53,true,true,Duplicate DNS rule from import,53890,2026-04-28,network-team,2026-01-09",
    "DUP-108,Broad outbound HTTPS,allow,user,10.10.0.0/16,internet,any,HTTPS,tcp,443,true,true,Legacy broad outbound HTTPS,8111,2026-04-25,network-team,2024-10-01",
    "DUP-109,Broad outbound HTTPS deny,deny,user,10.10.0.0/16,internet,any,HTTPS,tcp,443,true,true,Conflicting broad outbound deny,45,2026-04-20,security,2025-02-14"
  ]),
  "Shadowed Rules Demo": csv([
    "SHAD-001,Broad corp to app allow,allow,trust,10.0.0.0/8,app,172.16.0.0/16,any,any,any,true,true,Legacy east west broad permit,90211,2026-04-25,network-team,2022-01-10",
    "SHAD-010,Payroll HTTPS allow,allow,trust,10.10.10.0/24,app,172.16.5.10,HTTPS,tcp,443,true,true,Specific payroll path covered by broad allow,42,2026-04-18,payroll,2025-07-01",
    "SHAD-011,Payroll SSH deny,deny,trust,10.10.10.0/24,app,172.16.5.10,SSH,tcp,22,true,true,Specific deny below broad allow,11,2026-04-18,security,2025-07-02",
    "SHAD-012,Vendor API allow,allow,trust,10.20.30.0/24,app,172.16.8.15,HTTPS,tcp,443,true,true,Vendor API rule covered by broad allow,96,2026-04-21,api-team,2025-10-05",
    "SHAD-013,Broad contractor DB deny,deny,vpn,192.168.200.0/24,db,10.80.0.0/16,any,any,any,true,true,Contractor blocked from database zone,602,2026-04-26,security,2025-08-12",
    "SHAD-014,Narrow contractor MSSQL deny,deny,vpn,192.168.200.55,db,10.80.4.20,MSSQL,tcp,1433,true,true,Redundant deny covered by contractor DB deny,24,2026-04-20,security,2025-08-13",
    "SHAD-015,Broad partner network block,deny,server,10.55.0.0/16,internet,198.51.100.0/24,any,any,any,true,true,Block retired partner network,744,2026-04-19,network-team,2025-05-01",
    "SHAD-016,Narrow partner HTTPS deny,deny,server,10.55.9.10,internet,198.51.100.15,HTTPS,tcp,443,true,true,Narrow deny covered by broad partner block,4,2026-04-18,network-team,2025-05-02",
    "SHAD-017,Jumpbox admin SSH,allow,mgmt,10.99.10.20,server,172.17.10.15,SSH,tcp,22,true,true,Approved jumpbox SSH not covered by app rule,388,2026-04-27,infra,2026-01-11",
    "SHAD-018,App healthcheck HTTPS,allow,monitor,10.200.1.0/24,app,172.18.1.10,HTTPS,tcp,443,true,true,Monitoring healthcheck path,8842,2026-04-28,platform,2026-01-15"
  ]),
  "Stale and Poorly Documented Rules": csv([
    "STALE-001,temp-rule,allow,vpn,10.30.0.0/16,app,10.45.1.20,HTTPS,tcp,443,true,false,Temporary access not reviewed,0,2025-08-15,contractor,2024-06-01",
    "STALE-002,test,allow,user,10.32.5.0/24,db,10.80.4.20,MSSQL,tcp,1433,true,false,,0,2025-07-30,app-team,2024-09-12",
    "STALE-003,,allow,user,10.32.6.0/24,app,10.45.2.20,HTTPS,tcp,443,true,false,,0,2025-06-11,unknown,2024-03-10",
    "STALE-004,Disabled vendor FTP,allow,partner,198.51.100.50,dmz,10.10.40.10,FTP,tcp,21,false,false,Disabled legacy FTP,0,2024-12-10,vendor,2023-05-05",
    "STALE-005,Retired app DB path,allow,app,10.45.1.20,db,10.80.4.21,PostgreSQL,tcp,5432,true,true,Retired app dependency,0,2025-07-10,app-team,2024-02-01",
    "STALE-006,temp-rule-2,allow,any,any,server,10.44.7.8,HTTPS,tcp,443,true,false,,3,2026-04-20,helpdesk,2026-01-08",
    "STALE-007,disabled cleanup deny,deny,user,10.32.7.0/24,server,10.60.8.20,any,any,any,false,true,Rule disabled during cleanup,0,2025-01-02,security,2023-11-20",
    "STALE-008,old monitoring,allow,monitor,10.99.30.0/24,server,10.60.9.0/24,HTTPS,tcp,443,true,true,Monitoring path pending owner review,0,2025-03-01,unknown,2024-01-19",
    "STALE-009,test-rdp,allow,vpn,10.250.0.0/16,server,10.60.10.20,RDP,tcp,3389,true,false,Test RDP rule,0,2025-09-15,helpdesk,2024-05-07",
    "STALE-010,migration-rule,allow,app,10.45.0.0/16,api,10.46.0.0/16,HTTPS,tcp,443,true,false,,0,2025-11-01,app-team,2024-07-04"
  ]),
  "Clean Least-Privilege Baseline": csv([
    "CLEAN-001,User CRM HTTPS,allow,user,10.10.20.0/24,app,10.30.10.15,HTTPS,tcp,443,true,true,CRM access approved CHG-1042 owner crm-team review 2026-10-01,43211,2026-04-27,crm-team,2026-01-15",
    "CLEAN-002,CRM app to database,allow,app,10.30.10.15,db,10.40.1.10,PostgreSQL,tcp,5432,true,true,Application database path approved CHG-1043 owner app-team review 2026-10-01,12550,2026-04-25,app-team,2026-01-16",
    "CLEAN-003,Payroll API HTTPS,allow,app,10.30.20.0/28,api,10.35.2.20,HTTPS,tcp,443,true,true,Payroll API access approved CHG-1044 owner payroll review 2026-10-01,8812,2026-04-26,payroll,2026-01-20",
    "CLEAN-004,Monitoring HTTPS,allow,mgmt,10.99.5.0/24,server,10.20.0.0/24,HTTPS,tcp,443,true,true,Monitoring collector access approved CHG-1045,8890,2026-04-26,platform,2026-01-20",
    "CLEAN-005,Backup catalog HTTPS,allow,backup,10.88.1.10,server,10.20.10.25,HTTPS,tcp,443,true,true,Backup catalog access approved CHG-1046,7012,2026-04-27,backup-team,2026-01-22",
    "CLEAN-006,Server syslog TLS,allow,server,10.20.0.0/24,siem,10.99.80.10,SyslogTLS,tcp,6514,true,true,Server logs to SIEM approved CHG-1047,99212,2026-04-28,soc,2026-01-23",
    "CLEAN-007,Jumpbox SSH admin,allow,mgmt,10.99.10.20,server,10.20.12.30,SSH,tcp,22,true,true,Admin SSH restricted to hardened jumpbox CHG-1048,1104,2026-04-28,infra,2026-01-24",
    "CLEAN-008,Branch app HTTPS,allow,branch,10.12.50.0/24,app,10.30.30.20,HTTPS,tcp,443,true,true,Branch access to claims app CHG-1049,12044,2026-04-27,branch-it,2026-01-25",
    "CLEAN-009,Deny user direct database,deny,user,10.10.20.0/24,db,10.40.1.0/24,any,any,any,true,true,Default deny user direct database access CHG-1050,342,2026-04-27,security,2026-01-20",
    "CLEAN-010,API to cache Redis,allow,app,10.30.20.10,cache,10.40.8.10,Redis,tcp,6379,true,true,Application cache path approved CHG-1051,5142,2026-04-26,app-team,2026-01-26"
  ]),
  "Database Exposure Scenario": csv([
    "DB-001,Internet MySQL emergency,allow,wan,0.0.0.0/0,db,10.70.1.10,MySQL,tcp,3306,true,false,Emergency MySQL reporting access,64,2026-04-22,data-team,2026-03-10",
    "DB-002,Public PostgreSQL access,allow,wan,any,db,10.70.2.10,PostgreSQL,tcp,5432,true,false,Public source PostgreSQL access,41,2026-04-21,data-team,2026-02-14",
    "DB-003,MSSQL vendor broad,allow,partner,0.0.0.0/0,db,10.70.3.10,MSSQL,tcp,1433,true,true,Vendor MSSQL path using broad source,57,2026-04-18,vendor-access,2026-01-22",
    "DB-004,Oracle any source,allow,wan,any,db,10.70.4.10,Oracle,tcp,1521,true,true,Oracle listener reachable from any source,29,2026-04-19,dba,2025-12-19",
    "DB-005,Cloud MySQL broad NAT,allow,cloud,100.64.0.0/10,db,10.70.1.20,MySQL,tcp,3306,true,false,Cloud NAT range to MySQL,128,2026-04-20,cloud-team,2026-01-12",
    "DB-006,Application PostgreSQL,allow,app,10.30.10.0/24,db,10.70.2.20,PostgreSQL,tcp,5432,true,true,Approved application PostgreSQL access,18022,2026-04-27,app-team,2026-01-15",
    "DB-007,BI server MSSQL,allow,analytics,10.30.20.15,db,10.70.3.20,MSSQL,tcp,1433,true,true,BI server to MSSQL warehouse approved,9072,2026-04-26,analytics,2026-01-17",
    "DB-008,DBA jumpbox Oracle,allow,mgmt,10.99.10.20,db,10.70.4.20,Oracle,tcp,1521,true,true,DBA jumpbox to Oracle admin listener,552,2026-04-25,dba,2026-01-18",
    "DB-009,Database admin web,allow,wan,any,db,10.70.5.10,HTTPS,tcp,8080,true,false,Database appliance admin UI exposed,8,2026-04-15,dba,2025-12-08",
    "DB-010,Deny public database network,deny,wan,0.0.0.0/0,db,10.70.0.0/16,any,any,any,true,true,Default deny public database network,4112,2026-04-24,security,2025-11-01"
  ]),
  "DMZ Web Application Policy": csv([
    "DMZ-001,Internet HTTP to WAF,allow,internet,0.0.0.0/0,dmz,10.10.10.10,HTTP,tcp,80,true,true,Public web redirect to HTTPS,982231,2026-04-28,web-team,2026-01-05",
    "DMZ-002,Internet HTTPS to WAF,allow,internet,0.0.0.0/0,dmz,10.10.10.10,HTTPS,tcp,443,true,true,Public web application TLS ingress,1044221,2026-04-28,web-team,2026-01-05",
    "DMZ-003,WAF to app HTTPS,allow,dmz,10.10.10.10,app,10.30.50.20,HTTPS,tcp,443,true,true,Reverse proxy to application server,812210,2026-04-28,web-team,2026-01-06",
    "DMZ-004,App to PostgreSQL,allow,app,10.30.50.20,db,10.40.50.15,PostgreSQL,tcp,5432,true,true,Application database connection,610233,2026-04-28,app-team,2026-01-07",
    "DMZ-005,App to Redis cache,allow,app,10.30.50.20,cache,10.40.60.15,Redis,tcp,6379,true,true,Application cache connection,502112,2026-04-28,app-team,2026-01-07",
    "DMZ-006,Jumpbox SSH to WAF,allow,mgmt,10.99.10.20,dmz,10.10.10.10,SSH,tcp,22,true,true,Hardened jumpbox SSH to WAF,314,2026-04-27,infra,2026-01-08",
    "DMZ-007,Jumpbox WinRM to app,allow,mgmt,10.99.10.20,app,10.30.50.20,WinRM,tcp,5986,true,true,Hardened jumpbox WinRM to app server,226,2026-04-27,windows-team,2026-01-08",
    "DMZ-008,Risky direct SSH shortcut,allow,wan,any,app,10.30.50.20,SSH,tcp,22,true,false,Emergency direct SSH to app server,17,2026-04-20,infra,2026-04-01",
    "DMZ-009,Partner API HTTPS,allow,internet,203.0.113.0/24,dmz,10.10.10.30,HTTPS,tcp,443,true,true,Partner API ingress from documented range,6221,2026-04-26,api-team,2026-02-01",
    "DMZ-010,Deny internet to app direct,deny,internet,0.0.0.0/0,app,10.30.50.0/24,any,any,any,true,true,Explicit deny direct internet to application subnet,1189,2026-04-28,security,2026-01-09",
    "DMZ-011,Health monitor HTTPS,allow,monitor,10.99.30.0/24,dmz,10.10.10.10,HTTPS,tcp,443,true,true,Monitoring healthcheck to WAF,77011,2026-04-28,platform,2026-01-09",
    "DMZ-012,DMZ DNS resolver,allow,dmz,10.10.10.0/24,infra,10.99.53.10,DNS,udp,53,true,true,DMZ hosts to internal DNS resolver,66421,2026-04-28,network-team,2026-01-09"
  ])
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
