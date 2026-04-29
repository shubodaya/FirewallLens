# FirewallLens

FirewallLens is a full-stack firewall rule risk analyzer for network and cybersecurity engineers. It ingests CSV or JSON firewall policy exports, normalizes them into a consistent schema, detects risky access patterns, identifies duplicate and shadowed rules, scores rule risk, recommends remediation, saves audit history, and generates a professional Markdown report.

The project is inspired by firewall policy review best practices such as least privilege, default deny, documentation, rule review, logging, and change control. It does not claim compliance certification.

## Why This Matters

Firewall policies often accumulate emergency changes, duplicate entries, stale exceptions, overly broad rules, and missing business context. FirewallLens gives engineers a defensible review workflow that highlights the rules most likely to create operational or security risk.

## Features

- CSV and JSON firewall rule ingestion with common column-name guessing.
- Normalized rule model covering source, destination, zones, action, service, protocol, port, logging, hit count, owner, and dates.
- Detection for any-any allow rules, broad source/destination, exposed SSH/RDP/Telnet/SMB/WinRM/database/admin ports, insecure services, risky inbound exposure, duplicate rules, conflicting rules, shadowed rules, disabled/stale rules, missing logging, and missing documentation.
- Per-rule risk scoring from 0 to 100 with low, medium, high, and critical finding severity.
- Remediation recommendations with safer example rules where practical.
- SQLite-backed audit history and Markdown report download.
- React TypeScript dashboard with filtered findings, parsed rule visibility, risk summary cards, and audit history.
- Docker Compose deployment, backend pytest coverage, frontend Vitest coverage, and GitHub Actions CI.

## Screenshots

Add portfolio screenshots here after running the app:

- Audit input dashboard
- Findings table with filters
- Markdown report preview
- Audit history page

## Architecture

```mermaid
flowchart LR
  User[Network security engineer] --> UI[React + TypeScript dashboard]
  UI --> API[FastAPI backend]
  API --> Parser[Rule parser and normalizer]
  Parser --> Risk[Risk engine]
  Risk --> Dup[Duplicate detection]
  Risk --> Shadow[Shadow detection]
  Risk --> Remediate[Remediation engine]
  Remediate --> Report[Markdown report generator]
  API --> DB[(SQLite audit store)]
  DB --> UI
```

## Tech Stack

- Backend: Python, FastAPI, SQLAlchemy, SQLite
- Frontend: React, TypeScript, Vite, Tailwind CSS, lucide-react
- Testing: pytest, Vitest, React Testing Library
- Containerisation: Docker, Docker Compose
- CI/CD: GitHub Actions

## Run With Docker

```bash
docker compose up --build
```

Services:

- Frontend: http://localhost:5173
- Backend: http://localhost:8000
- API docs: http://localhost:8000/docs
- Health check: http://localhost:8000/health

## Local Development

Backend:

```bash
cd backend
python -m venv .venv
. .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Frontend:

```bash
cd frontend
npm install
npm run dev
```

## API Endpoints

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/health` | Service health check |
| POST | `/api/audits/analyse` | Analyse pasted CSV/JSON or uploaded CSV file |
| GET | `/api/audits` | List saved audit summaries |
| GET | `/api/audits/{audit_id}` | Retrieve full audit result |
| GET | `/api/audits/{audit_id}/report` | Download Markdown report |

`POST /api/audits/analyse` accepts JSON:

```json
{
  "title": "Quarterly firewall audit",
  "vendor": "generic",
  "rules_text": "rule_id,name,action,source,destination,service,protocol,port\n1,Example,allow,any,10.0.0.10,SSH,tcp,22"
}
```

It also accepts `multipart/form-data` with `title`, `vendor`, `rules_text`, and optional `file`.

## Sample CSV Format

```csv
rule_id,name,action,source_zone,source,destination_zone,destination,service,protocol,port,enabled,logging,description,hit_count,last_used,created_by,created_date
1,User web to CRM,allow,user,10.10.20.0/24,app,10.30.10.15,HTTPS,tcp,443,true,true,Approved CHG-1042 owner crm-team review 2026-10-01,43211,2026-04-27,crm-team,2026-01-15
```

Sample rule sets live in `backend/app/sample_rules/` and are also available from the frontend sample selector:

| Sample | File | Demonstrates |
| --- | --- | --- |
| Risky Any-Any Internet Exposure | `risky_any_any.csv` | Critical any-any permits, broad inbound access from `0.0.0.0/0`, open outbound access, and internet-facing admin/database exposure. |
| Exposed Administrative Services | `exposed_admin_services.csv` | SSH, RDP, Telnet, WinRM, SMB, and firewall admin ports exposed from broad or public sources, alongside a few approved management paths for contrast. |
| Duplicate and Conflicting Rules | `duplicate_rules.csv` | Exact duplicate rules and same source/destination/service combinations with both allow and deny actions. |
| Shadowed Rules Demo | `shadowed_rules.csv` | Earlier broad allow/deny rules that make later narrower rules redundant or unreachable. |
| Stale and Poorly Documented Rules | `stale_poor_documentation.csv` | Disabled entries, zero-hit rules, old `last_used` dates, vague names, missing descriptions, and missing logging. |
| Clean Least-Privilege Baseline | `clean_baseline.csv` | Well-scoped source/destination/port rules with logging, descriptions, owners, and recent usage. |
| Database Exposure Scenario | `database_exposure.csv` | MySQL, PostgreSQL, MSSQL, and Oracle listener exposure from broad sources, with approved app and DBA paths for comparison. |
| DMZ Web Application Policy | `dmz_web_application_policy.csv` | Realistic DMZ web ingress, WAF-to-app, app-to-database, admin jumpbox paths, and one intentionally risky SSH shortcut. |

## Risk Detection Rules

- Any-to-any allow: source, destination, and service are all any on an allow rule.
- Overly broad source or destination: `any`, `0.0.0.0/0`, or networks broader than `/16`.
- Exposed administrative services: SSH, RDP, Telnet, SMB, WinRM, database ports, and firewall/web admin ports from broad sources.
- Insecure services: Telnet, FTP, HTTP management, and broadly exposed SMB.
- Duplicate rules: same action, source, destination, protocol, and service/port.
- Shadowed rules: later rules fully covered by earlier broader rules.
- Conflicting rules: same traffic match with different actions.
- Disabled and stale rules: disabled entries, zero-hit rules, and last-used dates older than 90 days.
- Missing logging: high-risk allow rules without logging.
- Missing documentation: empty name or description.
- Risky inbound exposure: public or broad source to internal destination on sensitive ports.

## Testing

Backend:

```bash
cd backend
pytest
```

Frontend:

```bash
cd frontend
npm test
npm run build
```

Docker validation:

```bash
docker compose config
docker compose build
```

## CI/CD

GitHub Actions runs backend installation and pytest, frontend installation/tests/build, Compose config validation, and Docker Compose build.

Workflow file: `.github/workflows/ci.yml`

## Future Improvements

- Add vendor-specific parsers for native Fortinet, Cisco ASA, Palo Alto, Check Point, and SonicWall exports.
- Add CIDR/object-group expansion and recursive object resolution.
- Add authenticated users and multi-project audit workspaces.
- Add PDF report export.
- Add baseline comparison between two firewall exports.
- Add severity tuning profiles for internal, edge, cloud, and OT firewall contexts.

## Resume Bullet Points

- Built FirewallLens, a firewall rule risk analysis platform that detects any-any rules, exposed administrative services, duplicate policies, shadowed rules, stale rules, and missing logging/documentation.
- Implemented a FastAPI risk engine with rule normalization, confidence-based findings, severity scoring, remediation recommendations, and Markdown audit report generation.
- Developed a React TypeScript dashboard with audit history, filtered findings, parsed rule visibility, Docker Compose deployment, and CI validation.

## Interview Talking Points

- Explain why firewall policy review needs both security risk detection and operational hygiene checks.
- Walk through the normalized rule schema and how common export headers are mapped.
- Discuss duplicate versus shadowed rules and why rule order matters.
- Describe the tradeoff between deterministic rule-based scoring and vendor-specific policy semantics.
- Show how the Markdown report supports change-control and review evidence without claiming formal compliance certification.
