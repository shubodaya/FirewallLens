import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, UploadFile
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Audit
from app.schemas import AuditResult, AuditSummary
from app.services.remediation_engine import build_remediation_plan
from app.services.report_generator import generate_markdown_report
from app.services.risk_engine import analyse_rules
from app.services.rule_parser import parse_rules


router = APIRouter()


def _audit_to_result(audit: Audit) -> AuditResult:
    rules = json.loads(audit.rules_json)
    findings = json.loads(audit.findings_json)
    highest_risk_rules = sorted(rules, key=lambda item: item.get("risk_score", 0), reverse=True)[:5]
    return AuditResult(
        id=audit.id,
        title=audit.title,
        vendor=audit.vendor,
        created_at=audit.created_at,
        total_rules=audit.total_rules,
        total_findings=audit.total_findings,
        critical_count=audit.critical_count,
        high_count=audit.high_count,
        medium_count=audit.medium_count,
        low_count=audit.low_count,
        average_risk_score=audit.average_risk_score,
        executive_summary=audit.executive_summary,
        rules=rules,
        findings=findings,
        remediation_plan=json.loads(audit.remediation_json),
        highest_risk_rules=highest_risk_rules,
    )


async def _extract_payload(request: Request) -> tuple[str, str, str]:
    content_type = request.headers.get("content-type", "")
    title = "Firewall Policy Audit"
    vendor = "generic"
    rules_text = ""

    if "multipart/form-data" in content_type:
        form = await request.form()
        title = str(form.get("title") or title)
        vendor = str(form.get("vendor") or vendor).lower()
        rules_text = str(form.get("rules_text") or "")
        upload = form.get("file")
        if isinstance(upload, UploadFile):
            raw = await upload.read()
            rules_text = raw.decode("utf-8-sig")
    elif "application/json" in content_type:
        payload: dict[str, Any] = await request.json()
        title = str(payload.get("title") or title)
        vendor = str(payload.get("vendor") or vendor).lower()
        rules_text = str(payload.get("rules_text") or payload.get("rules") or "")
    else:
        rules_text = (await request.body()).decode("utf-8-sig")

    if vendor not in {"generic", "fortinet", "sonicwall", "cisco", "paloalto", "checkpoint"}:
        vendor = "generic"
    return title.strip() or "Firewall Policy Audit", vendor, rules_text.strip()


@router.post("/analyse", response_model=AuditResult)
async def analyse_audit(request: Request, db: Session = Depends(get_db)) -> AuditResult:
    title, vendor, rules_text = await _extract_payload(request)
    if not rules_text:
        raise HTTPException(status_code=400, detail="No firewall rules were provided.")

    try:
        rules = parse_rules(rules_text, vendor=vendor)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    analysis = analyse_rules(rules)
    remediation_plan = build_remediation_plan(analysis["findings"])
    report = generate_markdown_report(
        title=title,
        vendor=vendor,
        rules=analysis["rules"],
        findings=analysis["findings"],
        remediation_plan=remediation_plan,
        summary=analysis["summary"],
    )

    audit = Audit(
        title=title,
        vendor=vendor,
        total_rules=analysis["summary"]["total_rules"],
        total_findings=analysis["summary"]["total_findings"],
        critical_count=analysis["summary"]["severity_counts"]["critical"],
        high_count=analysis["summary"]["severity_counts"]["high"],
        medium_count=analysis["summary"]["severity_counts"]["medium"],
        low_count=analysis["summary"]["severity_counts"]["low"],
        average_risk_score=analysis["summary"]["average_risk_score"],
        executive_summary=analysis["summary"]["executive_summary"],
        rules_json=json.dumps(analysis["rules"]),
        findings_json=json.dumps(analysis["findings"]),
        remediation_json=json.dumps(remediation_plan),
        report_markdown=report,
    )
    db.add(audit)
    db.commit()
    db.refresh(audit)
    return _audit_to_result(audit)


@router.get("", response_model=list[AuditSummary])
def list_audits(db: Session = Depends(get_db)) -> list[Audit]:
    return db.query(Audit).order_by(Audit.created_at.desc()).all()


@router.get("/{audit_id}", response_model=AuditResult)
def get_audit(audit_id: int, db: Session = Depends(get_db)) -> AuditResult:
    audit = db.get(Audit, audit_id)
    if not audit:
        raise HTTPException(status_code=404, detail="Audit not found.")
    return _audit_to_result(audit)


@router.get("/{audit_id}/report")
def get_report(audit_id: int, db: Session = Depends(get_db)) -> Response:
    audit = db.get(Audit, audit_id)
    if not audit:
        raise HTTPException(status_code=404, detail="Audit not found.")
    filename = f"firewalllens-audit-{audit_id}.md"
    return Response(
        content=audit.report_markdown,
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
