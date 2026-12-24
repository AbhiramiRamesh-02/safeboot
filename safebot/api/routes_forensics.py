"""API endpoints for Forensics Investigation, Attack Graph, Hypotheses and Reporting."""

import json
from typing import Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Body
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from safebot.db.session import get_db
from safebot.db.models import Case, Hypothesis, Report, NormalizedEvent, EvidenceItem
from safebot.forensics.agent import ForensicsAgent
from safebot.forensics.graph import AttackGraphBuilder
from safebot.forensics.reasoning import HypothesisEngine
from safebot.forensics.sandbox import SafeAnalysisSandbox
from safebot.forensics.reporting import ReportGenerator
from safebot.forensics.normalizer import EvidenceNormalizer

router = APIRouter(prefix="/forensics", tags=["Forensics Agent"])

@router.post("/investigate/{case_id}")
def start_investigation(case_id: str, db: Session = Depends(get_db)):
    """Start autonomous forensic investigation loop."""
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    agent = ForensicsAgent(db, case_id)
    result = agent.run_investigation()
    return result

@router.get("/attack-graph/{case_id}")
def get_attack_graph(case_id: str, db: Session = Depends(get_db)):
    """Interactive attack graph with MITRE ATT&CK mappings and highlighted path."""
    events = db.query(NormalizedEvent).filter(NormalizedEvent.case_id == case_id).all()
    if not events:
        return {"nodes": [], "links": [], "attack_path": []}

    builder = AttackGraphBuilder(events)
    return builder.build()

@router.get("/hypotheses/{case_id}")
def get_hypotheses(case_id: str, db: Session = Depends(get_db)):
    """Get competing hypotheses with confidence levels."""
    hypotheses = db.query(Hypothesis).filter(Hypothesis.case_id == case_id).all()
    if not hypotheses:
        case = db.query(Case).filter(Case.id == case_id).first()
        if case:
            engine = HypothesisEngine(db, case)
            hypotheses = engine.generate_initial_hypotheses()

    return [
        {
            "id": h.id,
            "title": h.title,
            "description": h.description,
            "confidence_level": h.confidence_level,
            "confidence_score": h.confidence_score,
            "is_leading": h.is_leading,
            "supporting_evidence_ids": json.loads(h.supporting_evidence_ids or "[]"),
            "contradicting_evidence_ids": json.loads(h.contradicting_evidence_ids or "[]"),
            "revisions": json.loads(h.revisions_json or "[]")
        }
        for h in hypotheses
    ]

@router.post("/hypotheses/{case_id}/inject-contradiction")
def inject_contradiction(
    case_id: str,
    log_line: str = Body(..., embed=True),
    note: str = Body("Verified scheduled maintenance ticket confirms authorized origin.", embed=True),
    db: Session = Depends(get_db)
):
    """
    Add a log line that contradicts the leading hypothesis and watch the agent revise it,
    log the reason, and update confidence levels.
    """
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    # Ingest the contradicting line as a new evidence item
    ev_item, summary = EvidenceNormalizer.ingest_file(
        db=db,
        case_id=case_id,
        filename="contradiction_evidence.log",
        content_bytes=log_line.encode("utf-8"),
        source_step="analyst_contradiction_injection"
    )

    # Evaluate and trigger hypothesis flip
    engine = HypothesisEngine(db, case)
    revision_result = engine.evaluate_and_revise_on_new_evidence(
        new_evidence_item=ev_item,
        is_explicit_contradiction=True,
        contradiction_note=note
    )

    return {
        "status": "contradiction_processed",
        "evidence_id": ev_item.id,
        "revision_result": revision_result
    }

@router.post("/sandbox/execute")
def execute_sandbox_tool(
    case_id: str = Body(...),
    tool_name: str = Body(...),
    params: Dict[str, Any] = Body(...),
    source_step: str = Body("manual_analyst_call"),
    db: Session = Depends(get_db)
):
    """Execute safe whitelisted analysis tool inside isolated sandbox."""
    sandbox = SafeAnalysisSandbox(db)
    try:
        res = sandbox.execute_tool(tool_name, params, case_id=case_id, source_step=source_step)
        return res
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@router.get("/report/{case_id}")
def get_report(case_id: str, db: Session = Depends(get_db)):
    """Get evidence-backed report with verified citations."""
    report = db.query(Report).filter(Report.case_id == case_id).order_by(Report.created_at.desc()).first()
    if not report:
        case = db.query(Case).filter(Case.id == case_id).first()
        if not case:
            raise HTTPException(status_code=404, detail="Case not found")
        gen = ReportGenerator(db, case)
        report = gen.generate_report()

    return {
        "id": report.id,
        "case_id": report.case_id,
        "title": report.title,
        "executive_summary": report.executive_summary,
        "timeline_summary": json.loads(report.timeline_summary or "[]"),
        "attack_path": json.loads(report.attack_path or "[]"),
        "conclusions": json.loads(report.conclusions or "[]"),
        "evidence_gaps": json.loads(report.evidence_gaps or "[]"),
        "recommended_actions": json.loads(report.recommended_actions or "[]"),
        "created_at": report.created_at.isoformat()
    }

@router.get("/report/{case_id}/markdown", response_class=PlainTextResponse)
def export_report_markdown(case_id: str, db: Session = Depends(get_db)):
    """Export report as Markdown."""
    report = db.query(Report).filter(Report.case_id == case_id).order_by(Report.created_at.desc()).first()
    if not report:
        raise HTTPException(status_code=404, detail="Report not generated yet for this case.")
    return ReportGenerator.export_markdown(report)

