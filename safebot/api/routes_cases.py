
"""API endpoints for Case Management and Evidence Ingestion."""

from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form, Query
from sqlalchemy.orm import Session
from datetime import datetime

from safebot.db.session import get_db
from safebot.db.models import Case, EvidenceItem, NormalizedEvent
from safebot.forensics.normalizer import EvidenceNormalizer
from safebot.forensics.timeline import summarise_timeline
from safebot.core.audit import record_audit

router = APIRouter(prefix="/cases", tags=["Case Management"])

@router.post("")
def create_case(title: str = Form(...), description: str = Form(""), db: Session = Depends(get_db)):
    """Create an investigation case."""
    import uuid
    case_id = f"CASE-{int(datetime.utcnow().timestamp())}-{uuid.uuid4().hex[:4].upper()}"
    case = Case(id=case_id, title=title, description=description, status="open")
    db.add(case)
    db.commit()
    db.refresh(case)

    record_audit(
        db=db,
        agent="user",
        action_type="case_created",
        reason=f"Created investigation case '{title}'",
        details={"case_id": case.id, "title": title}
    )
    return {"case_id": case.id, "title": case.title, "status": case.status, "created_at": case.created_at}

@router.get("")
def list_cases(db: Session = Depends(get_db)):
    """List all investigation cases."""
    cases = db.query(Case).order_by(Case.created_at.desc()).all()
    return [
        {
            "id": c.id,
            "title": c.title,
            "description": c.description,
            "status": c.status,
            "created_at": c.created_at,
            "evidence_count": len(c.evidence_items),
            "events_count": len(c.events)
        }
        for c in cases
    ]

@router.get("/{case_id}")
def get_case(case_id: str, db: Session = Depends(get_db)):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return {
        "id": case.id,
        "title": case.title,
        "description": case.description,
        "status": case.status,
        "created_at": case.created_at,
        "evidence_items": [
            {"id": e.id, "filename": e.filename, "sha256": e.sha256, "size_bytes": e.size_bytes}
            for e in case.evidence_items
        ],
        "events_count": len(case.events)
    }

@router.delete("/{case_id}")
def delete_case(case_id: str, db: Session = Depends(get_db)):
    """Delete a case and all associated evidence, events, and reports."""
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    
    db.delete(case)
    db.commit()

    record_audit(
        db=db,
        agent="user",
        action_type="case_deleted",
        reason=f"Deleted case {case_id} and purged derived data",
        details={"deleted_case_id": case_id}
    )
    return {"status": "deleted", "case_id": case_id}

@router.post("/{case_id}/evidence/upload")
async def upload_evidence(
    case_id: str,
    file: UploadFile = File(...),
    db: Session = Depends(get_db)
):
    """Upload evidence file, compute SHA-256 hash, and parse into normalized events."""
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    content = await file.read()
    item, summary = EvidenceNormalizer.ingest_file(
        db=db,
        case_id=case_id,
        filename=file.filename or "uploaded.log",
        content_bytes=content,
        source_step="user_upload"
    )

    return {
        "evidence_id": item.id,
        "filename": item.filename,
        "sha256": item.sha256,
        "size_bytes": item.size_bytes,
        "summary": summary
    }

@router.get("/{case_id}/events")
def get_timeline_events(
    case_id: str,
    host: Optional[str] = Query(None),
    entity: Optional[str] = Query(None),
    outcome: Optional[str] = Query(None),
    limit: int = Query(200, le=2000),
    db: Session = Depends(get_db)
):
    """Chronological timeline of events, filterable by host, entity, outcome."""
    q = db.query(NormalizedEvent).filter(NormalizedEvent.case_id == case_id)
    if host:
        q = q.filter(NormalizedEvent.source == host)
    if entity:
        q = q.filter(NormalizedEvent.entity == entity)
    if outcome:
        q = q.filter(NormalizedEvent.outcome == outcome.upper())

    events = q.order_by(NormalizedEvent.timestamp.asc()).limit(limit).all()
    return [
        {
            "id": e.id,
            "timestamp": e.timestamp.isoformat(),
            "source": e.source,
            "entity": e.entity,
            "action": e.action,
            "outcome": e.outcome,
            "clock_skew_flag": e.clock_skew_flag,
            "raw_payload": e.raw_payload,
            "evidence_id": e.evidence_id
        }
        for e in events
    ]


@router.get("/{case_id}/timeline-summary")
def get_timeline_summary(case_id: str, db: Session = Depends(get_db)):
    """Return compact statistical summary of a case's normalized timeline."""
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    events = db.query(NormalizedEvent).filter(NormalizedEvent.case_id == case_id).all()
    return summarise_timeline(events)
