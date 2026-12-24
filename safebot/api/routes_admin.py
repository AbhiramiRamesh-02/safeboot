"""API endpoints for Safety Kill Switch, Audit Trail, and Synthetic Scenarios."""

from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Body
from sqlalchemy.orm import Session

from safebot.db.session import get_db
from safebot.db.models import AuditLog
from safebot.core.safety import safety_manager
from safebot.core.audit import verify_audit_trail
from safebot.scenarios.loader import list_scenarios, load_scenario

router = APIRouter(prefix="/admin", tags=["Safety, Audit & Platform Management"])

@router.get("/audit-log")
def get_audit_log(limit: int = 100, db: Session = Depends(get_db)):
    """Read append-only cryptographic audit trail."""
    entries = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(limit).all()
    return [
        {
            "id": e.id,
            "timestamp": e.timestamp.isoformat(),
            "agent": e.agent,
            "action_type": e.action_type,
            "reason": e.reason,
            "details": e.details,
            "prev_hash": e.prev_hash,
            "entry_hash": e.entry_hash
        }
        for e in entries
    ]

@router.get("/audit-verify")
def verify_audit_chain(db: Session = Depends(get_db)):
    """Verify cryptographic tamper-evident integrity of the audit log chain."""
    return verify_audit_trail(db)

@router.post("/kill-switch/trigger")
def trigger_kill_switch(reason: str = Body("Emergency operator abort", embed=True), db: Session = Depends(get_db)):
    """Trigger emergency kill switch, stopping all experiments immediately."""
    return safety_manager.trigger_kill_switch(db, reason=reason)

@router.post("/kill-switch/reset")
def reset_kill_switch(reason: str = Body("Operator reset to baseline", embed=True), db: Session = Depends(get_db)):
    """Reset kill switch back to normal operations."""
    return safety_manager.reset_kill_switch(db, reason=reason)

@router.get("/kill-switch/status")
def get_kill_switch_status():
    return {
        "active": safety_manager.is_kill_switch_active,
        "active_experiment": safety_manager.active_experiment_id
    }

@router.get("/scenarios")
def get_synthetic_scenarios():
    """List synthetic attack scenarios library."""
    return list_scenarios()

@router.post("/scenarios/seed/{scenario_key}")
def seed_scenario(scenario_key: str, db: Session = Depends(get_db)):
    """Seed synthetic attack scenario and answer key into database."""
    try:
        return load_scenario(db, scenario_key)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

