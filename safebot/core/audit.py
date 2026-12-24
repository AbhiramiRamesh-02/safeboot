"""Append-only audit logging with cryptographic hash chaining."""

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from safebot.config import settings
from safebot.db.models import AuditLog

GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000"

def compute_entry_hash(timestamp_str: str, agent: str, action_type: str, details_str: str, reason: str, prev_hash: str) -> str:
    payload = f"{timestamp_str}|{agent}|{action_type}|{details_str}|{reason}|{prev_hash}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()

def record_audit(
    db: Session,
    agent: str,
    action_type: str,
    reason: str,
    details: Optional[Dict[str, Any]] = None
) -> AuditLog:
    """Record an immutable audit log entry linked to previous hash."""
    now = datetime.now(timezone.utc)
    timestamp_str = now.isoformat()
    details_str = json.dumps(details or {}, sort_keys=True)
    
    # Get latest hash
    latest = db.query(AuditLog).order_by(AuditLog.id.desc()).first()
    prev_hash = latest.entry_hash if latest else GENESIS_HASH
    
    entry_hash = compute_entry_hash(
        timestamp_str=timestamp_str,
        agent=agent,
        action_type=action_type,
        details_str=details_str,
        reason=reason,
        prev_hash=prev_hash
    )
    
    entry = AuditLog(
        timestamp=now,
        agent=agent,
        action_type=action_type,
        details=details_str,
        reason=reason,
        prev_hash=prev_hash,
        entry_hash=entry_hash
    )
    
    db.add(entry)
    db.commit()
    db.refresh(entry)
    
    # Also append to audit.jsonl on disk
    try:
        record_dict = {
            "id": entry.id,
            "timestamp": timestamp_str,
            "agent": agent,
            "action_type": action_type,
            "reason": reason,
            "details": details or {},
            "prev_hash": prev_hash,
            "entry_hash": entry_hash
        }
        with open(settings.AUDIT_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(record_dict) + "\n")
    except Exception:
        pass
        
    return entry

def verify_audit_trail(db: Session) -> Dict[str, Any]:
    """Verify cryptographic integrity of the entire audit chain."""
    entries = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
    if not entries:
        return {"valid": True, "count": 0, "message": "Audit log is empty."}
        
    expected_prev = GENESIS_HASH
    for e in entries:
        if e.prev_hash != expected_prev:
            return {
                "valid": False,
                "broken_at_id": e.id,
                "error": f"Tampering detected at ID {e.id}: expected prev_hash {expected_prev}, got {e.prev_hash}"
            }
        
        calc_hash = compute_entry_hash(
            timestamp_str=e.timestamp.replace(tzinfo=timezone.utc).isoformat() if e.timestamp.tzinfo is None else e.timestamp.isoformat(),
            agent=e.agent,
            action_type=e.action_type,
            details_str=e.details,
            reason=e.reason,
            prev_hash=e.prev_hash
        )
        if calc_hash != e.entry_hash:
            return {
                "valid": False,
                "broken_at_id": e.id,
                "error": f"Hash mismatch at ID {e.id}: stored {e.entry_hash}, computed {calc_hash}"
            }
            
        expected_prev = e.entry_hash
        
    return {"valid": True, "count": len(entries), "head_hash": expected_prev}

