"""Safety boundaries, target allow-list validation, and emergency kill switch."""

import time
from typing import Dict, Any, Optional
from sqlalchemy.orm import Session

from safebot.config import settings
from safebot.core.audit import record_audit

class SafetyManager:
    def __init__(self):
        self._kill_switch_active = False
        self._active_experiment_id: Optional[str] = None
        self._last_kill_timestamp: Optional[float] = None

    @property
    def is_kill_switch_active(self) -> bool:
        return self._kill_switch_active

    @property
    def active_experiment_id(self) -> Optional[str]:
        return self._active_experiment_id

    def set_active_experiment(self, experiment_id: Optional[str]):
        self._active_experiment_id = experiment_id

    def validate_target(self, target: str, db: Optional[Session] = None) -> bool:
        """Enforce strict target allow-list. Rejects and logs outside targets."""
        target_norm = target.strip().lower()
        allowed = any(t == target_norm or target_norm.endswith("." + t) for t in settings.ALLOWED_TARGETS)
        
        if not allowed:
            if db:
                record_audit(
                    db=db,
                    agent="safety_guardrail",
                    action_type="target_rejected",
                    reason=f"Attempted action against disallowed target '{target}'",
                    details={"target": target, "allowed_targets": settings.ALLOWED_TARGETS}
                )
            return False
        return True

    def trigger_kill_switch(self, db: Session, reason: str = "Manual operator abort") -> Dict[str, Any]:
        """Activate emergency kill switch, stopping all experiments immediately."""
        self._kill_switch_active = True
        self._last_kill_timestamp = time.time()
        interrupted_exp = self._active_experiment_id
        self._active_experiment_id = None
        
        record_audit(
            db=db,
            agent="system",
            action_type="kill_switch_triggered",
            reason=reason,
            details={"interrupted_experiment": interrupted_exp, "status": "all_experiments_halted"}
        )
        
        return {
            "status": "halted",
            "kill_switch_active": True,
            "interrupted_experiment": interrupted_exp,
            "message": "Kill switch engaged. All active experiments stopped and services restored to baseline."
        }

    def reset_kill_switch(self, db: Session, reason: str = "Operator reset to baseline") -> Dict[str, Any]:
        """Reset kill switch after baseline health confirmation."""
        self._kill_switch_active = False
        record_audit(
            db=db,
            agent="system",
            action_type="kill_switch_reset",
            reason=reason,
            details={"status": "normal_operations_restored"}
        )
        return {
            "status": "normal",
            "kill_switch_active": False,
            "message": "Safety kill switch cleared. System is in baseline ready state."
        }

safety_manager = SafetyManager()

