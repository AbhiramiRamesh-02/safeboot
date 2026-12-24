"""Telemetry packager for the Closed Loop pipeline."""

import json
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List
from sqlalchemy.orm import Session

from safebot.db.models import Case, EvidenceItem, ResilienceExperiment
from safebot.forensics.normalizer import EvidenceNormalizer
from safebot.core.audit import record_audit

class TelemetryPackager:
    def __init__(self, db: Session):
        self.db = db

    def package_run_as_forensics_case(self, experiment_id: str) -> Dict[str, Any]:
        """
        Package the telemetry of a pentesting run as an evidence bundle
        and open it as an investigation case for the Forensics Agent.
        """
        exp = self.db.query(ResilienceExperiment).filter(ResilienceExperiment.id == experiment_id).first()
        if not exp:
            raise ValueError(f"Experiment {experiment_id} not found.")

        # 1. Create a new Forensics Case
        case_id = f"CASE-LOOP-{exp.id[-6:]}"
        case = Case(
            id=case_id,
            title=f"Closed-Loop Audit: Injected Chaos on {exp.target_service}",
            description=f"Automated incident investigation created from controlled resilience experiment {exp.id}.",
            status="open"
        )
        self.db.add(case)
        self.db.commit()

        # 2. Synthesize realistic telemetry log lines from the experiment's cascade trace
        cascade_timeline = json.loads(exp.cascade_trace or "[]")
        metrics_summary = json.loads(exp.metrics_summary or "{}")
        now = datetime.now(timezone.utc)

        log_lines = []
        log_lines.append(f"# CLOSED LOOP TELEMETRY BUNDLE FOR EXPERIMENT {exp.id}")
        log_lines.append(f"# Target: {exp.target_service} | Fault: {exp.fault_type}")

        # Baseline traffic
        t0 = now - timedelta(seconds=len(cascade_timeline) + 5)
        log_lines.append(f"{t0.isoformat()} api-gateway user_session_441 GET /api/v1/orders SUCCESS")
        log_lines.append(f"{(t0 + timedelta(seconds=1)).isoformat()} order-service order-worker-01 QUERY SELECT * FROM orders SUCCESS")

        # Injected anomaly events
        for step in cascade_timeline:
            sec = step.get("second", 0)
            t_step = t0 + timedelta(seconds=sec + 2)
            metrics = step.get("service_metrics", {})
            
            for svc, m in metrics.items():
                if m.get("error_rate", 0) > 0.15:
                    outcome = "ERROR" if m.get("error_rate") > 0.5 else "FAILURE"
                    log_lines.append(
                        f"{t_step.isoformat()} {svc} system_daemon FAULT_TRIGGER p95={m.get('p95_ms')}ms error_rate={m.get('error_rate')} {outcome}"
                    )

        raw_telemetry = "\n".join(log_lines).encode("utf-8")

        # Ingest as evidence file
        ev_item, summary = EvidenceNormalizer.ingest_file(
            db=self.db,
            case_id=case.id,
            filename=f"telemetry_{exp.id}.log",
            content_bytes=raw_telemetry,
            source_step="closed_loop_packager"
        )

        record_audit(
            db=self.db,
            agent="closed_loop",
            action_type="telemetry_packaged_as_case",
            reason=f"Packaged telemetry from experiment {exp.id} into Forensics case {case.id}",
            details={"experiment_id": exp.id, "case_id": case.id, "evidence_id": ev_item.id}
        )

        return {
            "experiment_id": exp.id,
            "case_id": case.id,
            "evidence_id": ev_item.id,
            "events_packaged": summary["parsed_events_count"],
            "status": "ready_for_forensics_investigation"
        }

