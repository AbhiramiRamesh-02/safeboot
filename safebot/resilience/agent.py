"""Resilience & Chaos Engineering Agent."""

import json
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session

from safebot.db.models import ResilienceExperiment
from safebot.core.audit import record_audit
from safebot.core.safety import safety_manager
from safebot.resilience.environment import lab_environment
from safebot.resilience.faults import FaultInjector
from safebot.resilience.metrics import CascadeTelemetryCollector
from safebot.resilience.adaptive import adaptive_planner
from safebot.resilience.recommendations import ResilienceRecommendationEngine

class ResilienceAgent:
    def __init__(self, db: Session):
        self.db = db
        self.injector = FaultInjector(lab_environment)
        self.collector = CascadeTelemetryCollector(lab_environment)
        self.planner = adaptive_planner
        self.rec_engine = ResilienceRecommendationEngine(db)

    def plan_next_experiment(self) -> Dict[str, Any]:
        """Plan next experiment using Bayesian information-gain strategy."""
        proposal = self.planner.select_next_experiment()
        target = proposal["target_service"]
        fault_type = proposal["fault_type"]

        # Pre-define experiment hypothesis and criteria
        hypothesis = f"Injecting {fault_type} on {target} will cascade upstream to order-service and api-gateway due to unbounded timeouts."
        blast_radius = f"Upstream dependencies of {target}"
        success_criteria = "Accurate observation of failure cascade and belief convergence."
        abort_criteria = "Halt if global error rate exceeds 85% or service downtime > 30s."

        return {
            "target_service": target,
            "fault_type": fault_type,
            "duration_seconds": proposal["duration_seconds"],
            "hypothesis": hypothesis,
            "blast_radius": blast_radius,
            "success_criteria": success_criteria,
            "abort_criteria": abort_criteria,
            "rationale": proposal["rationale"],
            "information_gain_score": proposal["information_gain_score"]
        }

    def execute_experiment(self, experiment_spec: Dict[str, Any]) -> Dict[str, Any]:
        """
        Execute pre-defined failure experiment.
        Safety checks validate target against allow-list and ensure kill switch is inactive.
        """
        target = experiment_spec["target_service"]
        fault_type = experiment_spec["fault_type"]
        duration = experiment_spec.get("duration_seconds", 10)

        # Allow-list validation
        if not safety_manager.validate_target(target, db=self.db):
            raise PermissionError(f"Target '{target}' is not in approved lab allow-list. Experiment aborted.")

        # Kill switch check
        if safety_manager.is_kill_switch_active:
            raise RuntimeError("Emergency kill switch is ACTIVE. Cannot start experiment.")

        import uuid
        exp_id = f"EXP-{int(datetime.now(timezone.utc).timestamp())}-{uuid.uuid4().hex[:4].upper()}"
        safety_manager.set_active_experiment(exp_id)

        # Record pre-flight experiment spec in DB
        exp_record = ResilienceExperiment(
            id=exp_id,
            title=f"Controlled Chaos: {fault_type} on {target}",
            target_service=target,
            fault_type=fault_type,
            fault_parameters=json.dumps(experiment_spec.get("parameters", {"delay_ms": 2000})),
            hypothesis=experiment_spec.get("hypothesis", f"Cascade expected from {target}"),
            duration_seconds=duration,
            blast_radius=experiment_spec.get("blast_radius", "local_cluster"),
            success_criteria=experiment_spec.get("success_criteria", "Cascade observed"),
            abort_criteria=experiment_spec.get("abort_criteria", "Error rate > 85%"),
            status="running",
            rationale=experiment_spec.get("rationale", "Information gain selection"),
            created_at=datetime.now(timezone.utc)
        )
        self.db.add(exp_record)
        self.db.commit()

        record_audit(
            db=self.db,
            agent="resilience_agent",
            action_type="experiment_started",
            reason=f"Started controlled failure experiment {exp_id} on {target}",
            details={"experiment_id": exp_id, "target": target, "fault_type": fault_type}
        )

        try:
            # Inject fault in environment
            self.injector.apply_fault(target, fault_type, experiment_spec.get("parameters", {"delay_ms": 2000}))

            # Collect cascade telemetry across time slices
            cascade_data = self.collector.simulate_experiment_cascade(
                target_service=target,
                fault_type=fault_type,
                duration_seconds=duration,
                has_mitigation=False
            )

            # Update Bayesian belief model
            prior_beliefs = {k: b.mean_fragility for k, b in self.planner.beliefs.items()}
            self.planner.update_beliefs_from_run(target, cascade_data)
            posterior_beliefs = {k: b.mean_fragility for k, b in self.planner.beliefs.items()}
            
            belief_delta = {
                k: {"prior": prior_beliefs[k], "posterior": posterior_beliefs[k]}
                for k in prior_beliefs if prior_beliefs[k] != posterior_beliefs[k]
            }

            # Update DB record
            exp_record.status = "completed"
            exp_record.metrics_summary = json.dumps(cascade_data["metrics_summary"])
            exp_record.cascade_trace = json.dumps(cascade_data["timeline"])
            exp_record.belief_delta = json.dumps(belief_delta)
            self.db.commit()

            # Record experiment in planner history
            self.planner.experiment_history.append({
                "experiment_id": exp_id,
                "target": target,
                "fault": fault_type,
                "error_rate": cascade_data["metrics_summary"]["overall_error_rate"]
            })

            record_audit(
                db=self.db,
                agent="resilience_agent",
                action_type="experiment_completed",
                reason=f"Experiment {exp_id} concluded successfully. Observed cascade severity: {cascade_data['metrics_summary']['cascade_severity']}",
                details={"experiment_id": exp_id, "summary": cascade_data["metrics_summary"]}
            )

            return {
                "experiment_id": exp_id,
                "status": "completed",
                "target_service": target,
                "fault_type": fault_type,
                "cascade_trace": cascade_data["timeline"],
                "cascade_order": cascade_data["cascade_order"],
                "metrics_summary": cascade_data["metrics_summary"],
                "belief_delta": belief_delta,
                "ranked_fragilities": self.planner.get_ranked_fragile_dependencies()
            }
        finally:
            self.injector.remove_fault(target)
            safety_manager.set_active_experiment(None)
