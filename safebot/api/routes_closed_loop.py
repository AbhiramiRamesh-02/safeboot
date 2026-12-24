"""API endpoints for the Closed Loop pipeline."""

from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Body
from sqlalchemy.orm import Session

from safebot.db.session import get_db
from safebot.resilience.agent import ResilienceAgent
from safebot.forensics.agent import ForensicsAgent
from safebot.closed_loop.packager import TelemetryPackager
from safebot.closed_loop.evaluator import ClosedLoopEvaluator

router = APIRouter(prefix="/closed-loop", tags=["Closed Loop Integration"])

@router.post("/execute-pipeline")
def run_closed_loop_pipeline(
    target_service: str = Body("postgres-db"),
    fault_type: str = Body("added_latency"),
    db: Session = Depends(get_db)
):
    """
    Closed Loop Integration:
    1. Executes controlled resilience experiment.
    2. Packages telemetry as an evidence bundle and opens Forensics case.
    3. Forensics Agent investigates and reconstructs the incident.
    4. Evaluates reconstruction accuracy against known experiment ground truth.
    """
    # Step 1: Run pentest/resilience experiment
    res_agent = ResilienceAgent(db)
    exp_spec = {
        "target_service": target_service,
        "fault_type": fault_type,
        "duration_seconds": 10,
        "parameters": {"delay_ms": 2500},
        "hypothesis": f"Injecting {fault_type} on {target_service} will cascade upstream.",
        "blast_radius": "Local cluster",
        "success_criteria": "Cascade trace captured.",
        "abort_criteria": "Error rate > 85%"
    }
    exp_res = res_agent.execute_experiment(exp_spec)
    experiment_id = exp_res["experiment_id"]

    # Step 2: Package telemetry as evidence bundle and open case
    packager = TelemetryPackager(db)
    pkg_res = packager.package_run_as_forensics_case(experiment_id)
    case_id = pkg_res["case_id"]

    # Step 3: Forensics agent investigates the incident
    forensics_agent = ForensicsAgent(db, case_id)
    inv_res = forensics_agent.run_investigation()

    # Step 4: Evaluate reconstruction accuracy against known ground truth
    evaluator = ClosedLoopEvaluator(db)
    eval_res = evaluator.evaluate_reconstruction_accuracy(experiment_id, case_id)

    return {
        "status": "success",
        "experiment_id": experiment_id,
        "case_id": case_id,
        "report_id": inv_res["report_id"],
        "accuracy_evaluation": eval_res,
        "summary": "Pentesting run successfully investigated by Forensics Agent and validated against ground truth."
    }

