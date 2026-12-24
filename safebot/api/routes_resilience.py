"""API endpoints for Resilience & Chaos Experiments."""

from typing import Dict, Any, Optional
from fastapi import APIRouter, Depends, HTTPException, Body
from sqlalchemy.orm import Session

from safebot.db.session import get_db
from safebot.resilience.environment import lab_environment
from safebot.resilience.agent import ResilienceAgent
from safebot.resilience.adaptive import adaptive_planner
from safebot.resilience.recommendations import ResilienceRecommendationEngine

router = APIRouter(prefix="/resilience", tags=["Resilience & Chaos Engineering"])

@router.get("/health")
def get_lab_health():
    """Check health status of reference local microservices."""
    return lab_environment.check_health()

@router.get("/topology")
def get_topology():
    """Return service dependency topology map."""
    return lab_environment.get_dependency_map()

@router.post("/experiments/plan")
def plan_experiment(db: Session = Depends(get_db)):
    """Adaptively plan next experiment using Bayesian information-gain strategy."""
    agent = ResilienceAgent(db)
    return agent.plan_next_experiment()

@router.post("/experiments/run")
def run_experiment(
    target_service: str = Body(...),
    fault_type: str = Body("added_latency"),
    duration_seconds: int = Body(10),
    parameters: Dict[str, Any] = Body(default={"delay_ms": 2000}),
    hypothesis: Optional[str] = Body(None),
    db: Session = Depends(get_db)
):
    """
    Execute controlled failure experiment, capture cascade trace, and update Bayesian fragility belief model.
    """
    agent = ResilienceAgent(db)
    spec = {
        "target_service": target_service,
        "fault_type": fault_type,
        "duration_seconds": duration_seconds,
        "parameters": parameters,
        "hypothesis": hypothesis or f"Injecting {fault_type} on {target_service} will cascade upstream to order-service.",
        "blast_radius": f"Direct dependents of {target_service}",
        "success_criteria": "Cascade propagation measured and belief updated.",
        "abort_criteria": "Error rate exceeds 85%."
    }
    try:
        result = agent.execute_experiment(spec)
        return result
    except PermissionError as pe:
        raise HTTPException(status_code=403, detail=str(pe))
    except RuntimeError as re:
        raise HTTPException(status_code=400, detail=str(re))

@router.get("/fragilities")
def get_fragile_dependencies():
    """Ranked list of fragile dependencies from Bayesian belief model."""
    return adaptive_planner.get_ranked_fragile_dependencies()

@router.get("/adaptive-benchmark")
def get_adaptive_benchmark():
    """Prove adaptive selection finds all fragile dependencies in 30%+ fewer experiments."""
    return adaptive_planner.compare_adaptive_vs_baseline()

@router.post("/verify-fix/{experiment_id}")
def verify_fix(experiment_id: str, db: Session = Depends(get_db)):
    """
    Re-run experiment after applying architectural fix (e.g. circuit breaker)
    and verify before-and-after improvement (>= 50% lower error rate and recovery time).
    """
    rec_engine = ResilienceRecommendationEngine(db)
    try:
        return rec_engine.verify_fix_improvement(experiment_id)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

