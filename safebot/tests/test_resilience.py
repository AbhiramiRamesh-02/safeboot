"""Unit and integration tests for Pentesting/Resilience Agent (FR-20 through FR-31)."""

import json
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from safebot.db.session import Base
from safebot.resilience.environment import lab_environment
from safebot.resilience.faults import FaultInjector
from safebot.resilience.metrics import CascadeTelemetryCollector
from safebot.resilience.adaptive import AdaptiveExperimentPlanner
from safebot.resilience.recommendations import ResilienceRecommendationEngine
from safebot.resilience.agent import ResilienceAgent

@pytest.fixture
def db_session():
    test_engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(bind=test_engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    session = TestingSessionLocal()
    yield session
    session.close()

def test_fr20_fr21_microservice_lab_and_topology():
    """FR-20, FR-21: Verify reference microservice environment starts and passes health checks."""
    lab_environment.reset_to_baseline()
    health = lab_environment.check_health()
    assert health["all_healthy"] is True
    assert health["services_count"] >= 6

    topo = lab_environment.get_dependency_map()
    assert topo["total_services"] >= 6
    assert topo["total_dependencies"] >= 5
    svc_names = [n["id"] for n in topo["nodes"]]
    assert "api-gateway" in svc_names
    assert "order-service" in svc_names
    assert "postgres-db" in svc_names

def test_fr22_fr23_fault_injection():
    """FR-22, FR-23: Test injection of latency, timeout, crash, and combined faults."""
    lab_environment.reset_to_baseline()
    injector = FaultInjector(lab_environment)

    # 1. Latency injection
    res1 = injector.apply_fault("postgres-db", "added_latency", {"delay_ms": 2500})
    assert lab_environment.service_states["postgres-db"]["p50_ms"] >= 2500.0

    # 2. Crash injection
    res2 = injector.apply_fault("payment-service", "service_crash", {})
    assert lab_environment.service_states["payment-service"]["status"] == "DOWN"
    assert lab_environment.service_states["payment-service"]["health"] == 0.0

    # 3. Combined fault injection (FR-23)
    res3 = injector.apply_fault("order-service", "combined_fault", {"sub_faults": ["added_latency", "network_timeout"]})
    assert len(lab_environment.service_states["order-service"]["active_faults"]) >= 1

    injector.remove_fault("postgres-db")
    injector.remove_fault("payment-service")
    injector.remove_fault("order-service")

def test_fr25_fr26_cascade_telemetry_collector():
    """FR-25, FR-26: Collect metrics and visualise failure cascade across services over time."""
    lab_environment.reset_to_baseline()
    collector = CascadeTelemetryCollector(lab_environment)
    cascade = collector.simulate_experiment_cascade(
        target_service="postgres-db",
        fault_type="added_latency",
        duration_seconds=8,
        has_mitigation=False
    )

    assert cascade["target_service"] == "postgres-db"
    assert len(cascade["timeline"]) == 9
    assert len(cascade["cascade_order"]) >= 2
    # Verify order of cascade: postgres-db is first
    assert cascade["cascade_order"][0] == "postgres-db"
    # Upstream services are affected
    assert cascade["metrics_summary"]["overall_error_rate"] > 0.50

def test_fr27_fr28_fr29_adaptive_planner_and_belief_model():
    """FR-27, FR-28, FR-29: Bayesian belief model updates and information-gain selection."""
    planner = AdaptiveExperimentPlanner()
    
    # Check prior beliefs
    prior_var = planner.beliefs["order-service->postgres-db"].uncertainty
    prior_fragility = planner.beliefs["order-service->postgres-db"].mean_fragility
    assert prior_fragility == 0.5

    # Run an experiment observation
    planner.update_beliefs_from_run(
        target_service="postgres-db",
        cascade_data={"metrics_summary": {"overall_error_rate": 0.75}}
    )

    # Verify Bayesian update (FR-28)
    posterior_fragility = planner.beliefs["order-service->postgres-db"].mean_fragility
    assert posterior_fragility > prior_fragility # Increased fragility belief!

    # Verify adaptive selection rationale (FR-27)
    next_exp = planner.select_next_experiment()
    assert "target_service" in next_exp
    assert "rationale" in next_exp
    assert "information_gain_score" in next_exp
    assert len(next_exp["rationale"]) > 20

    # Verify ranked dependencies (FR-29)
    ranked = planner.get_ranked_fragile_dependencies()
    assert len(ranked) > 0
    assert any(r["target"] == "postgres-db" and r["fragility_score"] > 0.6 for r in ranked[:4])

def test_adaptive_vs_baseline_benchmark_exceeds_30pct():
    """Section 2.3 Success Metric: 30% fewer experiments needed to find fragile dependencies."""
    planner = AdaptiveExperimentPlanner()
    bench = planner.compare_adaptive_vs_baseline()
    assert bench["efficiency_gain_pct"] >= 30.0
    assert bench["exceeds_target_30pct"] is True

def test_fr30_fr31_resilience_fix_verification_exceeds_50pct(db_session):
    """
    FR-30, FR-31 (Demo 2 Signature Moment):
    Recommend circuit breaker and verify before-and-after improvement (>= 50% lower error & recovery).
    """
    agent = ResilienceAgent(db_session)
    exp_res = agent.execute_experiment({
        "target_service": "postgres-db",
        "fault_type": "added_latency",
        "duration_seconds": 6
    })

    rec_engine = ResilienceRecommendationEngine(db_session)
    fix_res = rec_engine.verify_fix_improvement(exp_res["experiment_id"])

    assert fix_res["target_50pct_met"] is True
    assert fix_res["error_reduction_pct"] >= 50.0
    assert fix_res["recovery_gain_pct"] >= 50.0
    assert fix_res["pattern_applied"] == "circuit_breaker"
