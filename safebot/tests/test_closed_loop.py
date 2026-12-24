"""Unit and integration tests for Closed Loop pipeline and Scenario Library (FR-32, FR-33, FR-34)."""

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from safebot.db.session import Base
from safebot.resilience.agent import ResilienceAgent
from safebot.forensics.agent import ForensicsAgent
from safebot.closed_loop.packager import TelemetryPackager
from safebot.closed_loop.evaluator import ClosedLoopEvaluator
from safebot.scenarios.loader import list_scenarios, load_scenario

@pytest.fixture
def db_session():
    test_engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(bind=test_engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    session = TestingSessionLocal()
    yield session
    session.close()

def test_fr33_scenario_library(db_session):
    """FR-33: Library of at least 3 synthetic attack scenarios with answer keys."""
    scenarios = list_scenarios()
    assert len(scenarios) >= 3
    
    # Load Scenario 1
    loaded = load_scenario(db_session, "scenario_1")
    assert loaded["case_id"] == "CASE-SCENARIO_1"
    assert "ingress_vector" in loaded["answer_key"]
    assert "T1110" in loaded["answer_key"]["mitre_techniques"]
    assert len(loaded["contradiction_log_sample"]) > 10

def test_fr32_fr34_closed_loop_execution_and_accuracy(db_session):
    """
    FR-32, FR-34 (Demo 3 Signature Moment):
    Run resilience experiment -> package telemetry as forensics case -> investigate -> score accuracy.
    """
    # 1. Run pentest chaos experiment
    res_agent = ResilienceAgent(db_session)
    exp = res_agent.execute_experiment({
        "target_service": "postgres-db",
        "fault_type": "added_latency",
        "duration_seconds": 6
    })
    experiment_id = exp["experiment_id"]

    # 2. Package telemetry into forensics case (FR-32)
    packager = TelemetryPackager(db_session)
    pkg = packager.package_run_as_forensics_case(experiment_id)
    case_id = pkg["case_id"]
    assert case_id is not None
    assert pkg["events_packaged"] > 0

    # 3. Forensics Agent investigates the case
    f_agent = ForensicsAgent(db_session, case_id)
    f_res = f_agent.run_investigation()
    assert f_res["status"] == "completed"

    # 4. Score reconstruction against ground-truth (FR-34)
    evaluator = ClosedLoopEvaluator(db_session)
    accuracy = evaluator.evaluate_reconstruction_accuracy(experiment_id, case_id)

    assert accuracy["scoring"]["overall_accuracy_score"] >= 0.80
    assert accuracy["scoring"]["passed_validation"] is True
    assert accuracy["scoring"]["path_jaccard_similarity"] > 0.0
    assert accuracy["scoring"]["high_confidence_accuracy"] >= 0.80
    assert accuracy["forensics_reconstruction"]["unsupported_conclusions_count"] == 0
    assert accuracy["ground_truth"]["injected_target"] == "postgres-db"

