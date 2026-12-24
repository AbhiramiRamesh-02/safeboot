"""Command-line demonstration runner for Safebot platform."""

import sys
import time
import json
from safebot.db.session import init_db, SessionLocal
from safebot.db.models import Case, Hypothesis, Report, AuditLog
from safebot.scenarios.loader import load_scenario
from safebot.forensics.agent import ForensicsAgent
from safebot.forensics.reasoning import HypothesisEngine
from safebot.forensics.normalizer import EvidenceNormalizer
from safebot.forensics.reporting import ReportGenerator
from safebot.resilience.environment import lab_environment
from safebot.resilience.agent import ResilienceAgent
from safebot.resilience.recommendations import ResilienceRecommendationEngine
from safebot.closed_loop.packager import TelemetryPackager
from safebot.closed_loop.evaluator import ClosedLoopEvaluator
from safebot.core.safety import safety_manager
from safebot.core.audit import verify_audit_trail

def print_header(title):
    print("\n" + "=" * 70)
    print(f"  {title}")
    print("=" * 70)

def run_demo_1():
    print_header("DEMO 1: FORENSIC INVESTIGATION & DYNAMIC HYPOTHESIS REVISION")
    init_db()
    db = SessionLocal()
    try:
        # Step 1: Ingest Scenario 1
        print("\n[+] Ingesting Attack Scenario: External Credential Stuffing...")
        case_data = load_scenario(db, "scenario_1")
        case_id = case_data["case_id"]
        print(f"  -> Case Created: {case_id} ('{case_data['title']}')")
        print(f"  -> Ingested Events: {case_data['events_count']}")

        # Step 2: Forensics Agent Analysis
        print("\n[*] Running Forensics Agent investigation...")
        agent = ForensicsAgent(db, case_id)
        res = agent.run_investigation()
        print(f"  -> Attack Graph Nodes: {res['attack_graph']['total_nodes']}")
        print(f"  -> Malicious Path Detected: {' -> '.join(res['attack_graph']['attack_path'][:4])}...")
        
        # Display Initial Hypotheses
        hyps = db.query(Hypothesis).filter(Hypothesis.case_id == case_id).all()
        leading = next(h for h in hyps if h.is_leading)
        print(f"\n[*] Initial Competing Hypotheses:")
        for h in hyps:
            status = "[LEADING]" if h.is_leading else "         "
            print(f"  - {status} {h.title} (Confidence: {h.confidence_level}, {h.confidence_score*100:.0f}%)")

        # Step 3: Contradicting Log Line Injection
        print("\n[!] Ingesting contradictory log line (SecOps maintenance approval)...")
        contra_line = case_data["contradiction_log_sample"]
        print(f"  Log: \"{contra_line.strip()}\"")
        
        contra_item, _ = EvidenceNormalizer.ingest_file(
            db=db,
            case_id=case_id,
            filename="contradiction_log.log",
            content_bytes=contra_line.encode("utf-8"),
            source_step="demo_contradiction"
        )
        
        engine = HypothesisEngine(db, db.query(Case).filter(Case.id == case_id).first())
        rev_res = engine.evaluate_and_revise_on_new_evidence(contra_item, is_explicit_contradiction=True)
        
        print(f"\n[*] Hypothesis Revision Results:")
        print(f"  -> Revision Triggered: {rev_res['revision_occurred']}")
        print(f"  -> Reason: {rev_res['reason']}")
        print(f"\n  Updated Hypotheses State:")
        for h in rev_res["hypotheses"]:
            status = "[LEADING]" if h['is_leading'] else "         "
            print(f"  - {status} {h['title']} (Confidence: {h['confidence_level']}, {h['confidence_score']*100:.0f}%)")
        
        # Step 4: Verify Evidence-backed conclusions
        report = db.query(Report).filter(Report.case_id == case_id).order_by(Report.created_at.desc()).first()
        concs = json.loads(report.conclusions)
        print(f"\n[+] Generated Incident Report:")
        for c in concs:
            print(f"  - Conclusion: {c['statement']}")
            print(f"    Confidence: {c['confidence_level']} | Supporting Evidence IDs: {c['evidence_ids']}")

        print("\n[✓] Demo 1 completed successfully.")
    finally:
        db.close()

def run_demo_2():
    print_header("DEMO 2: CHAOS PENTESTING & CIRCUIT BREAKER VERIFICATION")
    init_db()
    db = SessionLocal()
    try:
        # Step 1: Health check baseline
        print("\n[+] Checking microservice lab baseline...")
        lab_environment.reset_to_baseline()
        health = lab_environment.check_health()
        print(f"  -> Services: {health['services_count']} online | All healthy: {health['all_healthy']}")

        # Step 2: Inject database delay
        print("\n[*] Injecting controlled fault: added_latency (2500ms) on 'postgres-db'...")
        agent = ResilienceAgent(db)
        exp_res = agent.execute_experiment({
            "target_service": "postgres-db",
            "fault_type": "added_latency",
            "duration_seconds": 6,
            "parameters": {"delay_ms": 2500}
        })
        summary = exp_res["metrics_summary"]
        print(f"  -> Cascade Severity: {summary['cascade_severity']}")
        print(f"  -> Upstream Error Rate Spiked to: {summary['overall_error_rate']*100:.1f}%")
        print(f"  -> p95 Latency: {summary['p95_ms']}ms | Recovery Time: {summary['recovery_time_seconds']}s")

        # Step 3: Bayesian Belief Model update
        print("\n[*] Bayesian Belief Model updated from cascade telemetry:")
        for f in exp_res["ranked_fragilities"][:3]:
            print(f"  - Dependency: {f['dependency']} -> Fragility: {f['fragility_score']:.2f} [{f['status']}]")

        # Step 4: Information Gain Next Experiment Selection
        print("\n[*] Adaptive Planner (Maximum Information Gain):")
        plan = agent.plan_next_experiment()
        print(f"  -> Next Recommended Target: {plan['target_service']} ({plan['fault_type']})")
        print(f"  -> Information Gain Score: {plan['information_gain_score']:.4f}")
        print(f"  -> Rationale: {plan['rationale']}")

        # Step 5: Verification of Circuit Breaker Fix
        print("\n[*] Applying architectural fix (Circuit Breaker & Timeouts)...")
        rec_engine = ResilienceRecommendationEngine(db)
        fix_res = rec_engine.verify_fix_improvement(exp_res["experiment_id"])
        print(f"  -> Pattern Applied: {fix_res['pattern_applied']}")
        print(f"  -> Error Rate Reduced by: {fix_res['error_reduction_pct']}% (Target >= 50%: {'PASSED' if fix_res['error_reduction_pct'] >= 50 else 'FAILED'})")
        print(f"  -> Recovery Time Improved by: {fix_res['recovery_gain_pct']}% (Target >= 50%: {'PASSED' if fix_res['recovery_gain_pct'] >= 50 else 'FAILED'})")

        print("\n[✓] Demo 2 completed successfully.")
    finally:
        db.close()

def run_demo_3():
    print_header("DEMO 3: CLOSED LOOP EVALUATION & CRYPTOGRAPHIC AUDIT")
    init_db()
    db = SessionLocal()
    try:
        # Step 1: Pentest run
        print("\n[*] Executing controlled pentest run on database...")
        res_agent = ResilienceAgent(db)
        exp_res = res_agent.execute_experiment({
            "target_service": "postgres-db",
            "fault_type": "added_latency",
            "duration_seconds": 6
        })
        exp_id = exp_res["experiment_id"]
        print(f"  -> Experiment ID: {exp_id}")

        # Step 2: Package telemetry as evidence bundle
        print("\n[*] Packaging telemetry as evidence bundle for blind investigation...")
        packager = TelemetryPackager(db)
        pkg_res = packager.package_run_as_forensics_case(exp_id)
        case_id = pkg_res["case_id"]
        print(f"  -> Opened Forensics Case: {case_id}")
        print(f"  -> Telemetry Events Ingested: {pkg_res['events_packaged']}")

        # Step 3: Forensics agent investigates
        print("\n[*] Forensics Agent reconstructing incident from raw telemetry...")
        f_agent = ForensicsAgent(db, case_id)
        inv_res = f_agent.run_investigation()
        print(f"  -> Generated Report ID: {inv_res['report_id']}")

        # Step 4: Compare with ground truth
        print("\n[*] Scoring reconstruction against pentest ground truth...")
        evaluator = ClosedLoopEvaluator(db)
        eval_res = evaluator.evaluate_reconstruction_accuracy(exp_id, case_id)
        score = eval_res["scoring"]["overall_accuracy_score"] * 100
        print(f"  -> Overall Accuracy Score: {score:.1f}%")
        print(f"  -> Injected Target Identified: {eval_res['ground_truth']['injected_target']}")
        print(f"  -> Validation: {'PASSED' if eval_res['scoring']['passed_validation'] else 'FAILED'}")

        # Step 5: Kill switch & Audit integrity
        print("\n[!] Testing Emergency Kill Switch...")
        kill_res = safety_manager.trigger_kill_switch(db, reason="Operator Safety Test")
        print(f"  -> Kill Switch: {kill_res['status']} | Active experiments halted.")
        safety_manager.reset_kill_switch(db, reason="Baseline Restoration")

        print("\n[+] Verifying Cryptographic Audit Trail...")
        audit_res = verify_audit_trail(db)
        print(f"  -> Total Hash-Chained Entries: {audit_res['count']}")
        print(f"  -> Chain Integrity Valid: {audit_res['valid']}")
        print(f"  -> Head Hash: {audit_res.get('head_hash', '')[:24]}...")

        print("\n[✓] Demo 3 completed successfully.")
    finally:
        db.close()

if __name__ == "__main__":
    arg = sys.argv[1].lower() if len(sys.argv) > 1 else "all"
    if arg == "1":
        run_demo_1()
    elif arg == "2":
        run_demo_2()
    elif arg == "3":
        run_demo_3()
    elif arg == "all":
        run_demo_1()
        run_demo_2()
        run_demo_3()
    else:
        print("Usage: python demo.py [1 | 2 | 3 | all]")
