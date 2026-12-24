"""Unified benchmark runner evaluating all 5 scenarios and closed-loop accuracy."""

import json
from safebot.db.session import init_db, SessionLocal
from safebot.db.models import NormalizedEvent, Report
from safebot.scenarios.loader import list_scenarios, load_scenario, SCENARIO_REGISTRY
from safebot.forensics.agent import ForensicsAgent
from safebot.forensics.timeline import summarise_timeline


def evaluate_all_scenarios():
    init_db()
    db = SessionLocal()
    try:
        scenarios = list_scenarios()
        print("\n" + "=" * 68)
        print(f"  SAFEBOT SCENARIO EVALUATION SUITE ({len(scenarios)} SCENARIOS)")
        print("=" * 68)

        passed = 0
        for sc in scenarios:
            key = sc["key"]
            loaded = load_scenario(db, key)
            case_id = loaded["case_id"]
            answer_key = SCENARIO_REGISTRY[key]["answer_key"]

            agent = ForensicsAgent(db, case_id)
            inv = agent.run_investigation()

            events = db.query(NormalizedEvent).filter(NormalizedEvent.case_id == case_id).all()
            tl_summary = summarise_timeline(events)

            report = db.query(Report).filter(Report.case_id == case_id).order_by(Report.created_at.desc()).first()
            conclusions = json.loads(report.conclusions or "[]") if report else []
            unsupported = sum(1 for c in conclusions if not c.get("evidence_ids"))

            # Check entity overlap with ground-truth critical_entities
            observed_entities = set(tl_summary.get("hosts", [])) | set(tl_summary.get("entities", []))
            expected_entities = set(answer_key.get("critical_entities", []))
            matched = observed_entities & expected_entities
            entity_recall = round(len(matched) / len(expected_entities), 2) if expected_entities else 1.0

            ok = unsupported == 0 and entity_recall >= 0.50 and inv["status"] == "completed"
            if ok:
                passed += 1

            mark = "[PASS]" if ok else "[FAIL]"
            print(f"\n  {mark} {key.upper()}: {sc['title']}")
            print(f"       Events: {tl_summary['total_events']} | Time: {tl_summary['time_range']}")
            print(f"       Unsupported Conclusions: {unsupported} | Entity Recall: {entity_recall * 100:.0f}% ({len(matched)}/{len(expected_entities)})")

        print("\n" + "-" * 68)
        print(f"  TOTAL PASSED: {passed}/{len(scenarios)}")
        print("=" * 68 + "\n")
    finally:
        db.close()


if __name__ == "__main__":
    evaluate_all_scenarios()
