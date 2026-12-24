"""Scenario loader and answer-key manager (FR-33)."""

from typing import Dict, Any, List
from sqlalchemy.orm import Session

from safebot.db.models import Case
from safebot.forensics.normalizer import EvidenceNormalizer
from safebot.scenarios.scenario_1_credential_exfil import SCENARIO_1_DATA
from safebot.scenarios.scenario_2_web_rce_privesc import SCENARIO_2_DATA
from safebot.scenarios.scenario_3_supply_chain import SCENARIO_3_DATA
from safebot.scenarios.scenario_4_lateral_pivot import SCENARIO_4_DATA
from safebot.scenarios.scenario_5_data_exfiltration import SCENARIO_5_DATA
from safebot.core.audit import record_audit

SCENARIO_REGISTRY = {
    "scenario_1": SCENARIO_1_DATA,
    "scenario_2": SCENARIO_2_DATA,
    "scenario_3": SCENARIO_3_DATA,
    "scenario_4": SCENARIO_4_DATA,
    "scenario_5": SCENARIO_5_DATA
}

def list_scenarios() -> List[Dict[str, Any]]:
    """List all available synthetic attack scenarios."""
    result = []
    for key, data in SCENARIO_REGISTRY.items():
        result.append({
            "key": key,
            "title": data["title"],
            "description": data["description"],
            "mitre_techniques": data["answer_key"]["mitre_techniques"]
        })
    return result

def load_scenario(db: Session, scenario_key: str) -> Dict[str, Any]:
    """Load a synthetic attack scenario into a new investigation Case (FR-33)."""
    if scenario_key not in SCENARIO_REGISTRY:
        raise ValueError(f"Unknown scenario key '{scenario_key}'. Choose from: {list(SCENARIO_REGISTRY.keys())}")

    data = SCENARIO_REGISTRY[scenario_key]
    case_id = f"CASE-{scenario_key.upper()}"

    # Check if case exists, remove if re-loading
    existing = db.query(Case).filter(Case.id == case_id).first()
    if existing:
        db.delete(existing)
        db.commit()

    case = Case(
        id=case_id,
        title=data["title"],
        description=data["description"],
        status="open"
    )
    db.add(case)
    db.commit()

    # Ingest the primary attack log
    ev_item, summary = EvidenceNormalizer.ingest_file(
        db=db,
        case_id=case.id,
        filename=f"{scenario_key}_attack.log",
        content_bytes=data["raw_logs"].encode("utf-8"),
        source_step="scenario_loader"
    )

    record_audit(
        db=db,
        agent="scenario_loader",
        action_type="scenario_loaded",
        reason=f"Seeded synthetic scenario '{data['title']}' as case {case.id}",
        details={"case_id": case.id, "scenario_key": scenario_key, "answer_key": data["answer_key"]}
    )

    return {
        "case_id": case.id,
        "title": case.title,
        "evidence_id": ev_item.id,
        "events_count": summary["parsed_events_count"],
        "answer_key": data["answer_key"],
        "contradiction_log_sample": data["contradiction_log_line"]
    }

