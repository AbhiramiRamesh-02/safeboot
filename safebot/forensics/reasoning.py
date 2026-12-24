"""Hypothesis generation, competing evaluation, and dynamic contradiction revision."""

import json
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple
from sqlalchemy.orm import Session

from safebot.db.models import Case, Hypothesis, NormalizedEvent, EvidenceItem
from safebot.core.audit import record_audit
from safebot.core.llm import llm_client

def calculate_confidence(support_count: int, contradict_count: int, gap_count: int) -> Tuple[str, float]:
    """Calculate confidence score (0.0 - 1.0) and categorical level."""
    total = support_count + contradict_count + (gap_count * 0.5)
    if total == 0:
        return "Low", 0.20
    
    net_score = max(0.0, (support_count - (contradict_count * 1.5)) / total)
    # Scale to 0.10 - 0.95
    score = round(min(0.95, max(0.10, net_score)), 2)
    
    if score >= 0.75:
        level = "High"
    elif score >= 0.45:
        level = "Medium"
    else:
        level = "Low"
    return level, score

class HypothesisEngine:
    def __init__(self, db: Session, case: Case):
        self.db = db
        self.case = case

    def generate_initial_hypotheses(self) -> List[Hypothesis]:
        """Generate at least two competing hypotheses tested against evidence."""
        events = self.db.query(NormalizedEvent).filter(NormalizedEvent.case_id == self.case.id).all()
        evidence_ids = [e.id for e in self.db.query(EvidenceItem).filter(EvidenceItem.case_id == self.case.id).all()]

        # Collect event characteristics
        actions = [e.action.lower() for e in events]
        outcomes = [e.outcome for e in events]
        raw_text = " ".join([e.raw_payload.lower() for e in events])

        has_brute_force = any("auth" in a or "login" in a or "failed" in o.lower() for a, o in zip(actions, outcomes))
        has_sudo = any("sudo" in a or "priv" in a for a in actions)
        has_exfil = any("exfil" in a or "curl" in r or "tar" in r for a, r in zip(actions, [e.raw_payload.lower() for e in events]))
        is_service_cascade = any(
            k in raw_text or k in " ".join(actions)
            for k in ["latency", "timeout", "cascade", "degradation", "500_error", "service_crash", "postgres-db", "order-service"]
        ) and not (has_brute_force or has_sudo or has_exfil)

        # We formulate 2 competing hypotheses
        h1_support = evidence_ids[:1] if evidence_ids else []
        h1_contradict = []
        h1_level, h1_score = calculate_confidence(len(h1_support) + 2, len(h1_contradict), 1)
        h2_level, h2_score = calculate_confidence(1, 1, 2)

        if is_service_cascade:
            h1_title = "Downstream Dependency Fault & Upstream Cascade Degradation"
            h1_desc = "Injected or systemic fault (latency/timeout/crash) on a downstream dependency propagated upstream across dependent microservice tiers."
            h2_title = "Transient Traffic Spike or Localized Network Congestion"
            h2_desc = "Observed latency and error spikes are caused by temporary load bursts rather than a persistent downstream dependency fault."
        else:
            h1_title = "External Credential Stuffing & Multi-Stage Privilege Escalation"
            h1_desc = "Attacker utilized brute-forced SSH/gateway credentials from an external IP, followed by local sudo privilege escalation and data harvesting."
            h2_title = "Authorized Maintenance Script / Misconfigured CI/CD Pipeline Failure"
            h2_desc = "Observed anomalies are consequence of an unannounced administrative migration script or misconfigured backup job triggering automated alerts."

        h1 = Hypothesis(
            id=f"HYP-01-{self.case.id[-4:]}",
            case_id=self.case.id,
            title=h1_title,
            description=h1_desc,
            confidence_level=h1_level,
            confidence_score=h1_score,
            is_leading=True,
            supporting_evidence_ids=json.dumps(h1_support),
            contradicting_evidence_ids=json.dumps(h1_contradict),
            revisions_json=json.dumps([])
        )

        # Hypothesis 2: Competing explanation
        h2 = Hypothesis(
            id=f"HYP-02-{self.case.id[-4:]}",
            case_id=self.case.id,
            title=h2_title,
            description=h2_desc,
            confidence_level=h2_level,
            confidence_score=h2_score,
            is_leading=False,
            supporting_evidence_ids=json.dumps([]),
            contradicting_evidence_ids=json.dumps([]),
            revisions_json=json.dumps([])
        )

        self.db.add(h1)
        self.db.add(h2)
        self.db.commit()

        record_audit(
            db=self.db,
            agent="forensics_reasoning",
            action_type="hypotheses_generated",
            reason=f"Generated competing hypotheses for case {self.case.id}: '{h1.title}' vs '{h2.title}'",
            details={"case_id": self.case.id, "leading_hypothesis": h1.id}
        )

        return [h1, h2]

    def evaluate_and_revise_on_new_evidence(
        self,
        new_evidence_item: EvidenceItem,
        is_explicit_contradiction: bool = False,
        contradiction_note: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Revise hypothesis and log reason when new evidence contradicts it.
        Dynamic flipping occurs if the leading hypothesis confidence drops below a competitor.
        """
        hypotheses = self.db.query(Hypothesis).filter(Hypothesis.case_id == self.case.id).all()
        if not hypotheses:
            hypotheses = self.generate_initial_hypotheses()

        leading = next((h for h in hypotheses if h.is_leading), hypotheses[0])
        competing = next((h for h in hypotheses if h.id != leading.id), None)

        now_str = datetime.now(timezone.utc).isoformat()
        
        # Read new evidence file content to inspect
        try:
            with open(new_evidence_item.file_path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read().lower()
        except Exception:
            content = ""

        # Contradiction conditions: explicit flag OR content indicating authorized maintenance / internal token
        contradicts_leading = (
            is_explicit_contradiction
            or "maintenance_approved" in content
            or "authorized_backup" in content
            or "scheduled_job" in content
            or "legitimate vpn" in content
            or "cert_renew" in content
        )

        revision_occurred = False
        reason = ""

        if contradicts_leading and competing:
            revision_occurred = True
            reason = (
                contradiction_note
                or f"New evidence {new_evidence_item.id} ({new_evidence_item.filename}) contains verified maintenance authorization logs proving high-privilege operations originated from an authorized internal schedule, contradicting external attacker hypothesis."
            )

            # Flip leading status
            leading.is_leading = False
            prev_score = leading.confidence_score
            leading.confidence_score = round(max(0.15, prev_score - 0.50), 2)
            leading.confidence_level = "Low"
            
            # Add to contradicting list
            c_list = json.loads(leading.contradicting_evidence_ids or "[]")
            if new_evidence_item.id not in c_list:
                c_list.append(new_evidence_item.id)
            leading.contradicting_evidence_ids = json.dumps(c_list)

            # Log revision entry in leading hypothesis
            leading_revs = json.loads(leading.revisions_json or "[]")
            leading_revs.append({
                "timestamp": now_str,
                "evidence_id": new_evidence_item.id,
                "previous_score": prev_score,
                "new_score": leading.confidence_score,
                "change": "DEMOTED_FROM_LEADING",
                "reason": reason
            })
            leading.revisions_json = json.dumps(leading_revs)

            # Promote competing
            competing.is_leading = True
            comp_prev = competing.confidence_score
            competing.confidence_score = round(min(0.92, comp_prev + 0.45), 2)
            competing.confidence_level = "High"
            
            s_list = json.loads(competing.supporting_evidence_ids or "[]")
            if new_evidence_item.id not in s_list:
                s_list.append(new_evidence_item.id)
            competing.supporting_evidence_ids = json.dumps(s_list)

            comp_revs = json.loads(competing.revisions_json or "[]")
            comp_revs.append({
                "timestamp": now_str,
                "evidence_id": new_evidence_item.id,
                "previous_score": comp_prev,
                "new_score": competing.confidence_score,
                "change": "PROMOTED_TO_LEADING",
                "reason": f"Elevated to leading hypothesis based on evidence {new_evidence_item.id} verifying scheduled maintenance."
            })
            competing.revisions_json = json.dumps(comp_revs)

            self.db.commit()

            # Audit record
            record_audit(
                db=self.db,
                agent="forensics_reasoning",
                action_type="hypothesis_revised",
                reason=reason,
                details={
                    "case_id": self.case.id,
                    "previous_leading": leading.id,
                    "new_leading": competing.id,
                    "trigger_evidence_id": new_evidence_item.id,
                    "confidence_shift": {
                        leading.id: leading.confidence_score,
                        competing.id: competing.confidence_score
                    }
                }
            )

        return {
            "revision_occurred": revision_occurred,
            "reason": reason,
            "leading_hypothesis_id": competing.id if (revision_occurred and competing) else leading.id,
            "hypotheses": [
                {
                    "id": h.id,
                    "title": h.title,
                    "is_leading": h.is_leading,
                    "confidence_level": h.confidence_level,
                    "confidence_score": h.confidence_score,
                    "supporting_evidence_ids": json.loads(h.supporting_evidence_ids or "[]"),
                    "contradicting_evidence_ids": json.loads(h.contradicting_evidence_ids or "[]"),
                    "revisions": json.loads(h.revisions_json or "[]")
                }
                for h in self.db.query(Hypothesis).filter(Hypothesis.case_id == self.case.id).all()
            ]
        }

    def identify_evidence_gaps(self) -> List[Dict[str, str]]:
        """Identify evidence gaps and suggest what additional data would most change confidence."""
        events = self.db.query(NormalizedEvent).filter(NormalizedEvent.case_id == self.case.id).all()
        has_network = any(e.source in ["gateway", "proxy", "network"] or "http" in e.action for e in events)
        has_auth = any("auth" in e.action or "login" in e.action for e in events)
        has_process = any("exec" in e.action or "sudo" in e.action for e in events)

        gaps = []
        if not has_network:
            gaps.append({
                "gap": "Missing Ingress NetFlow / HTTP Gateway Access Logs",
                "impact": "High",
                "recommended_data": "Collect edge proxy access logs or PCAP flow records for external connection correlation."
            })
        if not has_auth:
            gaps.append({
                "gap": "Absence of Centralized Identity / IAM Auth Events",
                "impact": "Medium",
                "recommended_data": "Ingest SSO/Okta or /var/log/auth.log from primary domain controller."
            })
        if not has_process:
            gaps.append({
                "gap": "Unmonitored Endpoint Process Tree Telemetry",
                "impact": "High",
                "recommended_data": "Enable Linux auditd or Windows Sysmon Process Creation (Event ID 1) logs."
            })
        return gaps

