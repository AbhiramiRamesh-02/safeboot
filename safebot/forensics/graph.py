"""Attack Graph Builder and MITRE ATT&CK Mapper."""

from typing import Dict, Any, List, Optional, Tuple
import networkx as nx
from safebot.db.models import NormalizedEvent

MITRE_PATTERNS = [
    (r"(?:brute|failed.*password|invalid.*user|auth_attempt.*failure)", "T1110", "Brute Force", "Credential Access"),
    (r"(?:sudo|elevation|setuid|root.*privilege)", "T1548", "Abuse Elevation Control", "Privilege Escalation"),
    (r"(?:ssh.*session|pivot|lateral|remote.*connect)", "T1021", "Remote Services", "Lateral Movement"),
    (r"(?:curl.*http|wget|exfil|dump|tar.*upload|s3.*put)", "T1048", "Exfiltration Over Web Service", "Exfiltration"),
    (r"(?:powershell|bash|sh\s+-c|cmd\.exe|exec)", "T1059", "Command Interpreter", "Execution"),
    (r"(?:rm\s+-rf|shred|clear.*log|logrotate)", "T1070", "Indicator Removal", "Defense Evasion"),
    (r"(?:shadow|mimikatz|sam.*dump|token.*harvest)", "T1003", "OS Credential Dumping", "Credential Access"),
    (r"(?:crypt|encrypt|ransom|\.locked)", "T1486", "Data Encrypted for Impact", "Impact"),
    (r"(?:service.*stop|killall|crash|abort)", "T1489", "Service Stop", "Impact"),
    (r"(?:sql_injection|rce|buffer_overflow|cve-)", "T1190", "Exploit Public Application", "Initial Access"),
]

def map_mitre_technique(action: str, raw_payload: str) -> Optional[Dict[str, str]]:
    """Map observed event patterns to MITRE ATT&CK tactic and technique."""
    combined = f"{action} {raw_payload}".lower()
    for pattern, tech_id, name, tactic in MITRE_PATTERNS:
        import re
        if re.search(pattern, combined):
            return {
                "id": tech_id,
                "name": name,
                "tactic": tactic
            }
    return None

class AttackGraphBuilder:
    def __init__(self, events: List[NormalizedEvent]):
        self.events = sorted(events, key=lambda e: e.timestamp)
        self.nx_graph = nx.DiGraph()

    def build(self) -> Dict[str, Any]:
        """Build directed attack graph linking entities, events, and targets."""
        nodes = {}
        links = []
        attack_path_node_ids: List[str] = []

        # Step 1: Add entities and events as nodes
        for ev in self.events:
            ev_id = ev.id
            mitre = map_mitre_technique(ev.action, ev.raw_payload)
            
            # Event node
            is_suspicious = (
                ev.outcome in ["FAILURE", "BLOCKED", "ERROR"] 
                or mitre is not None
                or any(k in ev.action.lower() for k in ["sudo", "dump", "exfil", "lateral", "delete", "token"])
            )
            
            nodes[ev_id] = {
                "id": ev_id,
                "type": "event",
                "label": f"{ev.action} ({ev.outcome})",
                "timestamp": ev.timestamp.isoformat(),
                "source": ev.source,
                "entity": ev.entity,
                "outcome": ev.outcome,
                "is_suspicious": is_suspicious,
                "mitre": mitre
            }
            self.nx_graph.add_node(ev_id, **nodes[ev_id])

            # Source host node
            host_node_id = f"HOST:{ev.source}"
            if host_node_id not in nodes:
                nodes[host_node_id] = {"id": host_node_id, "type": "host", "label": ev.source}
                self.nx_graph.add_node(host_node_id, **nodes[host_node_id])

            # Entity node (User/IP/Process)
            entity_node_id = f"ENTITY:{ev.entity}"
            if entity_node_id not in nodes:
                ent_type = "ip" if any(c in ev.entity for c in [":", "."]) and any(char.isdigit() for char in ev.entity) else "identity"
                nodes[entity_node_id] = {"id": entity_node_id, "type": ent_type, "label": ev.entity}
                self.nx_graph.add_node(entity_node_id, **nodes[entity_node_id])

            # Edges
            links.append({"source": entity_node_id, "target": ev_id, "relation": "INITIATED"})
            links.append({"source": ev_id, "target": host_node_id, "relation": "AFFECTED"})
            self.nx_graph.add_edge(entity_node_id, ev_id, relation="INITIATED")
            self.nx_graph.add_edge(ev_id, host_node_id, relation="AFFECTED")

        # Step 2: Connect suspicious sequential events chronologically to form attack path
        suspicious_events = [ev for ev in self.events if nodes[ev.id]["is_suspicious"]]
        
        for i in range(len(suspicious_events) - 1):
            curr_ev = suspicious_events[i]
            next_ev = suspicious_events[i + 1]
            # Link if within 30 minutes and share host or entity or logical lateral pivot
            delta = (next_ev.timestamp - curr_ev.timestamp).total_seconds()
            if 0 <= delta <= 3600:
                links.append({
                    "source": curr_ev.id,
                    "target": next_ev.id,
                    "relation": "LEADS_TO",
                    "delta_seconds": delta
                })
                self.nx_graph.add_edge(curr_ev.id, next_ev.id, relation="LEADS_TO", weight=1.0)

        # Step 3: Determine Most Likely Attack Path (FR-06)
        if len(suspicious_events) >= 2:
            start_node = suspicious_events[0].id
            end_node = suspicious_events[-1].id
            try:
                attack_path_node_ids = nx.shortest_path(self.nx_graph, start_node, end_node)
            except Exception:
                # If disconnected, use all sequential suspicious events
                attack_path_node_ids = [e.id for e in suspicious_events]
        elif len(suspicious_events) == 1:
            attack_path_node_ids = [suspicious_events[0].id]

        return {
            "nodes": list(nodes.values()),
            "links": links,
            "attack_path": attack_path_node_ids,
            "total_nodes": len(nodes),
            "total_links": len(links),
            "suspicious_event_count": len(suspicious_events)
        }

