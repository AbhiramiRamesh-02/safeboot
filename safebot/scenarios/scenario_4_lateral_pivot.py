"""Scenario 4: Firewall Ingress -> Multi-Hop Lateral Movement -> DB Compromise (FR-33)."""

SCENARIO_4_DATA = {
    "title": "Scenario 4: Multi-Hop SSH Pivot and Lateral Movement to Database",
    "description": "An adversary executes an SSH password brute-force against the perimeter firewall (fw-01), establishes a foothold, pivots laterally to the application tier (app-01), and targets the internal database (db-02).",
    "raw_logs": """# Perimeter Firewall Auth Log
2026-11-12T01:00:01Z fw-01 198.51.100.7 sshd_auth_attempt FAILURE
2026-11-12T01:00:03Z fw-01 198.51.100.7 sshd_auth_attempt FAILURE
2026-11-12T01:00:05Z fw-01 198.51.100.7 sshd_auth_attempt FAILURE
2026-11-12T01:00:30Z fw-01 198.51.100.7 sshd_auth_attempt SUCCESS
# Internal Lateral Pivot Stage 1
2026-11-12T01:01:15Z app-01 10.10.0.1 ssh_session_init SUCCESS
# Internal Lateral Pivot Stage 2 (Target Database)
2026-11-12T01:02:00Z db-02 10.10.0.2 sshd_auth_attempt FAILURE
2026-11-12T01:02:30Z db-02 10.10.0.2 ssh_session_init SUCCESS
""",
    "contradiction_log_line": """2026-11-12T01:00:31Z fw-01 netops_lead scheduled_disaster_recovery_simulation: ticket#7719 approved by CISO SUCCESS
""",
    "answer_key": {
        "ingress_vector": "SSH brute force on perimeter fw-01 from 198.51.100.7",
        "privilege_escalation": "Root session established on fw-01",
        "lateral_pivot": "Dual-hop lateral movement: fw-01 (10.10.0.1) -> app-01 -> db-02 (10.10.0.2)",
        "impact": "Direct root access to backend database server db-02",
        "mitre_techniques": ["T1110", "T1021", "T1078"],
        "critical_entities": ["198.51.100.7", "fw-01", "10.10.0.1", "app-01", "10.10.0.2", "db-02"]
    }
}
