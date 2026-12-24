"""Fault injection engine and abort condition evaluators."""

import time
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

SUPPORTED_FAULTS = [
    "added_latency",
    "network_timeout",
    "service_crash",
    "cpu_limit",
    "memory_limit",
    "dependency_500_error",
    "combined_fault"
]

class FaultInjector:
    def __init__(self, environment):
        self.env = environment

    def apply_fault(self, target_service: str, fault_type: str, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Inject controlled failure into target service."""
        if target_service not in self.env.service_states:
            raise ValueError(f"Target service '{target_service}' is not in the active lab environment.")

        state = self.env.service_states[target_service]
        
        # Check if fault is already active
        state["active_faults"].append({
            "type": fault_type,
            "params": parameters,
            "injected_at": datetime.now(timezone.utc).isoformat()
        })

        if fault_type == "added_latency":
            delay = float(parameters.get("delay_ms", 2000.0))
            state["p50_ms"] += delay
            state["p95_ms"] += delay * 1.5
            state["p99_ms"] += delay * 2.0
            state["error_rate"] += 0.05
            state["health"] = max(0.2, state["health"] - 0.4)

        elif fault_type == "network_timeout":
            state["p95_ms"] += 4500.0
            state["p99_ms"] += 5000.0
            state["error_rate"] = min(0.95, state["error_rate"] + 0.60)
            state["health"] = max(0.1, state["health"] - 0.7)

        elif fault_type == "service_crash":
            state["status"] = "DOWN"
            state["health"] = 0.0
            state["error_rate"] = 1.0
            state["throughput_rps"] = 0.0

        elif fault_type in ["cpu_limit", "memory_limit"]:
            pct = float(parameters.get("utilization_pct", 95.0))
            state["p95_ms"] += 1500.0
            state["error_rate"] += 0.15
            state["health"] = max(0.3, state["health"] - 0.35)

        elif fault_type == "dependency_500_error":
            state["error_rate"] = 0.80
            state["health"] = 0.25

        elif fault_type == "combined_fault":
            # Combined two or more faults
            sub_faults = parameters.get("sub_faults", ["added_latency", "network_timeout"])
            for sf in sub_faults:
                self.apply_fault(target_service, sf, parameters.get("sub_params", {}))

        return {
            "target": target_service,
            "fault": fault_type,
            "parameters": parameters,
            "new_state": state
        }

    def remove_fault(self, target_service: str) -> Dict[str, Any]:
        """Clear faults for service and restore baseline."""
        if target_service in self.env.service_states:
            self.env.service_states[target_service]["active_faults"] = []
            self.env.reset_to_baseline()
        return {"status": "cleared", "service": target_service}

