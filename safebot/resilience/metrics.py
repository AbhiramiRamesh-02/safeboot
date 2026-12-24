"""Metrics collection, time-series telemetry, and failure-cascade simulator."""

import time
import random
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

class CascadeTelemetryCollector:
    def __init__(self, environment):
        self.env = environment

    def simulate_experiment_cascade(
        self,
        target_service: str,
        fault_type: str,
        duration_seconds: int = 10,
        has_mitigation: bool = False,
        mitigation_pattern: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Simulate propagation of failure across service dependency graph over time.
        Models cascading failure, degradation order, and recovery behavior.
        """
        timeline_slices = []
        services = self.env.services
        cascade_order = [target_service]

        # Identify upstream dependents that depend on target_service
        direct_dependents = [
            svc for svc, info in services.items() if target_service in info.get("dependencies", [])
        ]
        cascade_order.extend(direct_dependents)

        # Gateway is usually root upstream
        if "api-gateway" not in cascade_order and any("api-gateway" in services[s].get("dependencies", []) for s in direct_dependents):
            cascade_order.append("api-gateway")

        # Duration steps (e.g., 10 seconds of evaluation)
        for t in range(duration_seconds + 1):
            slice_metrics = {}
            for svc in services:
                if svc == target_service:
                    # Target service is affected from t=1 to duration-2
                    if 1 <= t <= duration_seconds - 2:
                        p95 = 2800.0 if not has_mitigation else 180.0
                        err = 0.75 if not has_mitigation else 0.12
                        health = 0.20 if not has_mitigation else 0.88
                    else: # Recovery
                        p95 = 35.0
                        err = 0.005
                        health = 1.0
                elif svc in direct_dependents:
                    # Cascades after 2s delay
                    if 3 <= t <= duration_seconds - 1:
                        if has_mitigation and mitigation_pattern in ["circuit_breaker", "timeout"]:
                            p95 = 120.0 # Fast fail / circuit open fallback
                            err = 0.15 # Graceful fallback response
                            health = 0.85
                        else:
                            p95 = 3500.0 # Thread pool exhaustion
                            err = 0.68
                            health = 0.30
                    else:
                        p95 = 30.0
                        err = 0.002
                        health = 1.0
                elif svc == "api-gateway":
                    # Cascades at t=4s
                    if 4 <= t <= duration_seconds - 1:
                        if has_mitigation:
                            p95 = 95.0
                            err = 0.10
                            health = 0.90
                        else:
                            p95 = 4200.0
                            err = 0.82
                            health = 0.18
                    else:
                        p95 = 25.0
                        err = 0.001
                        health = 1.0
                else:
                    # Non-dependent services stay healthy
                    p95 = 20.0 + random.uniform(2, 8)
                    err = 0.001
                    health = 0.99

                slice_metrics[svc] = {
                    "health": round(health, 2),
                    "p95_ms": round(p95, 1),
                    "error_rate": round(err, 3)
                }

            timeline_slices.append({
                "second": t,
                "timestamp": f"T+{t}s",
                "service_metrics": slice_metrics
            })

        # Summary statistics
        if has_mitigation:
            summary = {
                "p50_ms": 65.0,
                "p95_ms": 145.0,
                "p99_ms": 280.0,
                "overall_error_rate": 0.12, # Low due to circuit breaker / fallback
                "throughput_rps": 290.0,
                "recovery_time_seconds": 1.5,
                "cascade_severity": "CONTAINED_BY_RESILIENCE_PATTERN"
            }
        else:
            summary = {
                "p50_ms": 1250.0,
                "p95_ms": 3800.0,
                "p99_ms": 4900.0,
                "overall_error_rate": 0.72,
                "throughput_rps": 42.0,
                "recovery_time_seconds": 8.5,
                "cascade_severity": "FULL_UPSTREAM_CASCADE"
            }

        return {
            "target_service": target_service,
            "fault_type": fault_type,
            "has_mitigation": has_mitigation,
            "mitigation_pattern": mitigation_pattern,
            "cascade_order": cascade_order,
            "timeline": timeline_slices,
            "metrics_summary": summary
        }

