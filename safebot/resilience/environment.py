"""Reference Microservice Lab environment and dependency topology."""

from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

# Reference Microservice Topology
SERVICES_TOPOLOGY = {
    "api-gateway": {
        "name": "API Gateway",
        "type": "gateway",
        "port": 8080,
        "dependencies": ["auth-service", "order-service", "inventory-service"],
        "criticality": "critical"
    },
    "auth-service": {
        "name": "Authentication Service",
        "type": "service",
        "port": 8081,
        "dependencies": ["postgres-db", "redis-cache"],
        "criticality": "high"
    },
    "order-service": {
        "name": "Order Processing Service",
        "type": "service",
        "port": 8082,
        "dependencies": ["payment-service", "inventory-service", "postgres-db", "redis-cache"],
        "criticality": "critical"
    },
    "payment-service": {
        "name": "Payment Gateway Adapter",
        "type": "service",
        "port": 8083,
        "dependencies": ["postgres-db", "rabbitmq-mq"],
        "criticality": "critical"
    },
    "inventory-service": {
        "name": "Inventory & Catalog Service",
        "type": "service",
        "port": 8084,
        "dependencies": ["postgres-db", "redis-cache"],
        "criticality": "medium"
    },
    "postgres-db": {
        "name": "PostgreSQL Primary Cluster",
        "type": "database",
        "port": 5432,
        "dependencies": [],
        "criticality": "critical"
    },
    "redis-cache": {
        "name": "Redis Session & Entity Cache",
        "type": "cache",
        "port": 6379,
        "dependencies": [],
        "criticality": "medium"
    },
    "rabbitmq-mq": {
        "name": "RabbitMQ Event Bus",
        "type": "message_queue",
        "port": 5672,
        "dependencies": [],
        "criticality": "high"
    }
}

class MicroserviceEnvironment:
    def __init__(self):
        self.services = SERVICES_TOPOLOGY
        self.service_states: Dict[str, Dict[str, Any]] = {}
        self.reset_to_baseline()

    def reset_to_baseline(self):
        """Return all services to healthy baseline."""
        for svc_id, info in self.services.items():
            self.service_states[svc_id] = {
                "id": svc_id,
                "name": info["name"],
                "status": "UP",
                "health": 1.0, # 100%
                "p50_ms": 12.0,
                "p95_ms": 28.0,
                "p99_ms": 45.0,
                "error_rate": 0.001,
                "throughput_rps": 320.0,
                "active_faults": [],
                "mitigations": []
            }

    def check_health(self) -> Dict[str, Any]:
        """Check health of all services in local environment."""
        healthy = all(s["status"] == "UP" and s["health"] > 0.8 for s in self.service_states.values())
        return {
            "all_healthy": healthy,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "services_count": len(self.service_states),
            "services": self.service_states
        }

    def get_dependency_map(self) -> Dict[str, Any]:
        """Return service dependency topology map."""
        nodes = []
        links = []
        for svc_id, info in self.services.items():
            state = self.service_states.get(svc_id, {})
            nodes.append({
                "id": svc_id,
                "label": info["name"],
                "type": info["type"],
                "criticality": info["criticality"],
                "status": state.get("status", "UP"),
                "health": state.get("health", 1.0),
                "error_rate": state.get("error_rate", 0.001)
            })
            for dep in info["dependencies"]:
                links.append({
                    "source": svc_id,
                    "target": dep,
                    "type": "DEPENDS_ON"
                })
        return {
            "nodes": nodes,
            "links": links,
            "total_services": len(nodes),
            "total_dependencies": len(links)
        }

lab_environment = MicroserviceEnvironment()

