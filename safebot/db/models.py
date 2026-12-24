"""SQLAlchemy models for Safebot platform."""

import json
from datetime import datetime, timezone
from sqlalchemy import (
    Column, String, Integer, Float, Boolean, DateTime, Text, ForeignKey
)
from sqlalchemy.orm import relationship

from safebot.db.session import Base

def utc_now():
    return datetime.now(timezone.utc)

class Case(Base):
    __tablename__ = "cases"

    id = Column(String(64), primary_key=True, index=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, default="")
    status = Column(String(32), default="open") # open, investigating, concluded, closed
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)

    evidence_items = relationship("EvidenceItem", back_populates="case", cascade="all, delete-orphan")
    events = relationship("NormalizedEvent", back_populates="case", cascade="all, delete-orphan")
    hypotheses = relationship("Hypothesis", back_populates="case", cascade="all, delete-orphan")
    reports = relationship("Report", back_populates="case", cascade="all, delete-orphan")


class EvidenceItem(Base):
    """Uploaded or sandbox-derived evidence (FR-01, FR-03, FR-14)."""
    __tablename__ = "evidence_items"

    id = Column(String(64), primary_key=True, index=True)
    case_id = Column(String(64), ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    filename = Column(String(255), nullable=False)
    file_type = Column(String(64), default="unknown")
    sha256 = Column(String(64), nullable=False) # FR-03
    size_bytes = Column(Integer, default=0)
    upload_time = Column(DateTime, default=utc_now)
    file_path = Column(String(512), nullable=False)
    source_step = Column(String(128), nullable=True) # FR-14 for sandbox outputs
    metadata_json = Column(Text, default="{}")

    case = relationship("Case", back_populates="evidence_items")
    events = relationship("NormalizedEvent", back_populates="evidence")


class NormalizedEvent(Base):
    """Normalized schema: (timestamp, source, entity, action, outcome) (FR-02, FR-04)."""
    __tablename__ = "normalized_events"

    id = Column(String(64), primary_key=True, index=True)
    case_id = Column(String(64), ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    evidence_id = Column(String(64), ForeignKey("evidence_items.id", ondelete="CASCADE"), nullable=False, index=True)
    timestamp = Column(DateTime, nullable=False, index=True)
    source = Column(String(128), nullable=False, index=True) # host or service
    entity = Column(String(128), nullable=False, index=True) # user, process, file, IP
    action = Column(String(128), nullable=False, index=True)
    outcome = Column(String(32), nullable=False, default="SUCCESS") # SUCCESS, FAILURE, ERROR, BLOCKED
    clock_skew_flag = Column(Boolean, default=False) # FR-04
    raw_payload = Column(Text, default="")
    mitre_technique = Column(String(64), nullable=True) # FR-11

    case = relationship("Case", back_populates="events")
    evidence = relationship("EvidenceItem", back_populates="events")


class Hypothesis(Base):
    """Competing investigative explanations and revision tracking (FR-07, FR-08, FR-09)."""
    __tablename__ = "hypotheses"

    id = Column(String(64), primary_key=True, index=True)
    case_id = Column(String(64), ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    confidence_level = Column(String(16), default="Medium") # High, Medium, Low
    confidence_score = Column(Float, default=0.5) # 0.0 to 1.0
    is_leading = Column(Boolean, default=False)
    supporting_evidence_ids = Column(Text, default="[]") # JSON list of evidence IDs
    contradicting_evidence_ids = Column(Text, default="[]") # JSON list of evidence IDs
    revisions_json = Column(Text, default="[]") # Revision history log (FR-08)
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)

    case = relationship("Case", back_populates="hypotheses")


class ResilienceExperiment(Base):
    """Experiment definition, telemetry, cascade metrics and belief model (FR-24, FR-25, FR-26, FR-27, FR-28)."""
    __tablename__ = "resilience_experiments"

    id = Column(String(64), primary_key=True, index=True)
    title = Column(String(255), nullable=False)
    target_service = Column(String(128), nullable=False, index=True)
    fault_type = Column(String(64), nullable=False) # latency, timeout, crash, resource_limit, combined
    fault_parameters = Column(Text, default="{}") # JSON: delay_ms, drop_pct, etc.
    hypothesis = Column(Text, nullable=False) # FR-24
    duration_seconds = Column(Integer, default=15)
    blast_radius = Column(String(128), default="single_service")
    success_criteria = Column(Text, default="")
    abort_criteria = Column(Text, default="")
    status = Column(String(32), default="planned") # planned, running, completed, aborted
    metrics_summary = Column(Text, default="{}") # p50, p95, p99, error_rate, throughput, recovery_time
    cascade_trace = Column(Text, default="[]") # Sequence of service impacts over time (FR-26)
    belief_delta = Column(Text, default="{}") # Prior vs Posterior fragility beliefs (FR-28)
    rationale = Column(Text, default="") # Adaptive selection reasoning (FR-27)
    created_at = Column(DateTime, default=utc_now)


class ResilienceFix(Base):
    """Architectural fix proposals and before/after verification (FR-30, FR-31)."""
    __tablename__ = "resilience_fixes"

    id = Column(String(64), primary_key=True, index=True)
    experiment_id = Column(String(64), nullable=False, index=True)
    service = Column(String(128), nullable=False)
    pattern = Column(String(64), nullable=False) # circuit_breaker, timeout, retry_with_backoff, bulkhead, fallback
    description = Column(Text, nullable=False)
    before_metrics = Column(Text, default="{}") # JSON
    after_metrics = Column(Text, default="{}") # JSON
    recovery_gain_pct = Column(Float, default=0.0) # >= 50% target
    error_reduction_pct = Column(Float, default=0.0) # >= 50% target
    created_at = Column(DateTime, default=utc_now)


class Report(Base):
    """Incident report with strict evidence linking (FR-15, FR-16, FR-17)."""
    __tablename__ = "reports"

    id = Column(String(64), primary_key=True, index=True)
    case_id = Column(String(64), ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    executive_summary = Column(Text, nullable=False)
    timeline_summary = Column(Text, default="[]") # JSON
    attack_path = Column(Text, default="[]") # JSON list of graph nodes
    conclusions = Column(Text, nullable=False) # JSON list with statement, confidence, evidence_ids (FR-16)
    evidence_gaps = Column(Text, default="[]") # JSON (FR-10)
    recommended_actions = Column(Text, default="[]") # JSON
    created_at = Column(DateTime, default=utc_now)

    case = relationship("Case", back_populates="reports")


class AuditLog(Base):
    """Append-only verifiable audit trail with cryptographic chaining (FR-37)."""
    __tablename__ = "audit_log"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=utc_now, index=True)
    agent = Column(String(64), nullable=False) # forensics, resilience, closed_loop, user
    action_type = Column(String(64), nullable=False) # tool_call, experiment_run, kill_switch, etc.
    details = Column(Text, default="{}") # JSON
    reason = Column(Text, nullable=False)
    prev_hash = Column(String(64), nullable=False)
    entry_hash = Column(String(64), nullable=False)

