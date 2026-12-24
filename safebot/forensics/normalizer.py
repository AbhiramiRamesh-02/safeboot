"""Evidence ingestion and normalization engine."""

import hashlib
import json
import re
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Dict, Any, List, Tuple
from sqlalchemy.orm import Session

from safebot.config import settings
from safebot.db.models import Case, EvidenceItem, NormalizedEvent
from safebot.core.audit import record_audit

# Common timestamp regexes
ISO_TIMESTAMP_RE = re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)")
SYSLOG_TIMESTAMP_RE = re.compile(r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})")
COMMON_LOG_RE = re.compile(r"\[(\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2}\s+[+-]\d{4})\]")

def compute_sha256(data: bytes) -> str:
    """Compute and store SHA-256 hash for tamper-proof evidence tracking."""
    return hashlib.sha256(data).hexdigest()

def parse_utc_timestamp(ts_str: str) -> Tuple[datetime, bool]:
    """
    Convert timestamps to UTC and flag inconsistent clocks or skews.
    Returns (utc_datetime, is_clock_skewed).
    """
    ts_str = ts_str.strip()
    is_skewed = False
    now = datetime.now(timezone.utc)
    
    # Try ISO
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        if abs((dt - now).total_seconds()) > 86400 * 365: # Flag > 1 year skew
            is_skewed = True
        return dt, is_skewed
    except Exception:
        pass

    # Try Apache / Nginx format: 10/Nov/2026:12:00:00 +0530
    try:
        dt = datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z")
        return dt.astimezone(timezone.utc), is_skewed
    except Exception:
        pass

    # Try Syslog: Nov 10 12:00:00
    try:
        current_year = now.year
        dt = datetime.strptime(f"{current_year} {ts_str}", "%Y %b %d %H:%M:%S")
        dt = dt.replace(tzinfo=timezone.utc)
        return dt, is_skewed
    except Exception:
        pass

    # Fallback with skew flag
    return now, True

class EvidenceNormalizer:
    @staticmethod
    def ingest_file(
        db: Session,
        case_id: Case,
        filename: str,
        content_bytes: bytes,
        source_step: str = None
    ) -> Tuple[EvidenceItem, Dict[str, Any]]:
        """
        Store unmodified raw file, compute SHA-256 hash, and parse into normalized events.
        """
        sha = compute_sha256(content_bytes)
        dest_filename = f"{sha[:12]}_{filename}"
        dest_path = settings.EVIDENCE_DIR / dest_filename
        
        # Save raw unmodified copy
        with open(dest_path, "wb") as f:
            f.write(content_bytes)
            
        evidence_id = f"EVD-{sha[:8].upper()}"
        item = EvidenceItem(
            id=evidence_id,
            case_id=case_id,
            filename=filename,
            file_type=Path(filename).suffix.lstrip(".") or "txt",
            sha256=sha,
            size_bytes=len(content_bytes),
            upload_time=datetime.now(timezone.utc),
            file_path=str(dest_path),
            source_step=source_step,
            metadata_json=json.dumps({"original_size": len(content_bytes)})
        )
        db.add(item)
        db.commit()
        db.refresh(item)
        
        # Parse content into normalized events
        text_content = content_bytes.decode("utf-8", errors="replace")
        parsed_events, malformed_lines = EvidenceNormalizer.parse_text_lines(
            text_content, evidence_id=evidence_id, case_id=case_id
        )
        
        for ev in parsed_events:
            db.add(ev)
        db.commit()

        # Ingestion summary report
        summary = {
            "evidence_id": evidence_id,
            "filename": filename,
            "sha256": sha,
            "size_bytes": len(content_bytes),
            "parsed_events_count": len(parsed_events),
            "malformed_lines_count": len(malformed_lines),
            "malformed_samples": malformed_lines[:5],
            "clock_skews_detected": sum(1 for e in parsed_events if e.clock_skew_flag)
        }
        
        record_audit(
            db=db,
            agent="forensics_normalizer",
            action_type="evidence_ingested",
            reason=f"Ingested evidence file {filename} with {len(parsed_events)} normalized events",
            details=summary
        )
        
        return item, summary

    @staticmethod
    def parse_text_lines(text: str, evidence_id: str, case_id: str) -> Tuple[List[NormalizedEvent], List[str]]:
        """Parse raw text into (timestamp, source, entity, action, outcome) schema (FR-02)."""
        events: List[NormalizedEvent] = []
        malformed: List[str] = []
        lines = text.strip().splitlines()

        for idx, line in enumerate(lines):
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            # Case A: JSON structured log line
            if line.startswith("{") and line.endswith("}"):
                try:
                    obj = json.loads(line)
                    raw_ts = obj.get("timestamp") or obj.get("time") or obj.get("@timestamp") or datetime.now(timezone.utc).isoformat()
                    ts, skew = parse_utc_timestamp(str(raw_ts))
                    
                    event = NormalizedEvent(
                        id=f"EVT-{evidence_id[-4:]}-{idx+1:04d}",
                        case_id=case_id,
                        evidence_id=evidence_id,
                        timestamp=ts,
                        source=obj.get("source") or obj.get("host") or obj.get("service") or "system",
                        entity=obj.get("entity") or obj.get("user") or obj.get("src_ip") or "anonymous",
                        action=obj.get("action") or obj.get("event") or obj.get("method") or "unknown_action",
                        outcome=str(obj.get("outcome") or obj.get("status") or "SUCCESS").upper(),
                        clock_skew_flag=skew,
                        raw_payload=line,
                        mitre_technique=obj.get("mitre_technique")
                    )
                    events.append(event)
                    continue
                except Exception:
                    malformed.append(line)
                    continue

            # Case B: Syslog / auth.log format
            # e.g., "Nov 10 03:15:22 auth-gateway sshd[1234]: Failed password for invalid user admin from 192.168.1.105 port 44322"
            sys_m = SYSLOG_TIMESTAMP_RE.match(line)
            if sys_m:
                ts, skew = parse_utc_timestamp(sys_m.group(1))
                rem = line[len(sys_m.group(1)):].strip()
                parts = rem.split()
                host = parts[0] if parts else "host-unknown"
                msg = " ".join(parts[1:])
                
                # Extract outcome, entity, and action cleanly (handles standard sshd auth.log too)
                failed_ssh = re.search(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)", msg)
                accepted_ssh = re.search(r"Accepted password for (?P<user>\S+) from (?P<ip>\S+)", msg)
                if failed_ssh:
                    action = "login_failed"
                    outcome = "FAILURE"
                    entity = failed_ssh.group("ip")
                elif accepted_ssh:
                    action = "login_success"
                    outcome = "SUCCESS"
                    entity = accepted_ssh.group("ip")
                else:
                    outcome = "FAILURE" if any(w in msg.lower() for w in ["failed", "invalid", "denied", "error"]) else "SUCCESS"
                    entity_match = re.search(r"(?:for|user|from)\s+([a-zA-Z0-9_\.\-]+)", msg)
                    entity = entity_match.group(1) if entity_match else host
                    action = "auth_attempt" if "password" in msg or "sshd" in msg else "syslog_event"
                
                event = NormalizedEvent(
                    id=f"EVT-{evidence_id[-4:]}-{idx+1:04d}",
                    case_id=case_id,
                    evidence_id=evidence_id,
                    timestamp=ts,
                    source=host,
                    entity=entity,
                    action=action,
                    outcome=outcome,
                    clock_skew_flag=skew,
                    raw_payload=line
                )
                events.append(event)
                continue

            # Case C: ISO line format e.g. "2026-11-10T04:22:10Z host01 admin sudo -u root /bin/bash SUCCESS"
            iso_m = ISO_TIMESTAMP_RE.search(line)
            if iso_m:
                ts, skew = parse_utc_timestamp(iso_m.group(1))
                tokens = [t for t in line.split() if t != iso_m.group(1)]
                source = tokens[0] if len(tokens) > 0 else "host"
                entity = tokens[1] if len(tokens) > 1 else "user"
                action = tokens[2] if len(tokens) > 2 else "execute"
                outcome = tokens[3].upper() if len(tokens) > 3 and tokens[3].upper() in ["SUCCESS", "FAILURE", "ERROR", "BLOCKED"] else "SUCCESS"
                
                event = NormalizedEvent(
                    id=f"EVT-{evidence_id[-4:]}-{idx+1:04d}",
                    case_id=case_id,
                    evidence_id=evidence_id,
                    timestamp=ts,
                    source=source,
                    entity=entity,
                    action=action,
                    outcome=outcome,
                    clock_skew_flag=skew,
                    raw_payload=line
                )
                events.append(event)
                continue

            # Line could not be parsed into schema
            malformed.append(line)

        return events, malformed

