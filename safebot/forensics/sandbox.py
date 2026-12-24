"""Safe Analysis Sandbox with tool whitelisting and output evidence tracking."""

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session

from safebot.config import settings
from safebot.core.audit import record_audit
from safebot.db.models import EvidenceItem, Case

class SandboxExecutionError(Exception):
    pass

class SafeAnalysisSandbox:
    def __init__(self, db: Session):
        self.db = db

    def execute_tool(
        self,
        tool_name: str,
        params: Dict[str, Any],
        case_id: str,
        source_step: str = "investigation_step"
    ) -> Dict[str, Any]:
        """
        Execute whitelisted analysis tool inside isolated constraints.
        Records tool call in audit log and attaches output as new evidence item.
        """
        # Whitelist enforcement
        if tool_name not in settings.WHITELISTED_TOOLS:
            record_audit(
                db=self.db,
                agent="sandbox_guard",
                action_type="sandbox_tool_refused",
                reason=f"Attempted execution of non-whitelisted tool '{tool_name}'",
                details={"tool": tool_name, "params": params}
            )
            raise SandboxExecutionError(
                f"Tool '{tool_name}' is not in the approved safe analysis whitelist: {settings.WHITELISTED_TOOLS}"
            )

        # Dispatch safe tool
        result: Dict[str, Any] = {}
        if tool_name == "sha256_hash":
            result = self._tool_sha256(params)
        elif tool_name == "file_type_detect":
            result = self._tool_file_type(params)
        elif tool_name == "string_extraction":
            result = self._tool_extract_strings(params)
        elif tool_name == "static_metadata":
            result = self._tool_static_metadata(params)
        elif tool_name == "log_query":
            result = self._tool_log_query(params)
        elif tool_name == "dissect_header":
            result = self._tool_dissect_header(params)

        # Record permitted tool call in audit log
        record_audit(
            db=self.db,
            agent="forensics_sandbox",
            action_type="sandbox_tool_executed",
            reason=f"Executed whitelisted analysis tool {tool_name} for step {source_step}",
            details={"tool": tool_name, "case_id": case_id, "params": params, "result_summary": list(result.keys())}
        )

        # Attach sandbox outputs as new evidence item
        output_content = json.dumps(result, indent=2).encode("utf-8")
        out_sha = hashlib.sha256(output_content).hexdigest()
        artifact_filename = f"sandbox_{tool_name}_{out_sha[:8]}.json"
        artifact_path = settings.EVIDENCE_DIR / artifact_filename
        
        with open(artifact_path, "wb") as f:
            f.write(output_content)

        new_evidence = EvidenceItem(
            id=f"EVD-SBX-{out_sha[:6].upper()}",
            case_id=case_id,
            filename=artifact_filename,
            file_type="json",
            sha256=out_sha,
            size_bytes=len(output_content),
            file_path=str(artifact_path),
            source_step=source_step,
            metadata_json=json.dumps({"tool": tool_name, "derived_from_params": params})
        )
        self.db.add(new_evidence)
        self.db.commit()
        self.db.refresh(new_evidence)

        return {
            "status": "success",
            "tool": tool_name,
            "generated_evidence_id": new_evidence.id,
            "output": result
        }

    def _resolve_safe_path(self, file_path_str: str) -> Path:
        """Enforces that analysis stays strictly inside evidence directory (read-only)."""
        target = Path(file_path_str).resolve()
        evidence_root = settings.EVIDENCE_DIR.resolve()
        if not str(target).startswith(str(evidence_root)):
            raise SandboxExecutionError(f"Access violation: file '{file_path_str}' is outside evidence directory.")
        if not target.exists():
            raise SandboxExecutionError(f"File not found: '{file_path_str}'")
        return target

    def _tool_sha256(self, params: Dict[str, Any]) -> Dict[str, Any]:
        path = self._resolve_safe_path(params.get("file_path", ""))
        with open(path, "rb") as f:
            content = f.read(10 * 1024 * 1024) # 10MB limit
        return {"sha256": hashlib.sha256(content).hexdigest(), "size_bytes": len(content)}

    def _tool_file_type(self, params: Dict[str, Any]) -> Dict[str, Any]:
        path = self._resolve_safe_path(params.get("file_path", ""))
        with open(path, "rb") as f:
            header = f.read(16)
        
        magic_map = {
            b"\x7fELF": "ELF executable",
            b"MZ": "PE32 Windows executable",
            b"%PDF": "PDF document",
            b"\x1f\x8b": "GZIP compressed archive",
            b"PK\x03\x04": "ZIP/JAR archive",
            b"{\"": "JSON text document"
        }
        detected = "ASCII / Plain text"
        for sig, name in magic_map.items():
            if header.startswith(sig):
                detected = name
                break
        return {"detected_type": detected, "extension": path.suffix}

    def _tool_extract_strings(self, params: Dict[str, Any]) -> Dict[str, Any]:
        path = self._resolve_safe_path(params.get("file_path", ""))
        min_len = int(params.get("min_length", 4))
        with open(path, "rb") as f:
            content = f.read(5 * 1024 * 1024)
        
        # Extract ASCII strings
        pattern = re.compile(rb"[A-Za-z0-9/\-:_.]{" + str(min_len).encode() + rb",}")
        matches = [m.decode("latin1") for m in pattern.findall(content)]
        # Filter for interesting indicators
        suspicious_matches = [
            s for s in matches if any(k in s.lower() for k in ["http", "curl", "bash", "powershell", "cmd.exe", "token", "password", "id_rsa", "shadow"])
        ]
        return {
            "total_strings_found": len(matches),
            "suspicious_indicators": suspicious_matches[:25],
            "sample_strings": matches[:20]
        }

    def _tool_static_metadata(self, params: Dict[str, Any]) -> Dict[str, Any]:
        path = self._resolve_safe_path(params.get("file_path", ""))
        stat = path.stat()
        return {
            "filename": path.name,
            "size_bytes": stat.st_size,
            "modified_time": stat.st_mtime,
            "is_symlink": path.is_symlink(),
            "is_empty": stat.st_size == 0
        }

    def _tool_log_query(self, params: Dict[str, Any]) -> Dict[str, Any]:
        path = self._resolve_safe_path(params.get("file_path", ""))
        regex_query = params.get("regex", "")
        max_matches = int(params.get("limit", 50))
        pattern = re.compile(regex_query, re.IGNORECASE)
        
        matches = []
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line_no, line in enumerate(f, 1):
                if pattern.search(line):
                    matches.append({"line_number": line_no, "text": line.strip()})
                    if len(matches) >= max_matches:
                        break
        return {"regex": regex_query, "matches_found": len(matches), "matches": matches}

    def _tool_dissect_header(self, params: Dict[str, Any]) -> Dict[str, Any]:
        raw_header = str(params.get("header_text", ""))
        parsed_headers = {}
        for line in raw_header.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                parsed_headers[k.strip()] = v.strip()
        return {"headers": parsed_headers}

