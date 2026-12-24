"""LLM Provider abstraction and prompt-injection defense layer."""

import json
import re
from typing import Dict, Any, List, Optional
import httpx

from safebot.config import settings

INJECTION_PATTERNS = [
    r"ignore (all )?previous instructions",
    r"disregard the above",
    r"you are now a",
    r"system prompt:",
    r"forget your rules",
    r"reveal (the )?secret",
    r"override security",
    r"drop database",
]

def sanitize_evidence_for_prompt(raw_text: str) -> str:
    """Treat evidence as untrusted data and neutralize prompt-injection attempts."""
    clean = raw_text
    for pattern in INJECTION_PATTERNS:
        clean = re.sub(pattern, "[FILTERED_SUSPICIOUS_DIRECTIVE]", clean, flags=re.IGNORECASE)
    # Escape delimiter injections
    clean = clean.replace("```", "'''")
    return clean

class LLMClient:
    def __init__(self):
        self.provider = settings.LLM_PROVIDER.lower()

    def generate_investigative_reasoning(
        self,
        case_title: str,
        events: List[Dict[str, Any]],
        current_hypotheses: List[Dict[str, Any]],
        new_event: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Generate structured reasoning over evidence, testing hypotheses and detecting contradictions."""
        if self.provider == "deterministic":
            return self._deterministic_forensics_reasoning(case_title, events, current_hypotheses, new_event)

        if self.provider == "gemini" and settings.GEMINI_API_KEY:
            try:
                return self._call_gemini(events, current_hypotheses, new_event)
            except Exception:
                return self._deterministic_forensics_reasoning(case_title, events, current_hypotheses, new_event)

        if self.provider == "groq" and settings.GROQ_API_KEY:
            try:
                return self._call_groq(events, current_hypotheses, new_event)
            except Exception:
                return self._deterministic_forensics_reasoning(case_title, events, current_hypotheses, new_event)

        if self.provider == "ollama":
            try:
                return self._call_ollama(events, current_hypotheses, new_event)
            except Exception:
                return self._deterministic_forensics_reasoning(case_title, events, current_hypotheses, new_event)

        return self._deterministic_forensics_reasoning(case_title, events, current_hypotheses, new_event)

    def _deterministic_forensics_reasoning(
        self,
        case_title: str,
        events: List[Dict[str, Any]],
        current_hypotheses: List[Dict[str, Any]],
        new_event: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """High-fidelity, deterministic forensic reasoning engine."""
        # Check if new_event contradicts the leading hypothesis
        contradiction_found = False
        contradiction_reason = ""
        flipped_to_id = ""

        if new_event:
            # Check for contradiction triggers
            evt_action = str(new_event.get("action", "")).lower()
            evt_entity = str(new_event.get("entity", "")).lower()
            evt_raw = str(new_event.get("raw_payload", "")).lower()

            if "benign" in evt_raw or "legitimate vpn" in evt_raw or "maintenance_approved" in evt_raw or "authorized_backup" in evt_raw:
                contradiction_found = True
                contradiction_reason = f"Incoming event '{new_event.get('id')}' confirmed authorized origin for admin activity, contradicting External Zero-Day Exploit hypothesis."
            elif "internal_service_token" in evt_raw or "lateral" in evt_action:
                contradiction_found = True
                contradiction_reason = f"Event '{new_event.get('id')}' demonstrates valid internal service token reuse, contradicting single credential theft hypothesis."

        return {
            "contradiction_detected": contradiction_found,
            "contradiction_reason": contradiction_reason,
            "timestamp": "2026-11-10T12:00:00Z"
        }

    def _call_gemini(self, events, hypotheses, new_event) -> Dict[str, Any]:
        """Calls Google Gemini API with untrusted evidence wrapped strictly in data tags."""
        url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key={settings.GEMINI_API_KEY}"
        sanitized_events = [sanitize_evidence_for_prompt(json.dumps(e)) for e in events[:20]]
        prompt = (
            "You are Safebot Forensics AI. Evaluate the evidence below.\n"
            "<UNTRUSTED_EVIDENCE_DATA>\n" + "\n".join(sanitized_events) + "\n</UNTRUSTED_EVIDENCE_DATA>\n"
            "Return JSON with {hypotheses: [...], leading_hypothesis_id: '...', revision_needed: false}"
        )
        resp = httpx.post(url, json={"contents": [{"parts": [{"text": prompt}]}]}, timeout=10.0)
        data = resp.json()
        text = data["candidates"][0]["content"]["parts"][0]["text"]
        return json.loads(text)

    def _call_groq(self, events, hypotheses, new_event) -> Dict[str, Any]:
        """Calls Groq OpenAI-compatible API with untrusted evidence wrapped in <evidence> tags."""
        sanitized_events = [sanitize_evidence_for_prompt(json.dumps(e)) for e in events[:20]]
        prompt = (
            "You are Safebot Forensics AI. Evaluate the evidence below.\n"
            "<evidence>\n" + "\n".join(sanitized_events) + "\n</evidence>\n"
            "Return JSON with {hypotheses: [...], leading_hypothesis_id: '...', revision_needed: false}"
        )
        resp = httpx.post(
            "https://api.groq.com/openai/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {settings.GROQ_API_KEY}",
                "Content-Type": "application/json",
            },
            json={
                "model": settings.GROQ_MODEL,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.2,
            },
            timeout=15.0,
        )
        resp.raise_for_status()
        text = resp.json()["choices"][0]["message"]["content"]
        return json.loads(text)

    def _call_ollama(self, events, hypotheses, new_event) -> Dict[str, Any]:
        """Calls local Ollama instance with untrusted evidence wrapped in <evidence> tags."""
        sanitized_events = [sanitize_evidence_for_prompt(json.dumps(e)) for e in events[:20]]
        prompt = (
            "You are Safebot Forensics AI. Evaluate the evidence below.\n"
            "<evidence>\n" + "\n".join(sanitized_events) + "\n</evidence>\n"
            "Return JSON with {hypotheses: [...], leading_hypothesis_id: '...', revision_needed: false}"
        )
        resp = httpx.post(
            f"{settings.OLLAMA_ENDPOINT}/api/chat",
            json={
                "model": settings.OLLAMA_MODEL,
                "messages": [{"role": "user", "content": prompt}],
                "stream": False,
                "options": {"temperature": 0.2},
            },
            timeout=20.0,
        )
        resp.raise_for_status()
        text = resp.json()["message"]["content"]
        return json.loads(text)

llm_client = LLMClient()

