"""Timeline filtering, formatting, and statistical summary utilities."""

from typing import Dict, Any, List, Optional
from safebot.db.models import NormalizedEvent


def summarise_timeline(events: List[NormalizedEvent]) -> Dict[str, Any]:
    """Return a compact statistical summary of normalized case events."""
    if not events:
        return {
            "total_events": 0,
            "time_range": None,
            "hosts": [],
            "entities": [],
            "actions": {},
            "outcomes": {},
        }

    sorted_events = sorted(events, key=lambda e: e.timestamp)
    action_counts: Dict[str, int] = {}
    outcome_counts: Dict[str, int] = {}

    for ev in sorted_events:
        action_counts[ev.action] = action_counts.get(ev.action, 0) + 1
        outcome_counts[ev.outcome] = outcome_counts.get(ev.outcome, 0) + 1

    return {
        "total_events": len(sorted_events),
        "time_range": f"{sorted_events[0].timestamp.strftime('%H:%M:%S')} -> {sorted_events[-1].timestamp.strftime('%H:%M:%S')}",
        "hosts": sorted({e.source for e in sorted_events}),
        "entities": sorted({e.entity for e in sorted_events}),
        "actions": action_counts,
        "outcomes": outcome_counts,
    }


def format_timeline_table(events: List[NormalizedEvent]) -> str:
    """Render normalized events as a compact ASCII table for reports or prompts."""
    if not events:
        return "(no events)"

    sorted_events = sorted(events, key=lambda e: e.timestamp)
    header = f"{'TIME':<10} {'HOST':<14} {'ENTITY':<18} {'ACTION':<20} {'OUTCOME'}"
    separator = "-" * 74
    rows = [
        f"{ev.timestamp.strftime('%H:%M:%S'):<10} {ev.source:<14} {ev.entity:<18} {ev.action:<20} {ev.outcome}"
        for ev in sorted_events
    ]
    return "\n".join([header, separator] + rows)
