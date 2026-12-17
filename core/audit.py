"""Append-only JSONL audit logger for CHOKEHOLD."""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.taint import TaintedString

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_AUDIT_LOG_PATH = PROJECT_ROOT / "audit_log.jsonl"


def _serialize_value(value: Any) -> Any:
    """Recursively convert TaintedString and Pydantic models to JSON-safe dicts."""
    if isinstance(value, TaintedString):
        return {
            "__type__": "TaintedString",
            "source_id": value.source_id,
            "trust_level": value.trust_level,
            "sha256": value.sha256,
            "preview": value.value[:120],
        }
    if hasattr(value, "model_dump"):
        return value.model_dump()
    if isinstance(value, dict):
        return {str(k): _serialize_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_serialize_value(v) for v in value]
    return value


class AuditLogger:
    """Thread-safe append-only JSONL logger for all CHOKEHOLD security events."""

    def __init__(self, log_path: str | Path = DEFAULT_AUDIT_LOG_PATH) -> None:
        self.log_path = Path(log_path)
        self._lock = threading.Lock()

    def log_event(
        self,
        event_type: str,
        *,
        run_id: str = "",
        tool_name: str = "",
        decision: str = "",
        reason: str = "",
        source_id: str = "",
        trust_level: str = "",
        sha256: str = "",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Append a single structured JSON event line to the audit log."""
        record: dict[str, Any] = {
            "event_id": str(uuid.uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "run_id": run_id,
            "tool_name": tool_name,
            "decision": decision,
            "reason": reason,
            "source_id": source_id,
            "trust_level": trust_level,
            "sha256": sha256,
            "details": _serialize_value(details or {}),
        }
        line = json.dumps(record, ensure_ascii=False)
        with self._lock:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        return record

    def read_events(self, limit: int | None = 100) -> list[dict[str, Any]]:
        """Read audit log entries in reverse chronological or file order."""
        if not self.log_path.exists():
            return []
        events: list[dict[str, Any]] = []
        with self._lock:
            with self.log_path.open("r", encoding="utf-8") as fh:
                for raw_line in fh:
                    stripped = raw_line.strip()
                    if not stripped:
                        continue
                    try:
                        events.append(json.loads(stripped))
                    except json.JSONDecodeError:
                        continue
        if limit is not None and limit > 0:
            return events[-limit:]
        return events


_DEFAULT_LOGGER = AuditLogger()


def get_default_logger() -> AuditLogger:
    """Return the shared default AuditLogger writing to audit_log.jsonl."""
    return _DEFAULT_LOGGER
