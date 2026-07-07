import json
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..models import AuditRecord, ExecutionEvent


def _serialize(obj: Any) -> Any:
    """Recursively convert dataclasses and Enums to JSON-safe primitives."""
    if hasattr(obj, "__dataclass_fields__"):
        return {k: _serialize(v) for k, v in asdict(obj).items()}
    if hasattr(obj, "value"):  # Enum
        return obj.value
    if isinstance(obj, list):
        return [_serialize(i) for i in obj]
    if isinstance(obj, dict):
        return {k: _serialize(v) for k, v in obj.items()}
    return obj


class AuditLogger:
    """Append-only structured JSON audit trail.

    One record per line (JSON Lines format). Opening the file in 'a' mode is the
    enforcement mechanism — existing records are never touched.
    """

    def __init__(self, log_path: str | Path) -> None:
        self._path = Path(log_path)
        self._path.parent.mkdir(parents=True, exist_ok=True)

    def append(self, record: AuditRecord | ExecutionEvent) -> None:
        entry = {"ts": datetime.now(UTC).isoformat(), **_serialize(record)}
        if isinstance(record, ExecutionEvent):
            entry["event_type"] = "execution"
        else:
            entry["event_type"] = "audit_record"

        with self._path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")

    def has_token_been_used(self, token: str) -> bool:
        """Check if a token has already resulted in an ExecutionEvent."""
        if not self._path.exists():
            return False
        with self._path.open("r", encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                try:
                    data = json.loads(line)
                    if data.get("event_type") == "execution" and data.get("token") == token:
                        return True
                except json.JSONDecodeError:
                    continue
        return False
