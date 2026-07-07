import json
from pathlib import Path

from autosoc.audit.logger import AuditLogger
from autosoc.models import AuditRecord, ProposedAction, Severity


def _record(alert_id: str = "test-001") -> AuditRecord:
    return AuditRecord(
        alert_id=alert_id,
        alert_source="wazuh",
        severity=Severity.HIGH,
        reasoning_summary="Cryptominer detected on worker node.",
        tool_calls=[],
        proposed_action=ProposedAction(
            action_type="isolate_pod",
            target="suspicious-pod",
            rationale="Active cryptominer process",
        ),
    )


def test_append_creates_file(tmp_path: Path) -> None:
    logger = AuditLogger(tmp_path / "audit.jsonl")
    logger.append(_record())
    assert (tmp_path / "audit.jsonl").exists()


def test_append_writes_valid_json(tmp_path: Path) -> None:
    logger = AuditLogger(tmp_path / "audit.jsonl")
    logger.append(_record("a-001"))
    lines = (tmp_path / "audit.jsonl").read_text().strip().splitlines()
    assert len(lines) == 1
    entry = json.loads(lines[0])
    assert entry["alert_id"] == "a-001"
    assert entry["severity"] == "HIGH"  # Enum serialized to its value
    assert "ts" in entry


def test_append_is_truly_append_only(tmp_path: Path) -> None:
    logger = AuditLogger(tmp_path / "audit.jsonl")
    logger.append(_record("first"))
    logger.append(_record("second"))
    lines = (tmp_path / "audit.jsonl").read_text().strip().splitlines()
    assert len(lines) == 2
    ids = [json.loads(line)["alert_id"] for line in lines]
    assert ids == ["first", "second"]


def test_proposed_action_serialized(tmp_path: Path) -> None:
    logger = AuditLogger(tmp_path / "audit.jsonl")
    logger.append(_record())
    entry = json.loads((tmp_path / "audit.jsonl").read_text().strip())
    assert entry["proposed_action"]["action_type"] == "isolate_pod"
    assert entry["proposed_action"]["target"] == "suspicious-pod"


def test_creates_parent_dirs(tmp_path: Path) -> None:
    logger = AuditLogger(tmp_path / "nested" / "dir" / "audit.jsonl")
    logger.append(_record())  # Should not raise
    assert (tmp_path / "nested" / "dir" / "audit.jsonl").exists()
