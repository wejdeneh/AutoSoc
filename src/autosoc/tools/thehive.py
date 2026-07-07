import json
from pathlib import Path

import httpx

from ..models import AuditRecord, Severity
from .base import ToolResult

_FIXTURE_DIR = Path(__file__).parent.parent.parent.parent / "tests" / "fixtures" / "tool_responses"

_SEVERITY_MAP = {Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}


class TheHiveClient:
    def __init__(self, base_url: str, api_key: str, timeout: float = 10.0) -> None:
        self._client = httpx.AsyncClient(
            base_url=base_url,
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            timeout=timeout,
        )

    async def create_case(self, record: AuditRecord) -> ToolResult:
        payload = {
            "title": f"[AutoSOC] {record.severity.value}: {record.alert_id}",
            "description": record.reasoning_summary,
            "severity": _SEVERITY_MAP[record.severity],
            "tags": ["autosoc", record.alert_source, record.severity.value.lower()],
            "tlp": 2,
            "status": "New",
        }
        try:
            resp = await self._client.post("/api/case", content=json.dumps(payload))
            resp.raise_for_status()
            return ToolResult(tool="thehive.create_case", query=record.alert_id, data=resp.json())
        except httpx.HTTPError as exc:
            return ToolResult(tool="thehive.create_case", query=record.alert_id, data={}, error=str(exc))

    async def aclose(self) -> None:
        await self._client.aclose()


class MockTheHiveClient:
    """In-memory mock — stores created cases so tests can assert on them."""

    def __init__(self) -> None:
        self.cases: dict[str, dict] = {}  # type: ignore[type-arg]
        self._counter = 1

    async def create_case(self, record: AuditRecord) -> ToolResult:
        case_id = f"~{self._counter}"
        self._counter += 1
        self.cases[case_id] = {
            "id": case_id,
            "alert_id": record.alert_id,
            "severity": record.severity.value,
            "status": "New",
        }
        return ToolResult(
            tool="thehive.create_case",
            query=record.alert_id,
            data={"id": case_id, "status": "New"},
        )
