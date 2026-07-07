import pytest

from autosoc.models import AuditRecord, Severity
from autosoc.tools.base import ToolResult
from autosoc.tools.thehive import MockTheHiveClient


def _record(alert_id: str = "test-001", severity: Severity = Severity.HIGH) -> AuditRecord:
    return AuditRecord(
        alert_id=alert_id,
        alert_source="hubble",
        severity=severity,
        reasoning_summary="Test record",
        tool_calls=[],
        proposed_action=None,
    )


@pytest.fixture
def client() -> MockTheHiveClient:
    return MockTheHiveClient()


@pytest.mark.asyncio
async def test_create_case_returns_tool_result(client: MockTheHiveClient) -> None:
    result = await client.create_case(_record())
    assert isinstance(result, ToolResult)
    assert result.tool == "thehive.create_case"
    assert result.error is None
    assert "id" in result.data


@pytest.mark.asyncio
async def test_created_case_stored_in_memory(client: MockTheHiveClient) -> None:
    await client.create_case(_record("alert-a"))
    await client.create_case(_record("alert-b"))
    assert len(client.cases) == 2


@pytest.mark.asyncio
async def test_case_ids_are_unique(client: MockTheHiveClient) -> None:
    r1 = await client.create_case(_record("x"))
    r2 = await client.create_case(_record("y"))
    assert r1.data["id"] != r2.data["id"]
