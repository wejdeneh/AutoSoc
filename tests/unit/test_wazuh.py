from pathlib import Path

import pytest

from autosoc.tools.base import ToolResult
from autosoc.tools.wazuh import MockWazuhClient


@pytest.fixture
def client(tmp_path: Path) -> MockWazuhClient:
    fixture_src = Path(__file__).parent.parent / "fixtures" / "tool_responses"
    if fixture_src.exists():
        import shutil
        shutil.copytree(fixture_src, tmp_path / "tool_responses")
    return MockWazuhClient(fixture_dir=tmp_path / "tool_responses")


@pytest.mark.asyncio
async def test_get_alert_returns_tool_result(client: MockWazuhClient) -> None:
    result = await client.get_alert("wazuh-2024-002")
    assert isinstance(result, ToolResult)
    assert result.tool == "wazuh.get_alert"
    assert result.query == "wazuh-2024-002"
    assert result.error is None


@pytest.mark.asyncio
async def test_get_agent_alerts_returns_tool_result(client: MockWazuhClient) -> None:
    result = await client.get_agent_alerts(agent_id="001")
    assert isinstance(result, ToolResult)
    assert result.tool == "wazuh.get_agent_alerts"
    assert result.error is None


@pytest.mark.asyncio
async def test_missing_fixture_returns_empty(tmp_path: Path) -> None:
    client = MockWazuhClient(fixture_dir=tmp_path)
    result = await client.get_alert("any-id")
    assert result.error is None
    assert "affected_items" in result.data.get("data", {})
