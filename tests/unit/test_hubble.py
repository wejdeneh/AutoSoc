from pathlib import Path

import pytest

from autosoc.tools.base import ToolResult
from autosoc.tools.hubble import MockHubbleClient


@pytest.fixture
def client(tmp_path: Path) -> MockHubbleClient:
    # Copy fixture files to tmp_path so tests are isolated
    fixture_src = Path(__file__).parent.parent / "fixtures" / "tool_responses"
    if fixture_src.exists():
        import shutil
        shutil.copytree(fixture_src, tmp_path / "tool_responses")
    return MockHubbleClient(fixture_dir=tmp_path / "tool_responses")


@pytest.mark.asyncio
async def test_get_flows_returns_tool_result(client: MockHubbleClient) -> None:
    result = await client.get_flows(namespace="production")
    assert isinstance(result, ToolResult)
    assert result.tool == "hubble.get_flows"
    assert result.query == "production"
    assert result.error is None


@pytest.mark.asyncio
async def test_get_policy_violations_returns_tool_result(client: MockHubbleClient) -> None:
    result = await client.get_policy_violations(namespace="database")
    assert isinstance(result, ToolResult)
    assert result.tool == "hubble.get_policy_violations"
    assert result.error is None


@pytest.mark.asyncio
async def test_missing_fixture_returns_empty_not_error(tmp_path: Path) -> None:
    """Mock client with an empty fixture dir should return empty data, not raise."""
    client = MockHubbleClient(fixture_dir=tmp_path)
    result = await client.get_flows(namespace="any")
    assert result.error is None
    assert result.data == {"flows": []}


def test_to_llm_content_error() -> None:
    r = ToolResult(tool="hubble.get_flows", query="ns", data={}, error="connection refused")
    assert "connection refused" in r.to_llm_content()


def test_to_llm_content_data() -> None:
    r = ToolResult(tool="hubble.get_flows", query="ns", data={"flows": [{"verdict": "FORWARDED"}]})
    content = r.to_llm_content()
    assert "FORWARDED" in content
