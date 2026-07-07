from pathlib import Path

import pytest

from autosoc.tools.base import ToolResult
from autosoc.tools.prometheus import MockPrometheusClient


@pytest.fixture
def client(tmp_path: Path) -> MockPrometheusClient:
    fixture_src = Path(__file__).parent.parent / "fixtures" / "tool_responses"
    if fixture_src.exists():
        import shutil
        shutil.copytree(fixture_src, tmp_path / "tool_responses")
    return MockPrometheusClient(fixture_dir=tmp_path / "tool_responses")


@pytest.mark.asyncio
async def test_query_returns_tool_result(client: MockPrometheusClient) -> None:
    promql = 'container_cpu_usage_seconds_total{namespace="production"}'
    result = await client.query(promql)
    assert isinstance(result, ToolResult)
    assert result.tool == "prometheus.query"
    assert result.query == promql
    assert result.error is None


@pytest.mark.asyncio
async def test_missing_fixture_returns_empty_result_set(tmp_path: Path) -> None:
    client = MockPrometheusClient(fixture_dir=tmp_path)
    result = await client.query("up")
    assert result.error is None
    assert result.data["status"] == "success"
    assert result.data["data"]["result"] == []
