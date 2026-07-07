import json
from pathlib import Path

import httpx

from .base import ToolResult

_FIXTURE_DIR = Path(__file__).parent.parent.parent.parent / "tests" / "fixtures" / "tool_responses"


class PrometheusClient:
    def __init__(self, base_url: str, timeout: float = 10.0) -> None:
        self._client = httpx.AsyncClient(base_url=base_url, timeout=timeout)

    async def query(self, promql: str) -> ToolResult:
        try:
            resp = await self._client.get("/api/v1/query", params={"query": promql})
            resp.raise_for_status()
            return ToolResult(tool="prometheus.query", query=promql, data=resp.json())
        except httpx.HTTPError as exc:
            return ToolResult(tool="prometheus.query", query=promql, data={}, error=str(exc))

    async def aclose(self) -> None:
        await self._client.aclose()


class MockPrometheusClient:
    def __init__(self, fixture_dir: Path = _FIXTURE_DIR) -> None:
        self._dir = fixture_dir

    async def query(self, promql: str) -> ToolResult:
        path = self._dir / "prometheus_query.json"
        data = (
            json.loads(path.read_text())
            if path.exists()
            else {"status": "success", "data": {"resultType": "vector", "result": []}}
        )
        return ToolResult(tool="prometheus.query", query=promql, data=data)
