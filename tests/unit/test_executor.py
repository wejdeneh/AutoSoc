from pathlib import Path

import pytest

from autosoc.audit.logger import AuditLogger
from autosoc.execution.executor import ActionExecutor
from autosoc.execution.kubernetes import MockKubernetesExecutionClient
from autosoc.execution.wazuh_write import MockWazuhExecutionClient


@pytest.mark.asyncio
async def test_execute_isolate_pod(tmp_path: Path) -> None:
    audit = AuditLogger(tmp_path / "audit.jsonl")
    k8s = MockKubernetesExecutionClient()
    wazuh = MockWazuhExecutionClient()
    executor = ActionExecutor(audit, k8s, wazuh)

    await executor.execute("alert-1", "token-123", "isolate_pod", "pod-1")

    lines = (tmp_path / "audit.jsonl").read_text().splitlines()
    assert len(lines) == 1
    assert "execution" in lines[0]
    assert "approved_executed" in lines[0]
    assert "isolate_pod" in lines[0]


@pytest.mark.asyncio
async def test_record_denial(tmp_path: Path) -> None:
    audit = AuditLogger(tmp_path / "audit.jsonl")
    k8s = MockKubernetesExecutionClient()
    wazuh = MockWazuhExecutionClient()
    executor = ActionExecutor(audit, k8s, wazuh)

    executor.record_denial("alert-1", "token-123", "isolate_pod", "pod-1")

    lines = (tmp_path / "audit.jsonl").read_text().splitlines()
    assert len(lines) == 1
    assert "denied" in lines[0]
