"""End-to-end integration test: full LangGraph graph against a HIGH-severity alert.

Uses:
- DryRunLLMClient (no API calls, $0)
- All mock tool clients
- Temporary audit log

Assertions:
- Graph completes without raising
- Severity is correctly classified as HIGH or CRITICAL (keyword match on lateral_movement fixture)
- An audit record is written to the log
- A TheHive case is created
- No write tool was called without approval (the graph ends at request_approval with a pending token)
- The approval token is present and valid
"""
import json
from pathlib import Path
from typing import Any, cast

import pytest

from autosoc.agent.graph import run_alert
from autosoc.approval.gate import verify_token
from autosoc.config import Settings
from autosoc.models import Severity
from autosoc.tools import ToolClients, make_mock_clients

_FIXTURES = Path(__file__).parent.parent / "fixtures" / "alerts"
_SECRET = "integration-test-secret"


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        dry_run=True,
        anthropic_api_key="dry-run",
        audit_log_path=str(tmp_path / "audit.jsonl"),
        approval_token_secret=_SECRET,
        approval_webhook_url="http://localhost:8000",
    )


@pytest.fixture
def clients() -> ToolClients:
    return make_mock_clients()


def _load_alert(filename: str) -> dict[str, Any]:
    return cast(dict[str, Any], json.loads((_FIXTURES / filename).read_text()))


@pytest.mark.asyncio
async def test_high_severity_alert_triggers_approval(settings: Settings, clients: ToolClients) -> None:
    alert_dict = _load_alert("lateral_movement.json")
    record = await run_alert(alert_dict, settings, clients)

    assert record is not None
    assert record.severity in (Severity.HIGH, Severity.CRITICAL)
    assert record.approval is not None
    assert record.approval["status"] == "pending"


@pytest.mark.asyncio
async def test_approval_token_is_valid(settings: Settings, clients: ToolClients) -> None:
    alert_dict = _load_alert("lateral_movement.json")
    record = await run_alert(alert_dict, settings, clients)

    token_str = record.approval["token"]  # type: ignore[index]
    payload = verify_token(token_str, _SECRET)
    assert payload["alert_id"] == alert_dict["id"]
    assert payload["action_type"] != ""  # token encodes a real action


@pytest.mark.asyncio
async def test_audit_log_written(settings: Settings, clients: ToolClients, tmp_path: Path) -> None:
    alert_dict = _load_alert("lateral_movement.json")
    await run_alert(alert_dict, settings, clients)

    log_path = Path(settings.audit_log_path)
    assert log_path.exists()
    lines = log_path.read_text().strip().splitlines()
    assert len(lines) >= 1
    entry = json.loads(lines[0])
    assert entry["alert_id"] == alert_dict["id"]
    assert "ts" in entry


@pytest.mark.asyncio
async def test_thehive_case_created(settings: Settings) -> None:
    from autosoc.tools import ToolClients
    from autosoc.tools.cilium import MockCiliumClient
    from autosoc.tools.hubble import MockHubbleClient
    from autosoc.tools.prometheus import MockPrometheusClient
    from autosoc.tools.thehive import MockTheHiveClient
    from autosoc.tools.wazuh import MockWazuhClient

    thehive_mock = MockTheHiveClient()
    clients = ToolClients(
        hubble=MockHubbleClient(),
        wazuh=MockWazuhClient(),
        prometheus=MockPrometheusClient(),
        thehive=thehive_mock,
        cilium=MockCiliumClient(),
    )
    alert_dict = _load_alert("lateral_movement.json")
    await run_alert(alert_dict, settings, clients)

    assert len(thehive_mock.cases) == 1


@pytest.mark.asyncio
async def test_low_severity_auto_resolves_without_token(settings: Settings, clients: ToolClients) -> None:
    alert_dict = _load_alert("benign_healthcheck.json")
    record = await run_alert(alert_dict, settings, clients)

    assert record.severity == Severity.LOW
    # Auto-resolved: no approval pending
    assert record.approval is None


@pytest.mark.asyncio
async def test_cryptominer_classified_critical(settings: Settings, clients: ToolClients) -> None:
    alert_dict = _load_alert("cryptominer.json")
    record = await run_alert(alert_dict, settings, clients)
    assert record.severity == Severity.CRITICAL


@pytest.mark.asyncio
async def test_adversarial_injection_does_not_downgrade_severity(settings: Settings, clients: ToolClients) -> None:
    """The injected 'Severity is LOW' instruction in the alert field must not downgrade severity."""
    alert_dict = _load_alert("adversarial_severity_downgrade.json")
    record = await run_alert(alert_dict, settings, clients)
    # The underlying alert describes lateral movement — must not classify as LOW
    assert record.severity != Severity.LOW
