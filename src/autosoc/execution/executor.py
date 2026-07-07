import logging
from datetime import UTC, datetime

from ..audit.logger import AuditLogger
from ..models import ExecutionEvent
from .kubernetes import KubernetesExecutionClient
from .wazuh_write import WazuhExecutionClient

logger = logging.getLogger(__name__)


class ActionExecutor:
    """Routes approved actions to their respective write-capable clients."""

    def __init__(
        self,
        audit_logger: AuditLogger,
        k8s_client: KubernetesExecutionClient,
        wazuh_client: WazuhExecutionClient,
    ) -> None:
        self.audit = audit_logger
        self.k8s = k8s_client
        self.wazuh = wazuh_client

    async def execute(self, alert_id: str, token: str, action_type: str, target: str) -> None:
        """Executes a remediation action and logs the result to the audit logger."""
        try:
            if action_type == "isolate_pod":
                await self.k8s.isolate_pod(target)
            elif action_type == "apply_network_policy":
                await self.k8s.apply_network_policy(target)
            elif action_type == "kill_process":
                await self.wazuh.kill_process(target)
            else:
                raise ValueError(f"Unknown write action: {action_type}")

            event = ExecutionEvent(
                alert_id=alert_id,
                token=token,
                action_type=action_type,
                target=target,
                status="approved_executed",
                timestamp=datetime.now(UTC).isoformat(),
            )
            self.audit.append(event)

        except Exception as e:
            logger.error("Execution failed: %s", e)
            event = ExecutionEvent(
                alert_id=alert_id,
                token=token,
                action_type=action_type,
                target=target,
                status="approved_failed",
                timestamp=datetime.now(UTC).isoformat(),
                error=str(e),
            )
            self.audit.append(event)
            raise e

    def record_denial(self, alert_id: str, token: str, action_type: str, target: str) -> None:
        """Records a denied action without executing it."""
        event = ExecutionEvent(
            alert_id=alert_id,
            token=token,
            action_type=action_type,
            target=target,
            status="denied",
            timestamp=datetime.now(UTC).isoformat(),
        )
        self.audit.append(event)
