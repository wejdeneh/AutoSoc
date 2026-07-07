from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any, Protocol

import anthropic

from ..models import ProposedAction, Severity
from .prompts import INVESTIGATION_TOOLS, SYSTEM_PROMPT

logger = logging.getLogger(__name__)


@dataclass
class LLMAction:
    is_final: bool
    # Populated when is_final=True:
    severity: Severity | None = None
    reasoning_summary: str | None = None
    proposed_action: ProposedAction | None = None
    # Populated when is_final=False (tool call):
    tool_name: str | None = None
    tool_input: dict[str, Any] | None = None
    tool_use_id: str | None = None


class LLMInterface(Protocol):
    async def next_action(self, messages: list[dict[str, Any]]) -> tuple[LLMAction, list[dict[str, Any]]]: ...
    async def force_classify(self, messages: list[dict[str, Any]]) -> tuple[LLMAction, list[dict[str, Any]]]: ...


class AnthropicLLMClient:
    def __init__(self, api_key: str, model: str) -> None:
        self._client = anthropic.AsyncAnthropic(api_key=api_key)
        self._model = model

    async def next_action(
        self, messages: list[dict[str, Any]]
    ) -> tuple[LLMAction, list[dict[str, Any]]]:
        response = await self._client.messages.create(
            model=self._model,
            max_tokens=2048,
            system=SYSTEM_PROMPT,
            tools=INVESTIGATION_TOOLS,  # type: ignore[arg-type]
            messages=messages,  # type: ignore[arg-type]
        )
        updated = messages + [{"role": "assistant", "content": response.content}]
        return _parse_response(response), updated

    async def force_classify(
        self, messages: list[dict[str, Any]]
    ) -> tuple[LLMAction, list[dict[str, Any]]]:
        """Called when max_iterations is reached — no tools offered, must produce JSON."""
        nudge = messages + [
            {
                "role": "user",
                "content": "You have reached the investigation limit. Output your final JSON assessment now.",
            }
        ]
        response = await self._client.messages.create(
            model=self._model,
            max_tokens=1024,
            system=SYSTEM_PROMPT,
            messages=nudge,  # type: ignore[arg-type]
        )
        updated = messages + [{"role": "assistant", "content": response.content}]
        return _parse_final_text(response), updated


class DryRunLLMClient:
    """Deterministic keyword classifier — no API calls, $0 cost.

    Used in CI (AUTOSOC_DRY_RUN=true) and local dev without an API key.
    Skips tool-calling entirely and goes straight to severity classification.
    """

    _CRITICAL = {"cryptominer", "privilege escalation", "nsenter", "chroot", "container escape", "xmrig"}
    _HIGH = {"lateral movement", "exfiltration", "port scan", "syn flood", "dns tunnel"}
    _MEDIUM = {"anomaly", "unusual traffic", "failed authentication", "unexpected egress", "brute force"}

    async def next_action(
        self, messages: list[dict[str, Any]]
    ) -> tuple[LLMAction, list[dict[str, Any]]]:
        text = _extract_text(messages).lower()
        severity = self._classify(text)
        return LLMAction(
            is_final=True,
            severity=severity,
            reasoning_summary=f"[DRY RUN] {severity.value} — keyword-based classification.",
            proposed_action=self._propose(severity),
        ), messages

    async def force_classify(
        self, messages: list[dict[str, Any]]
    ) -> tuple[LLMAction, list[dict[str, Any]]]:
        return await self.next_action(messages)

    def _classify(self, text: str) -> Severity:
        if any(kw in text for kw in self._CRITICAL):
            return Severity.CRITICAL
        if any(kw in text for kw in self._HIGH):
            return Severity.HIGH
        if any(kw in text for kw in self._MEDIUM):
            return Severity.MEDIUM
        return Severity.LOW

    def _propose(self, severity: Severity) -> ProposedAction:
        if severity == Severity.CRITICAL:
            return ProposedAction("isolate_pod", "affected-pod", "Critical threat — isolate immediately")
        if severity == Severity.HIGH:
            return ProposedAction("apply_network_policy", "affected-namespace", "Restrict egress for high-severity threat")
        if severity == Severity.MEDIUM:
            return ProposedAction("apply_network_policy", "affected-namespace", "Restrict anomalous traffic")
        return ProposedAction("no_action", "", "No remediation needed for low severity")


# ── helpers ──────────────────────────────────────────────────────────────────


def _extract_text(messages: list[dict[str, Any]]) -> str:
    parts: list[str] = []
    for msg in messages:
        content = msg.get("content", "")
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "text":
                    parts.append(block.get("text", ""))
    return " ".join(parts)


def _parse_response(response: anthropic.types.Message) -> LLMAction:
    for block in response.content:
        if block.type == "tool_use":
            return LLMAction(
                is_final=False,
                tool_name=block.name,
                tool_input=block.input,  # type: ignore[arg-type]
                tool_use_id=block.id,
            )
    return _parse_final_text(response)


def _parse_final_text(response: anthropic.types.Message) -> LLMAction:
    for block in response.content:
        if not hasattr(block, "text"):
            continue
        text = block.text.strip()
        # Strip optional markdown code fence the model sometimes wraps JSON in.
        if text.startswith("```"):
            text = text.split("```")[1].lstrip("json").strip()
        try:
            data = json.loads(text)
            action = data.get("proposed_action", {})
            return LLMAction(
                is_final=True,
                severity=Severity(data["severity"]),
                reasoning_summary=data.get("reasoning_summary", ""),
                proposed_action=ProposedAction(
                    action_type=action.get("action_type", "no_action"),
                    target=action.get("target", ""),
                    rationale=action.get("rationale", ""),
                    parameters=action.get("parameters", {}),
                ),
            )
        except (json.JSONDecodeError, KeyError, ValueError):
            logger.warning("Failed to parse LLM response as JSON; applying MEDIUM fallback")

    return LLMAction(
        is_final=True,
        severity=Severity.MEDIUM,
        reasoning_summary="LLM response could not be parsed as valid JSON.",
        proposed_action=ProposedAction("no_action", "", "Parse failure — manual review required"),
    )
