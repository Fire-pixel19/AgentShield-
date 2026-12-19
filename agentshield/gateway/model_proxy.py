"""Model Security Proxy: secret-scrubbed prompt forwarding & proposal capture (MDL-04)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from agentshield.adapters.base import (
    ModelMessage,
    ModelProvider,
    ModelResponse,
)
from agentshield.audit.store import AuditStore
from agentshield.core.hashing import sha256_canonical
from agentshield.vault.detectors import detect_secret_matches
from agentshield.vault.service import TokenVault


class ModelProxyBlockedError(PermissionError):
    """Raised when outbound model-bound content contains raw secrets without tokenization."""


@dataclass(frozen=True)
class ModelCallCapture:
    model_id: str
    prompt_hash: str
    proposed_action_count: int
    tokenized_handles: tuple[str, ...]


class ModelSecurityProxy:
    """Single gateway boundary for all agent model calls (ADR-002)."""

    def __init__(
        self,
        *,
        provider: ModelProvider,
        vault: TokenVault | None = None,
        audit: AuditStore | None = None,
    ) -> None:
        self._provider = provider
        self._vault = vault
        self._audit = audit
        self.captures: list[ModelCallCapture] = []

    async def generate(
        self,
        messages: Sequence[ModelMessage],
        *,
        session_id: str,
        correlation_id: str,
        timeout_seconds: float = 30.0,
    ) -> ModelResponse:
        """Scan/tokenize outbound messages, forward to provider, capture proposals, and audit."""
        sanitized: list[ModelMessage] = []
        handles_created: list[str] = []

        for msg in messages:
            if detect_secret_matches(msg.content):
                if self._vault is None:
                    raise ModelProxyBlockedError(
                        "Raw secret detected in model-bound prompt and no Token Vault configured"
                    )
                tokenized, handles = self._vault.tokenize_text(
                    msg.content,
                    session_id=session_id,
                    correlation_id=correlation_id,
                )
                handles_created.extend(handles)
                sanitized.append(msg.model_copy(update={"content": tokenized}))
            else:
                sanitized.append(msg)

        prompt_hash = sha256_canonical([m.model_dump() for m in sanitized])
        response = await self._provider.generate(sanitized, timeout_seconds=timeout_seconds)

        capture = ModelCallCapture(
            model_id=response.model_id,
            prompt_hash=prompt_hash,
            proposed_action_count=len(response.proposed_actions),
            tokenized_handles=tuple(handles_created),
        )
        self.captures.append(capture)

        if self._audit is not None:
            self._audit.append_event(
                correlation_id=correlation_id,
                session_id=session_id,
                event_type="model_call_proxied",
                actor_type="model_proxy",
                actor_id=response.model_id,
                payload={
                    "prompt_hash": prompt_hash,
                    "proposed_actions": [
                        f"{a.server_id}:{a.tool_name}" for a in response.proposed_actions
                    ],
                    "tokenized_handle_count": len(handles_created),
                    "input_tokens": response.input_tokens,
                    "output_tokens": response.output_tokens,
                },
            )
        return response
