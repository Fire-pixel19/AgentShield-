"""Provider-neutral model interface and deterministic fake provider (MDL-01)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field


class ModelProviderError(RuntimeError):
    """Structured failure raised when a model provider call fails or times out."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class ModelMessage(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    role: Literal["system", "user", "assistant", "tool"]
    content: str


class ProposedToolAction(BaseModel):
    """Structured tool call proposed by a model (NEVER authorization)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    server_id: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)


class ModelResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    model_id: str
    content: str = ""
    proposed_actions: list[ProposedToolAction] = Field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0


class ModelProvider(Protocol):
    """Shared contract for Gemini, optional Ollama, and fake CI providers."""

    @property
    def model_id(self) -> str: ...

    async def generate(
        self,
        messages: Sequence[ModelMessage],
        *,
        timeout_seconds: float = 30.0,
    ) -> ModelResponse: ...


class FakeModelProvider:
    """Deterministic scripted provider for CI, offline smoke tests, and Attack Lab."""

    def __init__(
        self,
        responses: Sequence[ModelResponse] | None = None,
        *,
        model_id: str = "fake-deterministic-v1",
    ) -> None:
        self._model_id = model_id
        self._responses = list(responses) if responses else []
        self._cursor = 0
        self.seen_messages: list[list[ModelMessage]] = []

    @property
    def model_id(self) -> str:
        return self._model_id

    async def generate(
        self,
        messages: Sequence[ModelMessage],
        *,
        timeout_seconds: float = 30.0,
    ) -> ModelResponse:
        self.seen_messages.append(list(messages))
        if self._cursor < len(self._responses):
            resp = self._responses[self._cursor]
            self._cursor += 1
            return resp
        return ModelResponse(
            model_id=self._model_id,
            content="Completed request using synthetic provider.",
            input_tokens=sum(len(m.content) // 4 for m in messages),
            output_tokens=8,
        )
