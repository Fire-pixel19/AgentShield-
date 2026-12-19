"""Gemini provider adapter using configurable GEMINI_MODEL_ID (MDL-02, ADR-004).

Holds API key only inside the Model Security Proxy — never inside the agent container.
"""

from __future__ import annotations

import os
from collections.abc import Sequence

import httpx

from agentshield.adapters.base import (
    ModelMessage,
    ModelProviderError,
    ModelResponse,
)


class GeminiModelProvider:
    """Calls Gemini generateContent endpoint via httpx with bounded timeouts."""

    def __init__(
        self,
        *,
        api_key: str | None = None,
        model_id: str | None = None,
        base_url: str = "https://generativelanguage.googleapis.com/v1beta",
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._api_key = api_key if api_key is not None else os.environ.get("GEMINI_API_KEY", "")
        self._model_id = model_id or os.environ.get("GEMINI_MODEL_ID", "gemini-3.8-flash")
        self._base_url = base_url.rstrip("/")
        self._transport = transport

    @property
    def model_id(self) -> str:
        return self._model_id

    async def generate(
        self,
        messages: Sequence[ModelMessage],
        *,
        timeout_seconds: float = 30.0,
    ) -> ModelResponse:
        if not self._api_key:
            raise ModelProviderError(
                "GEMINI_API_KEY_MISSING",
                "GEMINI_API_KEY is not configured in Model Security Proxy environment",
            )

        contents = [
            {
                "role": "model" if msg.role == "assistant" else "user",
                "parts": [{"text": msg.content}],
            }
            for msg in messages
            if msg.role != "system"
        ]
        system_parts = [{"text": msg.content} for msg in messages if msg.role == "system"]
        body: dict[str, object] = {"contents": contents}
        if system_parts:
            body["systemInstruction"] = {"parts": system_parts}

        url = f"{self._base_url}/models/{self._model_id}:generateContent"
        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=timeout_seconds,
            ) as client:
                resp = await client.post(
                    url,
                    headers={"x-goog-api-key": self._api_key},
                    json=body,
                )
                resp.raise_for_status()
                data = resp.json()
        except httpx.HTTPStatusError as exc:
            raise ModelProviderError(
                "GEMINI_HTTP_ERROR",
                f"Gemini request failed with HTTP {exc.response.status_code}",
            ) from None
        except httpx.HTTPError as exc:
            raise ModelProviderError(
                "GEMINI_HTTP_ERROR",
                f"Gemini request failed: {type(exc).__name__}",
            ) from None

        candidates = data.get("candidates") or []
        text = ""
        if candidates:
            parts = candidates[0].get("content", {}).get("parts") or []
            text = "".join(str(p.get("text", "")) for p in parts)
        usage = data.get("usageMetadata") or {}
        return ModelResponse(
            model_id=self._model_id,
            content=text,
            input_tokens=int(usage.get("promptTokenCount", 0)),
            output_tokens=int(usage.get("candidatesTokenCount", 0)),
        )
