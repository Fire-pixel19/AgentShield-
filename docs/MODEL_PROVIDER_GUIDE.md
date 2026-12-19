# Model Provider Guide (v0 — Sprint 5)

> **Status:** Draft | **Last verified:** Sprint 5 (`DOC-05`, 2026-12-19) | **Owner track:** C

## Provider Abstraction (`MDL-01`, `ADR-002`, `ADR-003`)

All agent model calls pass through `ModelSecurityProxy` (`agentshield/gateway/model_proxy.py`), which enforces:
1. Outbound prompt secret scanning and Token Vault tokenization **before** contacting the provider.
2. Proposal capture and audit logging (`model_call_proxied`).
3. Provider API keys exist only inside the proxy environment — never inside the agent container.

## Included Providers

- **`FakeModelProvider`** (`agentshield/adapters/base.py`): deterministic provider for CI, offline smoke tests, and Attack Lab runs.
- **`GeminiModelProvider`** (`agentshield/adapters/gemini.py`): calls Gemini `generateContent` using `GEMINI_API_KEY` and configurable `GEMINI_MODEL_ID` (default `gemini-3.8-flash`, `ADR-004`).
- `[Planned]` **Ollama adapter** (optional Compose profile, `MDL-03`).

## Adding a Provider

Implement the `ModelProvider` protocol (`model_id` property and async `generate(messages, timeout_seconds=...) -> ModelResponse`). Wrap network errors in `ModelProviderError(code, message)`.
