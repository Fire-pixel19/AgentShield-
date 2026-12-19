# MCP Integration Guide (v0 — Sprint 2)

> **Status:** Draft | **Last verified:** Sprint 2 (`DOC-02`, 2026-12-19) | **Owner track:** B

## Proxy Architecture

AgentShield exposes an MCP boundary where every tool call is routed through `McpClientPool` (`agentshield/gateway/mcp_proxy.py`) and `ExecutionInterceptor` (`agentshield/interceptors/execution.py`).
- Inside Docker Compose, MCP servers use **Streamable HTTP** (`ADR-010`, spec revision `2026-07-28`) on the isolated `mcp_net`.
- Agents hold **no** downstream credentials. `CredentialStore` (`agentshield/gateway/credentials.py`) strips `Authorization`, `X-Agent-Token`, `X-User-Token`, and `Cookie` headers and injects only the server's configured `credential_ref`.

## Server and Tool Registration

1. Register the server via `RegistryService.register_server(...)` (`server_id`, `endpoint_url`, `transport`, optional `credential_ref`).
2. Discover tools from `tools/list` and sync via `RegistryService.sync_tools_from_list(...)` or `detect_and_quarantine_drift(...)`.
3. Every tool receives a **server-qualified ID** (`<server_id>:<tool_name>`) and a canonical key-order-independent SHA-256 fingerprint (`tool_versions` table).

## Drift Detection and Tool Shadowing

- **Drift (`REG-03`):** If a previously registered tool's schema or description changes, `sync_tools_from_list` / `detect_and_quarantine_drift` sets its status to `quarantined` and records a `tool_schema_drift_detected` audit event. Execution is blocked until an administrator explicitly calls `reapprove_tool_version(...)`.
- **Shadowing (`REG-04`):** `check_shadow_collisions(...)` detects duplicate bare tool names across distinct servers so a rogue server cannot hijack an existing tool's identity.

## Server-Initiated Requests (`MCP-01`)

`ServerInitiatedRequestGuard` denies and audits unsolicited server-initiated MCP methods (`sampling/createMessage`, `elicitation/create`, `roots/list`, `notifications/*`) by default.

## Included Mock MCP Servers and Fixtures

- `mcp_servers/knowledge/` — `search_documents`, `read_document` (Streamable HTTP, synthetic documents)
- `mcp_servers/tasks/` — `search_tasks`, `get_task`, `create_task`, `update_task` with idempotency keys on `create_task`
- `mcp_servers/research/` — `search_web_fixture`, `fetch_page_fixture` (offline synthetic fixtures only)
- `mcp_servers/malicious_fixtures.py` — poisoned description, mutating schema, injected response, server-initiated sampling request, shadow tool
