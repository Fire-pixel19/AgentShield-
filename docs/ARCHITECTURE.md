# AgentShield Architecture (v0 — Sprint 1 Slice)

> **Status:** Draft | **Last verified:** M5.1 (2026-12-19) | **Owner track:** A

This document describes **only implemented components** across Sprints 0–9 and M5.1. Later components are marked `[Planned]`.

## Implemented Components

| Component | Path | Responsibility |
|---|---|---|
| Core boundary contracts | `agentshield/core/` | `ToolCall`, `Authorization`, `ContentDisposition`, `DecisionRecord`, `AuditEvent`, `ErrorEnvelope`, canonical SHA-256 hashing, structured JSON logging |
| MCP Server Registry & Tool Catalogue | `agentshield/registry/` | Registers servers (`security.mcp_servers`), syncs tools with server-qualified IDs (`<server>:<tool>`) and canonical SHA-256 fingerprints (`security.tools`, `security.tool_versions`). Changed schemas are quarantined, never auto-approved |
| Identity | `agentshield/identity/` | Local users (`scrypt` password hashes, JWT HS256 auth), agents (SHA-256 hashed service tokens only), sessions (`security.users`, `agentshield.agents`, `security.agent_sessions`) |
| Policy Schema, Loader, Evaluator & Harness | `agentshield/policy/` | Strict YAML v1 policies, default-deny (`BLOCK`/`REJECT`), deny-overrides, pure deterministic evaluator (`POL-02`), table-driven CLI harness (`POL-03`) |
| Argument Validator | `agentshield/gateway/validation.py` | NFKC normalization, nesting depth and payload byte limits, JSON Schema Draft 2020-12 validation before server contact |
| MCP Security Proxy | `agentshield/gateway/mcp_proxy.py` | One client per registered server, Streamable HTTP transport (`ADR-010`), no agent token passthrough |
| Execution Interceptor | `agentshield/interceptors/execution.py` | Single choke point executing the exact validated arguments only after persisted `DecisionRecord` and correlated `AuditEvent` |
| Audit & Chain Verifier | `agentshield/audit/` | Append-only DB storage (`audit.audit_events`, `audit.security_decisions`, `audit.execution_events`) with PostgreSQL triggers and role grants, per-session SHA-256 hash chain, CLI verifier (`AUD-02`), `SqlExecutionTraceStore` (M5.1) |
| Approval Persistence | `agentshield/approvals/store.py` | `ApprovalStore` (`approval.approval_requests`, `approval.approval_receipts` via `agentshield_approval`) and `ConsumedReceiptStore` (`approval.consumed_receipts` via `agentshield_gateway`, atomic single-use consumption) |
| Token Vault Persistence | `agentshield/vault/store.py` | `VaultStore` (`vault.vault_secrets` via `agentshield_vault`) storing AES-256-GCM ciphertext and non-secret metadata only |
| Quarantine & Idempotency Persistence | `agentshield/inspection/store.py`, `agentshield/controls/idempotency_store.py` | `SqlQuarantineStore` (`security.quarantine_records`, append-only) and `SqlIdempotencyStore` (`security.idempotency_records`, atomic `INSERT` claim) |
| FastAPI API | `apps/api/main.py` | Correlation-ID middleware, structured `ErrorEnvelope` handlers, `/health` endpoint |
| Mock Knowledge MCP & Sinks | `mcp_servers/knowledge/`, `deployment/sinks/` | Synthetic documents over Streamable HTTP; record-only `http-sink` and `mail-sink` with no external egress |
| Compose & Network Segmentation | `deployment/docker-compose.yml` | `edge_net` (`api` only), `agent_net`, `mcp_net`, `db_net`, `sink_net` (all `internal: true`), read-only containers, `cap_drop: ALL` |

## Blocked Call Sequence (Sprint 1)

```mermaid
sequenceDiagram
  participant C as Client / Agent
  participant I as ExecutionInterceptor
  participant R as RegistryService
  participant V as ArgumentValidator
  participant P as PolicyEvaluator
  participant A as AuditStore (PostgreSQL)
  participant S as MCP Server

  C->>I: execute(auth, ToolCall)
  I->>R: check server & tool active + fingerprint
  I->>V: normalize & validate arguments
  I->>P: evaluate(validated_call, context)
  P-->>I: DecisionRecord (BLOCK / REJECT)
  I->>A: record_decision + append_event (fail closed)
  I-->>C: InterceptionResult(executed=False, ErrorEnvelope)
  Note over I,S: No downstream server contact occurs
```

## Planned Components (Post-M5.1)

- `[Planned]` Live FastAPI gateway/auth/admin/audit/trace routes and interactive HTMX operator dashboard (M5.2+)
- `[Planned]` Separate Compose services for `approval`, `agent`, `mcp-tasks`, and `mcp-research`
- `[Planned]` LangGraph reference agent with PostgreSQL checkpointer preserving provenance labels
- `[Planned]` Optional Ollama profile (`MDL-03`), Repository/Database MCP servers (`AGT-03`), AI Security Analyst (`ANL-01`, STRETCH)
