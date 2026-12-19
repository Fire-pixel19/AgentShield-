# AgentShield Security Model (v0 — Sprint 2)

> **Status:** Draft | **Last verified:** Sprint 3 (`DOC-03`, 2026-12-19) | **Owner track:** D

## Core Principle

**The model may propose an action; AgentShield decides whether it runs.** All authorization decisions are deterministic (`PolicyEvaluator`). Heuristics and future AI analysts are advisory signals only.

## Trust Boundaries

1. **Client / Agent -> Gateway (`agent_net`):** Untrusted proposals. Verified in `NET-01` that `agent_net` cannot reach `mcp-knowledge:8001`, `postgres:5432`, `mail-sink:8003`, or `http-sink:8002` directly.
2. **Gateway -> MCP Servers (`mcp_net`):** Gateway strips agent tokens, injects only per-server credentials, validates arguments (`GW-02`), checks fingerprints (`REG-02`/`03`), and executes the exact validated object (`GW-03`).
3. **MCP Responses -> Agent (`agentshield/inspection/`):** Treated as untrusted data. Validated for content type, size, and optional schema; normalized (NFKC, zero-width, tag, bidi stripped); flagged for base64/instruction signals; assigned `ACCEPT`, `RESTRICT`, `QUARANTINE`, or `REJECT`. Quarantined/rejected payloads are isolated and never delivered.
4. **Outbound URLs (`SSRF-01`):** `validate_outbound_url` enforces `http`/`https` only, rejects userinfo, blocks private/loopback/link-local/metadata IPs, resolves once and pins IP, and re-validates every redirect hop.
5. **Audit & Database (`db_net`):** `agentshield_gateway` has `INSERT`/`SELECT` only on `audit.audit_events` and `audit.security_decisions`. PostgreSQL triggers block `UPDATE`/`DELETE`, and the per-session SHA-256 hash chain detects privileged tampering.

## Enforced Threat Mitigations (Sprint 0–2)

| Threat | Control | Status |
|---|---|---|
| Unauthorized tool call / bypass | Default-deny policy + `ExecutionInterceptor` + `agent_net` isolation | Implemented |
| Credential passthrough | `CredentialStore` strips agent headers | Implemented |
| Schema tampering (`A06`) | Canonical SHA-256 fingerprint + drift quarantine + re-approval | Implemented |
| Tool shadowing (`A14`) | Server-qualified IDs + collision detection | Implemented |
| Malicious/hidden tool responses (`A11`/`A18`) | NFKC + hidden-char stripping + content dispositions + quarantine | Implemented |
| Server-initiated requests (`A13`) | Default-deny `ServerInitiatedRequestGuard` + audit | Implemented |
| SSRF (`A09`) | Scheme allowlist, resolve-once-and-pin, metadata block, redirect re-check | Implemented |
| Audit tampering | Append-only DB roles + triggers + SHA-256 hash chain + CLI verifier | Implemented |

## Token Vault (`ADR-007`, `VLT-01`..`VLT-05`)

- **Encryption at rest:** AES-256-GCM (`agentshield/vault/crypto.py`) with 256-bit key from secret file/env, random 96-bit nonce, and AAD binding `session_id | handle | label`.
- **Tokenization boundary:** Secrets detected by explicit designation or regex patterns (`agentshield/vault/detectors.py`) are replaced with opaque session-bound handles `{{vault:v1:...}}` before model-bound context.
- **Detokenization boundary:** `TokenVault.detokenize(...)` requires `authorized=True`, matching `session_id`, unexpired TTL, permitted destination, and permitted operation. Every allowed and denied attempt is audited without raw secret values.
- **Leak prevention:** `OutputSecurityGateway` (`OUT-01`/`OUT-02`) redacts handles and secret patterns deterministically under `RESTRICT` (storing the transform SHA-256 hash) or returns `REJECT` when output sensitivity exceeds entitlement.

## Planned Controls

- `[Planned]` Independent Approval Service with Ed25519 receipts, plan lock, budgets (Sprint 4: `APR-*`, `PLN-*`, `BUD-*`)
- `[Planned]` Model Security Proxy and LangGraph reference agent (Sprint 5: `MDL-*`, `AGT-*`)

## Known Limitations

- Prompt injection inside retrieved text is still possible; AgentShield enforces authorization and output/data boundaries rather than guaranteeing injection never occurs in model text.
- `QuarantineStore` is currently in-memory for Sprint 2; persistent DB-backed quarantine storage is deferred.
- MVP fails closed on policy/audit/DB unavailability (including reads, per `ADR-012`).
