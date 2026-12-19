# AgentShield API Reference (M5.2)

> **Status:** Current | **Last verified:** M5.2 (2026-12-19) | **Owner track:** C

## Gateway API (`apps/api/main.py`, `apps/api/routes.py`)

When `DATABASE_URL` is configured, all routes below are mounted and wired to PostgreSQL-backed services via `apps/api/deps.py`.

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/health` | Public | Liveness metadata, version, correlation ID, `db_wired` flag |
| `POST` | `/auth/token` | Public | Authenticate user (`scrypt`) and issue HS256 JWT |
| `POST` | `/auth/sessions` | JWT + `X-Agent-Token` | Create an agent session |
| `GET` | `/mcp/tools/list` | JWT | List registered tools (server-qualified IDs & fingerprints) |
| `POST` | `/mcp/tools/call` | JWT + `X-Agent-Token` | Invoke tool strictly through `ExecutionInterceptor` (verifies & consumes optional `approval_receipt`) |
| `GET` | `/admin/servers` | Admin JWT | List registered MCP servers |
| `POST` | `/admin/servers` | Admin JWT | Register or update an MCP server |
| `GET` | `/admin/tools` | Admin JWT | List all registered tools |
| `POST` | `/admin/tools/reapprove` | Admin JWT | Re-approve a quarantined tool version fingerprint |
| `GET` | `/audit/sessions/{session_id}/verify` | Analyst/Admin JWT | Verify per-session SHA-256 audit hash chain |
| `GET` | `/audit/decisions` | JWT | List recent `security_decisions` |
| `GET` | `/traces/{session_id}` | JWT | Retrieve ordered `execution_events` for a session |
| `POST` | `/chat` | JWT + `X-Agent-Token` | Run `OperationsReferenceAgent` through `InputGateway`, `ModelSecurityProxy`, `ExecutionInterceptor`, and `OutputSecurityGateway` |
| `GET` | `/dashboard` | Public (dev) | Auto-escaped HTMX operator dashboard |
| `GET` | `/dashboard/partials/decisions` | Public (dev) | HTMX decisions table partial |
| `GET` | `/dashboard/partials/trace` | Public (dev) | HTMX trace & audit-chain verification partial |

All error responses use the structured `ErrorEnvelope`:

```json
{
  "code": "HTTP_401",
  "message": "Missing Authorization header",
  "correlation_id": "00000000-0000-0000-0000-000000000000",
  "details": {}
}
```

## Approval Service (`apps/approval/main.py`, `ADR-008`)

Runs as a separate FastAPI process holding the Ed25519 private key (optionally backed by `ApprovalStore` via `APPROVAL_DATABASE_URL` and `APPROVAL_PRIVATE_KEY_B64`). The gateway holds only the Ed25519 public key.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/health` | Approval service liveness probe |
| `GET` | `/public-key` | Return Ed25519 public key (`algorithm`, `public_key_b64`) |
| `POST` | `/requests` | Create a pending `ApprovalRequest` bound to raw validated arguments |
| `GET` | `/requests?status=pending` | List approval requests |
| `POST` | `/requests/{request_id}/approve` | Approve request and issue signed single-use `ApprovalReceipt` (separation of duties enforced) |
| `POST` | `/requests/{request_id}/reject` | Reject a pending approval request |
