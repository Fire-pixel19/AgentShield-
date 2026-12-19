# AgentShield API Reference (v0 — Sprint 4)

> **Status:** Draft | **Last verified:** Sprint 4 (`DOC-04`, 2026-12-19) | **Owner track:** C

## Gateway API (`apps/api/main.py`)

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/health` | Service liveness metadata and correlation ID echo (`X-Correlation-ID`) |

All error responses use the structured `ErrorEnvelope`:

```json
{
  "code": "HTTP_404",
  "message": "Not Found",
  "correlation_id": "00000000-0000-0000-0000-000000000000",
  "details": {}
}
```

## Approval Service (`apps/approval/main.py`, `ADR-008`)

Runs as a separate FastAPI process holding the Ed25519 private key. The gateway holds only the public key.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/health` | Approval service liveness probe |
| `GET` | `/public-key` | Return Ed25519 public key (`algorithm`, `public_key_b64`) |
| `POST` | `/requests` | Create a pending `ApprovalRequest` bound to raw validated arguments |
| `GET` | `/requests?status=pending` | List approval requests |
| `POST` | `/requests/{request_id}/approve` | Approve request and issue signed single-use `ApprovalReceipt` (enforces separation of duties for high/critical risk) |
| `POST` | `/requests/{request_id}/reject` | Reject a pending approval request |

## Planned Endpoints

- `[Planned]` Authenticated gateway proxy routes, model proxy, trace viewer, and HTMX dashboard routes (Sprints 5–6)
