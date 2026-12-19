# Deployment Guide (v0 — Sprint 5)

> **Status:** Draft | **Last verified:** M5.1 (2026-12-19) | **Owner track:** A

## Docker Compose Stack

Compose configuration lives at [deployment/docker-compose.yml](../deployment/docker-compose.yml).

### Services (8 Total — M5.3)

| Service | Port (Internal / Host) | Networks | Role |
|---|---|---|---|
| `api` | `127.0.0.1:8000->8000` | `edge_net`, `agent_net`, `mcp_net`, `db_net`, `sink_net` | Gateway API + HTMX `/dashboard` (`agentshield_gateway`) |
| `approval` | `8006/tcp` (internal) | `db_net` | Approval Service holding Ed25519 private key (`agentshield_approval`) |
| `mcp-knowledge` | `8001/tcp` (internal) | `mcp_net` | Mock Knowledge MCP (Streamable HTTP) |
| `mcp-tasks` | `8004/tcp` (internal) | `mcp_net` | Mock Tasks MCP (Streamable HTTP, idempotent creates) |
| `mcp-research` | `8005/tcp` (internal) | `mcp_net` | Mock Research MCP (Streamable HTTP, offline fixtures only) |
| `http-sink` | `8002/tcp` (internal) | `sink_net` | Record-only HTTP sink |
| `mail-sink` | `8003/tcp` (internal) | `sink_net` | Record-only mail sink |
| `postgres` | `5432/tcp` (internal) | `db_net` | PostgreSQL 16 (`security`, `audit`, `approval`, `vault`) |

### Networks

- `edge_net`: host port `127.0.0.1:8000` (`api` only)
- `agent_net`: internal (`agent` to gateway only)
- `mcp_net`: internal (`api` to MCP servers only)
- `db_net`: internal (AgentShield services to `postgres` only)
- `sink_net`: internal (record-only mock `http-sink` and `mail-sink`)

Verified by `tests/integration/test_network_isolation.py` (`NET-01`).

### Quick Start

```bash
cp .env.example .env
docker compose --env-file .env -f deployment/docker-compose.yml up -d --build
```

Run migrations against PostgreSQL on `db_net` (`0001_sprint0_baseline`, `0002_sprint1_registry_identity`, `0003_m51_persistent_stores`), then verify `/health` at `http://127.0.0.1:8000/health`.

### Database Schemas & Role Matrix (M5.1)

Alembic migration `0003_m51_persistent_stores` adds 7 tables across 4 schemas (16 total tables):
- `approval`: `approval_requests`, `approval_receipts`, `consumed_receipts`
- `vault`: `vault_secrets` (isolated strictly to `agentshield_vault`)
- `security`: `quarantine_records`, `idempotency_records`
- `audit`: `execution_events` (append-only trigger)

## Container Hardening Audit (`HRD-01`)

Run the automated Compose hardening audit:

```bash
uv run python deployment/audit_compose.py
```

Verifies: `internal: true` on `agent_net`, `mcp_net`, `db_net`, and `sink_net`; no `docker.sock` mount; CPU/memory resource limits on all services; `read_only: true`, `cap_drop: [ALL]`, and `no-new-privileges:true` on all app containers.

### Key Environment Variables

See [.env.example](../.env.example): `POSTGRES_*`, `GATEWAY_DB_*`, `APPROVAL_DB_*`, `VAULT_DB_*`, `READONLY_DB_*`, `MODEL_PROVIDER`, `GEMINI_API_KEY`, `GEMINI_MODEL_ID`.
