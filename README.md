# AgentShield

> **Status:** Draft | **Last verified:** Sprint 0 (initial scaffold) | **Owner track:** D

AgentShield is an independent runtime enforcement layer between AI agents and their tools and models. **The model may propose an action; AgentShield decides whether it runs.**

## Implemented in Sprint 0

- Repository scaffold (`agentshield/`, `apps/`, `mcp_servers/`, `migrations/`, `policies/`, `deployment/`, `tests/`, `docs/`).
- Core Pydantic v2 boundary models (`ToolCall`, `Authorization`, `ContentDisposition`, `DecisionRecord`, `AuditEvent`, `ErrorEnvelope`).
- Structured JSON logging helper (`agentshield.core.logging`).
- YAML policy format, Pydantic schema validation, SHA-256 versioning, loader, and optional PostgreSQL `policy_versions` repository (`agentshield.policy`).
- Append-only, per-session hash-chained audit records (`audit_events`, `security_decisions`) and chain verifier (`agentshield.audit`).
- FastAPI health service (`apps/api`) returning structured errors and correlation IDs.
- Alembic baseline migration and PostgreSQL role initialization SQL (`migrations/`, `deployment/postgres/init-roles.sql`).
- Docker Compose skeleton with segmented networks (`agent_net`, `mcp_net`, `db_net`, `sink_net`) and `.env.example`.
- Mock Knowledge MCP server (`mcp_servers/knowledge`) serving synthetic fixtures over Streamable HTTP.
- Mock `http-sink` and `mail-sink` (`deployment/sinks/`) with record-only capture and read-back APIs.
- Unprotected baseline agent script (`attack_lab/baseline_agent.py`) demonstrating synthetic secret exfiltration to `mail-sink`.
- CI workflow (`.github/workflows/ci.yml`) running `ruff`, `mypy`, `pytest`, `gitleaks`, and `pip-audit`.

## Planned Features

- `[Planned]` MCP Server Registry & Tool Catalogue with schema fingerprinting (`REG-01`, `REG-02`, `REG-03`, `REG-04`)
- `[Planned]` Identity, JWT user auth, and agent service tokens (`ID-01`)
- `[Planned]` Deterministic policy evaluator & policy test harness (`POL-02`, `POL-03`, `POL-04`)
- `[Planned]` MCP Security Proxy, argument validation, Execution Interceptor (`GW-01`, `GW-02`, `GW-03`)
- `[Planned]` Response inspection, content disposition engine, SSRF validator (`INS-01`, `INS-02`, `SSRF-01`)
- `[Planned]` Provenance `DataEnvelope`, high-water-mark taint, Token Vault, Output Gateway (`PRV-*`, `VLT-*`, `OUT-*`)
- `[Planned]` Separate Approval Service with Ed25519 single-use receipts, plan lock, budgets (`APR-*`, `PLN-*`, `BUD-*`)
- `[Planned]` Model Security Proxy, Gemini adapter, optional Ollama profile, LangGraph reference agent (`MDL-*`, `AGT-*`)
- `[Planned]` Web Dashboard (Jinja2 + HTMX) and Attack Lab harness (`DSH-*`, `ATK-*`, `EVL-*`)

## Prerequisites

- Python `3.12+`
- [`uv`](https://docs.astral.sh/uv/) (recommended for fast, reproducible environments)
- Docker & Docker Compose v2+ (for containerized stack, PostgreSQL, and isolated network tests)

## Quick Start (Local Dev)

On Linux/macOS:

```bash
cp .env.example .env
make setup
make test
```

On Windows PowerShell:

```powershell
Copy-Item .env.example .env
.\scripts\dev.ps1 setup
.\scripts\dev.ps1 test
```

## Containerized Skeleton

```bash
cp .env.example .env
docker compose -f deployment/docker-compose.yml up -d
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for workflow conventions and [docs/ADR/README.md](docs/ADR/README.md) for approved architecture decisions.
