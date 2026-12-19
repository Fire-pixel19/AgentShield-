# Changelog

> **Status:** Draft | **Last verified:** Sprint 0 | **Owner track:** D

All notable changes to AgentShield are documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- Sprint 0 foundations (`FND-01`..`FND-10`, `DOC-00`, `POL-01`, `AUD-01`):
  - Approved ADR-001 through ADR-016 (Option A) and recorded in `docs/ADR/`.
  - Repository scaffold, `pyproject.toml`, `Makefile`, `scripts/dev.ps1`, and CI workflow (`.github/workflows/ci.yml`).
  - Core Pydantic v2 models (`ToolCall`, `Authorization`, `ContentDisposition`, `DecisionRecord`, `AuditEvent`, `ErrorEnvelope`) and structured JSON logging.
  - YAML policy schema, loader, SHA-256 content versioning, and PostgreSQL repository (`agentshield.policy`).
  - Append-only, per-session hash-chained audit records and verifier (`agentshield.audit`).
  - FastAPI health app (`apps/api`), Alembic baseline migration, and PostgreSQL role setup SQL (`deployment/postgres/init-roles.sql`).
  - Docker Compose skeleton with segmented networks (`agent_net`, `mcp_net`, `db_net`, `sink_net`) and `.env.example`.
  - Mock Knowledge MCP server (`mcp_servers/knowledge`), mock `http-sink` and `mail-sink` (`deployment/sinks/`), and unprotected baseline exfiltration script (`attack_lab/baseline_agent.py`).
  - Initial `README.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `docs/versions.md`, and `docs/ADR/`.
