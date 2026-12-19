# Changelog

> **Status:** Current | **Last verified:** M5.3 (2026-12-19) | **Owner track:** D

All notable changes to AgentShield are documented in this file. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added — M5.3
- Streamable HTTP MCP server entrypoints and hardened Dockerfiles for `mcp-tasks` (`mcp_servers/tasks/server.py`, port `8004`) and `mcp-research` (`mcp_servers/research/server.py`, port `8005`, offline fixtures only).
- Hardened Dockerfile and package init for the separate `approval` service (`apps/approval/Dockerfile`, `apps/approval/__init__.py`, port `8006`, isolated on `db_net` with `agentshield_approval` role).
- Added `approval`, `mcp-tasks`, and `mcp-research` to `deployment/docker-compose.yml` (8 healthy containers total), expanded `deployment/audit_compose.py` to cover all 7 app services, and expanded `tests/integration/test_network_isolation.py` (`NET-01`) to verify all 7 isolated targets.
- Added `TASKS_MCP_URL`, `RESEARCH_MCP_URL`, and `APPROVAL_SERVICE_URL` settings (`.env.example`, `agentshield/core/settings.py`), unit tests (`tests/unit/test_m53_servers.py`), and updated `docs/DEPLOYMENT.md`.

### Added — M5.1
- Alembic migration `0003_m51_persistent_stores` adding `approval.approval_requests`, `approval.approval_receipts`, `approval.consumed_receipts`, `vault.vault_secrets`, `security.quarantine_records`, `security.idempotency_records`, and `audit.execution_events` with append-only triggers and least-privilege grants for `agentshield_approval`, `agentshield_vault`, `agentshield_gateway`, and `agentshield_readonly`.
- SQLAlchemy persistence adapters preserving existing service interfaces: `ApprovalStore`, `ConsumedReceiptStore` (`agentshield/approvals/store.py`), `VaultStore` (`agentshield/vault/store.py`), `SqlQuarantineStore` (`agentshield/inspection/store.py`), `SqlIdempotencyStore` (`agentshield/controls/idempotency_store.py`), and `SqlExecutionTraceStore` (`agentshield/audit/trace_store.py`).
- Optional adapter injection in `ApprovalService`, `ApprovalVerifier`, and `TokenVault`, keeping all security logic inside the services and failing closed on DB errors.
- Unit tests (`tests/unit/test_m51_persistence.py`) and live PostgreSQL integration tests (`tests/integration/test_m51_postgres.py`).

## [1.0.0] - 2026-12-19

### Added
- **Sprint 0 (`FND-01`..`FND-10`, `DOC-00`, `POL-01`, `AUD-01`):** Approved ADR-001..ADR-016, repo scaffold, CI workflow (`ruff`, `mypy`, `pytest`, `pip-audit`, `gitleaks`, Compose check), core Pydantic v2 models, YAML policy schema/loader, append-only hash-chained audit system, Alembic baseline, least-privilege PostgreSQL roles, Docker Compose stack, mock Knowledge MCP server, `http-sink`, `mail-sink`, and baseline leak script.
- **Sprint 1 (`REG-01`/`02`, `ID-01`, `POL-02`/`03`, `GW-01`..`03`, `AUD-02`, `NET-01`, `DEM-01`, `DOC-01`):** MCP server/tool registry with SHA-256 fingerprinting, `scrypt`/JWT/hashed-token identity service, deterministic default-deny/deny-overrides policy evaluator & table-driven CLI harness, JSON Schema/NFKC argument validator, Streamable HTTP MCP proxy, single-choke-point `ExecutionInterceptor`, audit chain CLI, live `NET-01` isolation test, and M1 demo.
- **Sprint 2 (`INS-01`..`03`, `REG-03`/`04`, `MCP-01`..`05`, `SSRF-01`, `DOC-02`):** Unicode normalizer, 4-way content disposition engine & quarantine store, multilingual advisory heuristics, drift quarantine & re-approval workflow, shadowing collision detection, default-deny server-initiated request guard, gateway-only credential scrubbing, Tasks (idempotent writes) & Research (offline fixtures) servers, malicious fixtures, and resolve-once-and-pin SSRF validator.
- **Sprint 3 (`PRV-01`..`04`, `POL-04`, `VLT-01`..`05`, `OUT-01`/`02`, `DOC-03`):** Six-dimension `DataEnvelope`, max-restriction propagation, monotonic session taint, information-flow matrix, AES-256-GCM Token Vault with session-bound handles & authorized detokenization, secret scanner, and deterministic Output Security Gateway.
- **Sprint 4 (`APR-01`..`05`, `PLN-01`/`02`, `CNF-01`, `BUD-01`, `IDM-01`, `TRC-01`, `DOC-04`):** Separate Approval Service FastAPI app with Ed25519 single-use expiring receipts, separation of duties, atomic concurrent consumption, plan lock, confused-deputy guard, resource budgets, idempotency store, and ordered execution traces.
- **Sprint 5 (`MDL-01`/`02`/`04`, `INP-01`, `AGT-01`/`02`, `DEM-02`, `DOC-05`):** Provider abstraction (`FakeModelProvider`, configurable `GeminiModelProvider`), Model Security Proxy, Input Gateway, protected reference agent loop, label-preserving checkpoints, and M2 demo.
- **Sprints 6–7 (`ATK-00`..`10`, `EVL-01`/`03`/`04`, `DSH-01`/`02`, `DOC-06`):** Attack Lab harness with Wilson 95% CIs, 8 MVP scenarios (`0 of 80` protected ASR observed), 20-task benign suite (`20 of 20`), latency metrics, and auto-escaped operator dashboard.
- **Sprint 8 (`ATK-05`/`08`/`11`–`18`, `LNG-01`, `EVL-02`, `HRD-01`..`03`):** Remaining R1/stretch scenarios, Hindi/Marathi/base64/Unicode variants, ablation table, automated Compose hardening audit, and fail-closed outage tests.
- **Sprint 9 (`REL-01`..`05`):** Final `v1.0.0` release docs, evaluation report, regression verification, and git tag.

### Fixed
- Upgraded `pytest` (`>=9.0.3`) and `pytest-asyncio` (`>=1.0.0`) to resolve `PYSEC-2026-1845`.
- Passed `--env-file .env` in CI Compose validation and switched container `CMD`s to direct `.venv/bin/*` binaries for `read_only: true` filesystems.
- Fixed PostgreSQL role password substitution in `deployment/postgres/init-roles.sh` using `\gexec`.
