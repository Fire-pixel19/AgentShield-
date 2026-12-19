# AgentShield

> **Status:** Current | **Release:** `v1.0.0` (2026-12-19) | **Owner track:** D

AgentShield is an independent runtime enforcement layer between AI agents and their tools and models. **The model may propose an action; AgentShield decides whether it runs.**

## Implemented (`v1.0.0`)

- **Core contracts & logging (`agentshield/core/`):** Pydantic v2 boundary models (`ToolCall`, `Authorization`, `ContentDisposition`, `DecisionRecord`, `AuditEvent`, `ErrorEnvelope`), canonical SHA-256 hashing, secret-redacting JSON logger.
- **Registry & Tool Catalogue (`agentshield/registry/`):** Server-qualified tool IDs, canonical SHA-256 fingerprints, schema drift detection & quarantine with explicit re-approval (`REG-03`), bare-name shadowing collision defense (`REG-04`).
- **Identity (`agentshield/identity/`):** Local users (`scrypt` password hashes, HS256 JWTs), agents (SHA-256 hashed service tokens only), session model, role checks (`ID-01`).
- **Deterministic Policy Engine (`agentshield/policy/`):** Strict YAML v1 schema, default-deny (`BLOCK`/`REJECT`), deny-overrides, pure evaluator (`POL-02`), table-driven CLI harness (`POL-03`).
- **Gateway & Execution Interceptor (`agentshield/gateway/`, `agentshield/interceptors/`):** Argument validation (NFKC, size/depth, JSON Schema Draft 2020-12), Streamable HTTP MCP proxy, gateway-only credential store (`MCP-02`), default-deny server-initiated request guard (`MCP-01`), SSRF validator with resolve-once-and-pin & redirect re-validation (`SSRF-01`), Model Security Proxy (`MDL-04`), Input Gateway (`INP-01`), Output Security Gateway (`OUT-01`/`02`), single choke point `ExecutionInterceptor` (`GW-03`).
- **Response Inspection (`agentshield/inspection/`):** Hidden Unicode/tag/bidi/base64 normalization (`INS-01`), 4-way content disposition engine + quarantine store (`INS-02`), multilingual advisory heuristics (`INS-03`).
- **Provenance & Token Vault (`agentshield/provenance/`, `agentshield/vault/`):** Six-dimension `DataEnvelope`, max-restriction propagation, monotonic session high-water-mark taint, information-flow matrix (`POL-04`), AES-256-GCM Token Vault with session-bound handles, TTL, and authorized detokenization (`VLT-01`..`05`).
- **Approvals & Controls (`agentshield/approvals/`, `agentshield/controls/`, `apps/approval/`):** Separate FastAPI Approval Service, Ed25519 single-use expiring receipts bound to exact operation, separation of duties, atomic concurrency consumption, plan lock (`PLN-01`/`02`), confused-deputy guard (`CNF-01`), resource budgets (`BUD-01`), idempotency (`IDM-01`).
- **Model Providers, Reference Agent & Dashboard (`agentshield/adapters/`, `apps/operations_agent/`, `apps/api/dashboard.py`):** `FakeModelProvider`, configurable `GeminiModelProvider`, protected reference agent loop, provenance-preserving checkpoints, auto-escaped HTML operator dashboard.
- **Audit & Traces (`agentshield/audit/`):** Append-only DB storage with PostgreSQL role grants & triggers, per-session SHA-256 hash chain, CLI verifier (`AUD-02`), ordered execution traces (`TRC-01`).
- **Mock MCP Servers, Sinks & Attack Lab (`mcp_servers/`, `deployment/sinks/`, `attack_lab/`):** Knowledge, Tasks (idempotent writes), Research (offline fixtures), malicious fixtures, `http-sink` and `mail-sink`, baseline exfiltration script, M1 & M2 demos, all 18 attack scenario cards (`A01`–`A18`), multilingual variants (`LNG-01`), Wilson 95% CI evaluation runner, ablation table (`EVL-02`), Compose hardening audit (`deployment/audit_compose.py`).

## Deferred / `[Planned]`

- `[Planned]` Optional Ollama Compose profile (`MDL-03`)
- `[Planned]` Repository and Database MCP servers (`AGT-03`)
- `[Planned]` AI Security Analyst advisory service (`ANL-01`, STRETCH tier)
- `[Planned]` OIDC authentication and external KMS integration

## Quick Start

Linux/macOS:

```bash
cp .env.example .env
make setup
make test
```

Windows PowerShell:

```powershell
Copy-Item .env.example .env
.\scripts\dev.ps1 setup
.\scripts\dev.ps1 test
```

Containerized stack:

```bash
cp .env.example .env
docker compose --env-file .env -f deployment/docker-compose.yml up -d --build
```

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- [docs/SECURITY.md](docs/SECURITY.md)
- [docs/POLICY_GUIDE.md](docs/POLICY_GUIDE.md)
- [docs/API_REFERENCE.md](docs/API_REFERENCE.md)
- [docs/MCP_INTEGRATION.md](docs/MCP_INTEGRATION.md)
- [docs/MODEL_PROVIDER_GUIDE.md](docs/MODEL_PROVIDER_GUIDE.md)
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)
- [docs/TESTING.md](docs/TESTING.md)
- [docs/EVALUATION_REPORT.md](docs/EVALUATION_REPORT.md)
- [docs/versions.md](docs/versions.md)
- [docs/ADR/README.md](docs/ADR/README.md)
