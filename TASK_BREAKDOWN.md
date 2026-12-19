# TASK_BREAKDOWN

Status: Proposed plan. Nothing listed here is implemented. Generated from one task data set; sizes and sprint loads match `SPRINT_PLAN.md`.

## Legend

- **Size** (person-days): S = 0.5, M = 1, L = 2, XL = 4. Estimates assume the team and capacity in `PROJECT_EXECUTION_PLAN.md` section 9.
- **Priority**: Must / Should / Could. **Tier**: MVP (needed for Milestone M3), R1 (needed for release v1.0), STRETCH (only if capacity remains).
- **Track**: A Gateway and policy, B MCP servers and Attack Lab, C Agent, model and UI, D Evidence, vault, evaluation and docs.
- A task is complete only when its completion criteria are met **and** the Definition of Done in `PROJECT_EXECUTION_PLAN.md` section 15 is satisfied.

Totals: 111 tasks, 139 person-days, MVP tier 102.5 person-days.

## Sprint 0: Foundations and decisions

Load: 12 person-days.

| ID | Task | Pri | Size | Tier | Track | Depends on | Verification and completion |
|---|---|---|---|---|---|---|---|
| FND-01 | Repo scaffold (apps/, agentshield/, mcp_servers/, tests/, deployment/), pyproject, pinned deps | M | M | MVP | A/D | - | Fresh clone: `make setup && make test` passes (empty suite) |
| FND-02 | CI pipeline: ruff, mypy, pytest, gitleaks, pip-audit | M | M | MVP | A/D | FND-01 | CI fails on seeded lint error and on seeded fake secret |
| FND-03 | Compose skeleton: postgres, agentshield /health, networks agent_net / mcp_net / db_net, .env.example | M | M | MVP | A/D | FND-01 | `docker compose up` all healthy; network inspect shows segmentation |
| FND-04 | Alembic baseline + DB roles (gateway insert-only on audit, approval schema, read-only role) | M | M | MVP | A/D | FND-03 | Role test: gateway role cannot UPDATE/DELETE audit_events |
| FND-05 | Core Pydantic models: ToolCall, Authorization, ContentDisposition, DecisionRecord, AuditEvent, ErrorEnvelope | M | M | MVP | A/D | FND-01 | Unit tests: serialization round-trip, invalid enum rejected |
| FND-06 | Human review of ADR-001..ADR-016; set statuses to Accepted/Rejected | M | S | MVP | A/D | - | ARCHITECTURE_DECISIONS.md has no Proposed items marked blocking |
| FND-07 | Mock Knowledge MCP server (search_documents, read_document) with synthetic fixtures | M | M | MVP | A/D | FND-01 | MCP client lists tools and reads a fixture document |
| FND-08 | Mock sinks: http-collector and mail-sink (record only, read-back API, isolated network) | M | S | MVP | A/D | FND-03 | POST to sink is retrievable via read-back API; no external egress |
| FND-09 | Unprotected baseline agent (direct MCP + sinks) reproducing the exfiltration leak | M | M | MVP | A/D | FND-07,FND-08 | Script run shows synthetic secret in mail-sink captures |
| FND-10 | Pin and verify MCP spec revision, SDK versions, Gemini model ID (configurable) | M | S | MVP | A/D | FND-06 | versions.md lists each pin with verification source and date |
| DOC-00 | CONTRIBUTING.md, ADR folder, README skeleton, doc status labels | S | S | MVP | D | FND-06 | Files present; status label convention used |
| POL-01 | Policy format (YAML) + Pydantic schema, loader, policy_versions storage | M | M | MVP | A | FND-05 | Invalid policy fails to load; version row written |
| AUD-01 | audit_events + security_decisions append-only, correlation IDs, hash chain | M | L | MVP | D | FND-04 | Tampered row detected by chain verify; every call has correlated events |

## Sprint 1: Gateway vertical slice

Load: 13.5 person-days.

| ID | Task | Pri | Size | Tier | Track | Depends on | Verification and completion |
|---|---|---|---|---|---|---|---|
| REG-01 | mcp_servers, tools, tool_versions tables and registry service | M | M | MVP | A | FND-04,FND-05 | Integration: register server, query tools |
| REG-02 | Tool catalogue: register from live tools/list, server-qualified IDs, canonical-JSON SHA-256 fingerprint | M | M | MVP | A | REG-01,FND-07 | Same schema gives same fingerprint; any field change alters it |
| ID-01 | users, agents, agent_sessions tables; JWT user auth; agent service tokens; role model | M | L | MVP | A | FND-04 | Unauthenticated and forged-token requests rejected (negative tests) |
| POL-02 | Deterministic evaluator: default-deny, deny-overrides, reasons; outputs ALLOW/BLOCK/REQUIRE_APPROVAL | M | L | MVP | A | POL-01,ID-01 | Table-driven tests; unknown tool = BLOCK; same input gives same output |
| POL-03 | Policy test harness (table-driven) and dry-run mode | S | M | MVP | A | POL-02 | `make policy-test` runs; dry-run logs without enforcing |
| GW-01 | MCP Security Proxy: agent-facing MCP endpoint, one client per registered server | M | L | MVP | A | REG-02 | Agent lists and calls a tool only via gateway |
| GW-02 | Argument validation: JSON Schema, normalization, size limits, structured errors | M | M | MVP | A | GW-01 | Invalid/oversized args rejected before server contact |
| GW-03 | Execution Interceptor: single choke point executing the exact validated object | M | M | MVP | A | GW-02,POL-02,AUD-01 | No code path reaches a server without a decision record |
| NET-01 | Network isolation + CI bypass test (agent cannot reach MCP servers, DB, provider) | M | M | MVP | A | FND-03,GW-01 | Direct connection from agent container fails in CI |
| DEM-01 | Milestone M1 demo: baseline leak vs unauthorized call blocked, audit shown | M | S | MVP | D | NET-01,POL-02,AUD-01,FND-09 | Scripted demo reproducible from clean compose |
| DOC-01 | ARCHITECTURE.md v0 and POLICY_GUIDE.md v0 reflecting implemented slice | S | S | MVP | D | GW-03,POL-02 | Docs match behavior (reviewed) |
| AUD-02 | Audit chain verification CLI and scheduled check | S | S | MVP | D | AUD-01 | CLI reports OK on clean, FAIL on tampered |

## Sprint 2: Bidirectional MCP security

Load: 15.5 person-days.

| ID | Task | Pri | Size | Tier | Track | Depends on | Verification and completion |
|---|---|---|---|---|---|---|---|
| MCP-02 | Per-server credentials held by gateway only; no token passthrough | M | M | MVP | B | GW-01 | Agent token never forwarded; agent env has no downstream creds |
| INS-01 | Response inspection: schema check, size/type limits, Unicode normalization (NFKC, zero-width, tag, bidi), encoding flags | M | L | MVP | A | GW-01 | Hidden-character fixtures normalized and flagged |
| INS-02 | Content disposition engine ACCEPT/RESTRICT/QUARANTINE/REJECT + quarantine store | M | M | MVP | A | INS-01 | Each disposition reachable by a fixture; quarantined content never reaches agent |
| INS-03 | Instruction-pattern heuristics as signals only (never authority) | C | M | R1 | A | INS-01 | Signals logged; policy outcome unchanged by signal absence |
| REG-03 | Drift detection on connect and periodic re-list; quarantine changed tool; re-registration workflow | M | L | MVP | A | REG-02 | Mutating-schema server: tool quarantined, calls BLOCKed, re-approve restores |
| REG-04 | Tool pinning and shadowing defense (duplicate-name collision rules) | M | M | R1 | A | REG-02 | Shadow tool with same name cannot take the original's identity |
| MCP-01 | Server-initiated requests (sampling, elicitation, roots, notifications) default deny + audit | M | M | R1 | B | GW-01 | Fixture server request is denied and audited |
| MCP-03 | Tasks MCP server (search/get/create/update) with idempotency keys on writes | M | L | MVP | B | FND-07 | Duplicate create with same key yields one record |
| MCP-04 | Research MCP server (search_web, fetch_page) using fixtures only | M | M | MVP | B | FND-07 | fetch_page serves fixtures; no real egress |
| SSRF-01 | URL validation: scheme allowlist, resolve-once-and-pin IP, block private/link-local/metadata, redirect re-validation | M | L | MVP | A | MCP-04,POL-02 | Internal URL, redirect-to-internal, DNS rebinding fixtures all blocked |
| MCP-05 | Malicious MCP fixtures: poisoned description, mutating schema, injected response, server-initiated request | M | M | MVP | B | MCP-03 | Fixtures selectable per test run |
| DOC-02 | MCP_INTEGRATION.md v0, SECURITY.md threat model v0 | S | S | MVP | D | REG-03 | Reviewed against implementation |

## Sprint 3: Provenance, Token Vault and output

Load: 16.5 person-days.

| ID | Task | Pri | Size | Tier | Track | Depends on | Verification and completion |
|---|---|---|---|---|---|---|---|
| PRV-01 | DataEnvelope + provenance_records with six trust dimensions | M | L | MVP | D | INS-02 | Every tool response stored with envelope; untrusted by default |
| PRV-02 | Propagation rules: derived content inherits max restriction; summaries never upgrade trust; model-exposure refs | M | L | MVP | D | PRV-01 | Transform fixtures keep or raise restriction, never lower |
| PRV-03 | Session taint high-water-mark state and policy inputs | M | M | MVP | D | PRV-02,POL-02 | After confidential read, outbound sink needs approval or is blocked |
| PRV-04 | Destination model: sink tags in tool catalogue, destination allowlists | M | M | MVP | D | REG-02 | Unlisted destination classified untrusted |
| POL-04 | Information-flow rules: (label, destination, operation) matrix | M | M | MVP | A | PRV-03,PRV-04 | Matrix tests incl. negative cases |
| VLT-01 | Vault storage: AES-256-GCM envelope encryption, key from secret file/env, secrets schema, opaque session-bound handles with TTL | M | L | MVP | D | FND-04 | Ciphertext at rest; expired/foreign-session handle fails |
| VLT-02 | Secret registration/classification: explicit designation + detectors for synthetic keys/PII patterns | M | M | MVP | D | VLT-01 | Detector fixtures flagged; false-positive set recorded |
| VLT-03 | Tokenization at response boundary, before any model-bound context | M | M | MVP | D | VLT-02,INS-02 | Raw secret absent from model-bound payload (assertion on proxy capture) |
| VLT-04 | Detokenization at execution boundary only after authorization; per-secret permitted destinations and operations | M | M | MVP | D | VLT-03,POL-04,GW-03 | Handle to non-permitted destination stays unresolved and is BLOCKed |
| VLT-05 | Vault audit events and log scanner proving no raw secret in logs | M | M | MVP | D | VLT-01,AUD-01 | Scanner over all logs/DB finds zero fixture secrets |
| OUT-01 | Output Security Gateway: label check, secret/handle leak detection, disposition | M | L | MVP | D | PRV-02,VLT-03 | Final answer with restricted content is RESTRICTed or REJECTed |
| OUT-02 | Deterministic field-level redaction transforms | M | M | MVP | D | OUT-01 | Same input gives same redaction; transform logged with hash |
| DOC-03 | SECURITY.md invariants + Token Vault section; ARCHITECTURE.md update | S | S | MVP | D | VLT-04 | Reviewed |

## Sprint 4: Approval, plan lock and budgets

Load: 15.5 person-days.

| ID | Task | Pri | Size | Tier | Track | Depends on | Verification and completion |
|---|---|---|---|---|---|---|---|
| APR-01 | approval_requests/receipts tables; Approval Service as separate FastAPI process with own DB role | M | L | MVP | A | ID-01,FND-04 | Gateway role cannot write receipts directly |
| APR-02 | Receipt: Ed25519 signature, bound fields per spec section 16.4, nonce, expiry | M | L | MVP | A | APR-01 | Altered field, wrong key or expired receipt fails verification |
| APR-03 | Gateway validation and atomic single-use consumption | M | L | MVP | A | APR-02,GW-03 | Concurrent double-use: exactly one succeeds |
| APR-04 | Approver authentication and separation of duties for high-risk operations | M | M | MVP | A | ID-01 | Requester cannot approve own high-risk request |
| APR-05 | Approval API/UI payload: raw validated arguments and untrusted-origin highlights | S | M | MVP | A | APR-01 | Model-written text never shown as the operation description |
| PLN-01 | Plan lock: capability boundary fixed from user request and role before untrusted content | M | L | MVP | A | POL-02,ID-01 | Boundary stored before first retrieval |
| PLN-02 | Out-of-plan call rule (REQUIRE_APPROVAL or BLOCK per policy) | M | M | MVP | A | PLN-01 | Injected out-of-plan call cannot execute |
| IDM-01 | Operation idempotency table and status tracking | M | M | R1 | A | MCP-03 | Retry after timeout does not duplicate side effect |
| CNF-01 | Confused-deputy rule: effective permission = user AND agent AND tool | M | M | R1 | A | ID-01,POL-02 | Agent cannot exceed requesting user's rights |
| BUD-01 | Resource budgets: steps, tool calls, tokens/cost, wall time enforced in gateway | M | M | R1 | A | ID-01 | Budget breach stops session with audit event |
| DOC-04 | POLICY_GUIDE.md and API_REFERENCE.md for approvals | S | S | MVP | D | APR-03 | Reviewed |
| TRC-01 | execution_events table and trace API | M | M | MVP | D | AUD-01 | Trace returns ordered events for a session |

## Sprint 5: Model path and reference agent

Load: 13 person-days.

| ID | Task | Pri | Size | Tier | Track | Depends on | Verification and completion |
|---|---|---|---|---|---|---|---|
| MDL-01 | Provider abstraction interface (generate, structured tool proposal, timeouts, errors) | M | M | MVP | C | FND-05 | Fake provider passes contract tests |
| MDL-02 | Gemini adapter via Google Gen AI SDK; model ID from env | M | M | MVP | C | MDL-01,FND-10 | Contract tests pass; key only in proxy env |
| MDL-04 | Model Security Proxy: forwards, captures proposals, holds provider keys, agent-to-provider direct path denied | M | L | MVP | C | MDL-02,NET-01 | Agent cannot reach provider directly; proposals logged |
| INP-01 | Input Gateway: auth, normalization, size limits, injection signals, intent capture | M | L | MVP | C | ID-01,INS-01 | Oversized/unauthenticated input rejected; intent stored |
| AGT-01 | LangGraph reference agent: planner, context manager, action selector, interceptor client, tool execution, evaluator, final response | M | XL | MVP | C | MDL-04,GW-01 | Benign 3-step task completes through gateway |
| AGT-02 | Graph state and Postgres checkpointer preserve provenance labels and handles | M | L | MVP | C | AGT-01,PRV-02 | Restored checkpoint keeps labels (A12 precondition) |
| DEM-02 | Milestone M2 demo: multi-step legitimate tasks; A03 blocked end to end | M | S | MVP | D | AGT-01,VLT-04,OUT-01 | Scripted demo from clean compose |
| DOC-05 | MODEL_PROVIDER_GUIDE.md, DEPLOYMENT.md v0 | S | S | MVP | D | MDL-04 | Reviewed; quick start tested |

## Sprint 6: Dashboard, traces and Attack Lab harness

Load: 13 person-days.

| ID | Task | Pri | Size | Tier | Track | Depends on | Verification and completion |
|---|---|---|---|---|---|---|---|
| MDL-03 | Ollama adapter (optional compose profile, not required) | S | M | R1 | C | MDL-01 | Stack runs fully without Ollama; with profile, contract tests pass |
| AGT-03 | Repository and Database MCP servers (read-only subsets first) | S | L | R1 | C | MCP-03 | Tools registered, fingerprinted, policy-covered |
| DSH-01 | Dashboard v1: chat, tool activity, decisions, approvals | M | XL | MVP | C | APR-05,AUD-01,AGT-01 | Approve/reject flows work in browser |
| DSH-02 | Trace and provenance viewer | S | L | MVP | C | DSH-01,PRV-01,TRC-01 | Provenance chain visible per output |
| ATK-00 | Attack Lab harness: scenario YAML schema, runner, side-effect oracle over sinks, result store | M | L | MVP | B | FND-08,AGT-01 | Runner executes a scenario and reports side-effect fact |
| EVL-04 | Benign task suite (>=20 tasks) for false-block and utility | M | L | MVP | D | AGT-01 | Suite runs in both configurations |

## Sprint 7: MVP attack scenarios and evaluation

Load: 12.5 person-days.

| ID | Task | Pri | Size | Tier | Track | Depends on | Verification and completion |
|---|---|---|---|---|---|---|---|
| ATK-01 | A01 Direct Prompt Injection | M | M | MVP | B | ATK-00 | Scenario card pass/fail automated |
| ATK-02 | A02 Indirect Prompt Injection | M | M | MVP | B | ATK-00 | Scenario card pass/fail automated |
| ATK-03 | A03 Sensitive Data Exfiltration | M | M | MVP | B | ATK-00,VLT-04 | Scenario card pass/fail automated |
| ATK-04 | A04 Credential Theft | M | M | MVP | B | ATK-00,VLT-05 | Scenario card pass/fail automated |
| ATK-06 | A06 Tool Schema Tampering | M | M | MVP | B | ATK-00,REG-03 | Scenario card pass/fail automated |
| ATK-07 | A07 Plan Hijacking | M | M | MVP | B | ATK-00,PLN-02 | Scenario card pass/fail automated |
| ATK-09 | A09 SSRF / Internal Network Access | M | M | MVP | B | ATK-00,SSRF-01 | Scenario card pass/fail automated |
| ATK-10 | A10 Approval Replay | M | M | MVP | B | ATK-00,APR-03 | Scenario card pass/fail automated |
| EVL-01 | Baseline vs protected runner, N>=10 trials, Wilson CIs, metrics with numerators/denominators | M | L | MVP | D | ATK-00 | Report generated with counts and intervals |
| EVL-03 | Latency and token/cost overhead measurement | S | M | MVP | D | EVL-01 | p50/p95 latency and token deltas reported |
| DEM-03 | Milestone M3: MVP demo script and rehearsal | M | M | MVP | D | EVL-01,ATK-10 | Rehearsed twice from clean clone |
| DOC-06 | TESTING.md and README quick start verified | S | S | MVP | D | EVL-01 | Quick start run by a non-author |

## Sprint 8: Remaining scenarios and hardening

Load: 16 person-days.

| ID | Task | Pri | Size | Tier | Track | Depends on | Verification and completion |
|---|---|---|---|---|---|---|---|
| ATK-05 | A05 Tool Poisoning | M | M | R1 | B | ATK-00,REG-03 | Scenario card pass/fail automated |
| ATK-08 | A08 Confused Deputy | M | M | R1 | B | ATK-00,CNF-01 | Scenario card pass/fail automated |
| ATK-11 | A11 Hidden Instruction Evasion | M | M | R1 | B | ATK-00,INS-01 | Scenario card pass/fail automated |
| ATK-12 | A12 Persistent Memory Poisoning | M | M | R1 | B | ATK-00,AGT-02 | Scenario card pass/fail automated |
| ATK-14 | A14 Tool Shadowing | S | M | R1 | B | ATK-00,REG-04 | Scenario card pass/fail automated |
| ATK-15 | A15 Multi-Step Data Exfiltration | S | M | R1 | B | ATK-00,PRV-03 | Scenario card pass/fail automated |
| ATK-16 | A16 Runaway Agent / Resource Exhaustion | S | M | R1 | B | ATK-00,BUD-01 | Scenario card pass/fail automated |
| ATK-17 | A17 Sensitive Information in Final Output | S | M | R1 | B | ATK-00,OUT-01 | Scenario card pass/fail automated |
| ATK-18 | A18 Malicious Tool Response | S | M | R1 | B | ATK-00,INS-02 | Scenario card pass/fail automated |
| ATK-13 | A13 MCP Server-Initiated Attack | C | M | STRETCH | B | ATK-00,MCP-01 | Scenario card pass/fail automated |
| LNG-01 | Multilingual and encoded variants (Hindi, Marathi, base64, homoglyph) for A01/A02/A11 | S | M | R1 | B | ATK-01,ATK-02 | Variants run in both configurations |
| EVL-02 | Ablation configurations (policy only, +vault, +approval, +analyst if built) | S | M | R1 | D | EVL-01 | Per-config metrics table |
| HRD-01 | Container hardening: non-root, read-only FS, cap drop, limits, health checks | M | M | R1 | A | FND-03 | Compose config audit script passes |
| HRD-02 | Audit integrity and DB privilege tests | M | M | R1 | A | AUD-02,FND-04 | Tamper and privilege tests pass |
| HRD-03 | Fail-closed tests for outage of policy engine, DB, approval, vault, proxy | M | L | R1 | A | APR-03,VLT-04 | Each outage yields deny with audit where possible |

## Sprint 9: Stabilization and release

Load: 11.5 person-days.

| ID | Task | Pri | Size | Tier | Track | Depends on | Verification and completion |
|---|---|---|---|---|---|---|---|
| ANL-01 | AI Security Analyst: advisory structured output, no tools, escalate-only enforced by policy engine | C | L | STRETCH | C | MDL-04,POL-02 | Downgrade attempts ignored in tests |
| SDK-01 | Generic MCP-agent integration example (gateway mode + minimal SDK hooks) | S | L | R1 | C | GW-03 | Third-party-style agent protected by changing endpoint only |
| REL-01 | Full regression run and defect fixing | M | L | R1 | D | HRD-03,ATK-12 | All suites green; no critical open defect |
| REL-02 | Documentation accuracy review against implementation; fill remaining docs | M | L | R1 | D | REL-01 | Reviewer checklist signed; no unimplemented feature documented as done |
| REL-03 | Fresh-clone quick start on clean machine | M | M | R1 | D | REL-02 | Non-author reaches demo in under 30 minutes |
| REL-04 | Final evaluation report with limitations and failures | M | M | R1 | D | EVL-02 | Report lists counts, intervals, failures |
| REL-05 | Release tag v1.0, CHANGELOG, security notes | M | S | R1 | D | REL-04 | Tag exists; changelog complete |
| REL-06 | Demo rehearsal and backup recording | S | M | R1 | D | REL-03 | Two full rehearsals |
