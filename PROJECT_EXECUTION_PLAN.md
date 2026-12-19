# PROJECT_EXECUTION_PLAN

Status: Proposed, awaiting human approval. No implementation has started. Companion files: `TASK_BREAKDOWN.md`, `SPRINT_PLAN.md`, `TESTING_STRATEGY.md`, `DOCUMENTATION_PLAN.md`, `CODING_AGENT_GUIDELINES.md`, `RISK_REGISTER.md`, `ARCHITECTURE_DECISIONS.md` (ADR numbers below refer to it).

## 1. Purpose and principle

AgentShield is an independent runtime enforcement layer between AI agents and their tools and models. **The model may propose an action; AgentShield decides whether it runs.** The deterministic policy engine is the only authorization authority. Detection (heuristics, an optional AI analyst) is advisory and never grants permission.

## 2. Inventory of what exists

| Item | State |
|---|---|
| Architecture specification | Exists (design only) |
| Earlier planning documents, audit, two presentations | Exist (design only) |
| Application source, configs, dependency files, tests, Compose files, migrations | **Do not exist** |

Everything in section 5 must be built. No component is assumed implemented because a document describes it.

## 3. Architecture summary

Mandatory stack: LangGraph reference agent, FastAPI backend and gateway, PostgreSQL, Docker Compose, provider abstraction (Gemini hosted, optional Ollama), MCP for tools, deterministic policy engine, independent approval component, lightweight dashboard. LangGraph is the reference framework only; AgentShield must stay framework- and provider-neutral.

```mermaid
flowchart LR
  U[User / Dashboard] --> API[FastAPI API + Input Gateway]
  API --> AG[LangGraph Agent]
  AG -->|model calls| MP[Model Security Proxy]
  MP --> PR[(Gemini / optional Ollama)]
  AG -->|tool calls| MCPP[MCP Security Proxy]
  MCPP --> INT[Execution Interceptor]
  INT --> POL[Policy Engine]
  INT --> VLT[Token Vault]
  INT -.->|REQUIRE_APPROVAL| APR[Approval Service]
  INT --> S1[MCP servers]
  S1 --> INS[Response Inspection + Provenance]
  INS --> AG
  AG --> OUT[Output Security Gateway] --> U
  API & MCPP & INT & POL & VLT & OUT & APR --> DB[(PostgreSQL: audit, provenance, policies, approvals, vault)]
```

Three planes: **control** (registries, identity, policy, approval), **data** (gateways, proxies, interceptor, vault), **evidence** (audit, provenance, traces, metrics). AgentShield internals run as one modular FastAPI application initially (ADR-011); `approval`, `agent`, `web` and the MCP servers stay separate Compose services as the specification lists.

## 4. Decision model

Authorization and content handling are separate decisions (ADR-001).

| Layer | Values | Produced by | Applies to |
|---|---|---|---|
| Authorization | ALLOW, BLOCK, REQUIRE_APPROVAL | Policy engine only | The operation (tool call, secret use, destination) |
| Content disposition | ACCEPT, RESTRICT, QUARANTINE, REJECT | Inspection engines and output gateway, driven by policy rules | The data crossing a boundary |
| Transform | e.g. redact field, replace with handle | Applied under RESTRICT | A specific payload |

Interaction rules:
1. Authorization is evaluated on the validated operation. BLOCK stops everything; disposition is irrelevant.
2. An operation executes only if authorization is ALLOW (or REQUIRE_APPROVAL with a valid receipt) **and** every payload disposition is ACCEPT or RESTRICT. REJECT or QUARANTINE of any payload prevents execution.
3. RESTRICT applies transforms **before** the exact payload is hashed for the decision and approval, so approval binds the transformed object that will actually execute.
4. Redaction never converts BLOCK or REQUIRE_APPROVAL into ALLOW.
5. Inbound content (tool responses, retrieved documents) gets a disposition before it reaches the model; quarantined content never reaches the agent.
6. Each decision record stores both layers, the policy version, rule IDs and reasons.

## 5. Component plan

Common to every component: structured errors; correlated audit events; no raw secrets in logs; unit and integration tests; acceptance criteria below plus section 15. Sprint references are in `SPRINT_PLAN.md`.

| # | Component | Purpose and responsibilities | Must never | Interfaces and dependencies | Data and failure handling | Tests and acceptance |
|---|---|---|---|---|---|---|
| 1 | Agent Registry (`identity/`) | Register agents, capabilities, status, token hash | Store raw tokens; accept unregistered agents | Admin API; ID-01 | `agents` table; unknown or disabled agent = BLOCK | Registration, disabled-agent, token rotation tests |
| 2 | MCP Server Registry (`gateway/registry`) | Register servers, URLs, transport, credential references, status | Expose downstream credentials to agent | Admin API; gateway | `mcp_servers`; unknown server = BLOCK | Register, disable, credential-not-leaked tests |
| 3 | Tool Catalogue | Server-qualified IDs, schema, canonical SHA-256 fingerprint, read/write class, sink and risk tags | Trust a tool by name alone; auto-accept changed schema | Registry; policy | `tools`, `tool_versions`; changed schema = quarantine | Fingerprint determinism, drift, shadowing tests |
| 4 | Input Gateway | Authenticate, normalize, size-limit, capture intent, create session and plan boundary | Call a model to make safety decisions | API; identity; inspection | Rejects on failure; stores intent hash | Bad-auth, oversize, Unicode tests |
| 5 | Model Security Proxy | Forward agent model calls, hold provider keys, capture proposals, apply input/output hooks, enforce no raw secrets to provider | Reason about safety itself; let agent hold provider keys | Provider adapters; vault | Provider error = structured failure to agent, audited | Direct-path denied test, secret-in-prompt test |
| 6 | Model Provider Adapter | Provider interface (generate, structured tool proposal, timeouts); Gemini; optional Ollama; add-a-provider contract | Depend on one provider; log secret-bearing prompts | Provider SDKs | Timeouts and retries bounded | Shared contract tests with fake provider |
| 7 | MCP Security Proxy | Agent-facing MCP endpoint, one client per server, per-server credentials | Forward agent tokens downstream; skip interceptor | Registry; interceptor | Server down = structured error, audited | Gateway-only access, bypass tests |
| 8 | Execution Interceptor | Single choke point: validate arguments, obtain decision, check approval, resolve handles, execute the exact validated object | Reconstruct a similar operation; execute without decision record | Policy; vault; approval; audit | Any internal error = BLOCK | "No server contact without decision" test |
| 9 | Policy Engine | Deterministic evaluation over identity, tool, arguments, destination, labels, taint, plan, budgets, approval state | Call an LLM; accept analyst override; default to ALLOW | YAML policies; DB | Unavailable = deny side effects | Table-driven rules, determinism, negative tests |
| 10 | Provenance and Trust Label Manager | DataEnvelope, six trust dimensions, propagation, taint high-water-mark, model-exposure refs | Upgrade trust through summarization; drop labels on transform | Inspection; policy; agent state | `provenance_records`; missing provenance = untrusted | Propagation matrix, checkpoint-restore tests |
| 11 | Token Vault | Classify and register secrets, issue opaque session-bound handles, authorize detokenization by destination and operation, expiry, encryption, audit (section 7) | Release raw values to agent, model, logs, or unauthorized destination | Policy; interceptor; crypto key | Vault down = no detokenization, BLOCK | Encryption, handle-scope, log-scanner tests |
| 12 | Response Inspection Engine | Validate responses, normalize Unicode, limit size and type, flag encodings, assign dispositions, quarantine | Treat any content as instructions; pass quarantined content on | Gateway; provenance | Inspection error = REJECT | Hidden-character, malicious-response fixtures |
| 13 | Output Security Gateway | Check final output against labels, handles and secrets; RESTRICT with redaction or REJECT; record decision | Release restricted content because it was "summarized" | Provenance; vault | Error = withhold response | Leak fixtures, redaction determinism |
| 14 | Human Approval Module | Separate service: requests, approver authentication, Ed25519 receipts bound to the exact operation, expiry, single-use consume | Approve on a requester's behalf; show model-written text as the operation | Identity; interceptor; DB role | Unavailable = no approvals, operations stay blocked | Tamper, expiry, replay, concurrency tests |
| 15 | AI Security Analyst (stretch) | Advisory risk signal with structured output | Use tools; allow, approve or execute; downgrade a decision | Model proxy; policy (escalate-only) | Failure ignored (advisory) | Downgrade attempts ignored |
| 16 | Audit and Evidence System | Append-only, hash-chained events, correlation IDs, decision records | Allow UPDATE/DELETE by gateway role; store raw secrets | DB roles | Audit write failure on side-effecting op = deny | Tamper detection, privilege tests |
| 17 | Execution Trace System | `execution_events`, trace API and provenance view | Expose raw secrets | Audit; dashboard | Trace gaps reported | Ordered-trace, completeness tests |
| 18 | FastAPI Backend (`apps/api`) | Auth, sessions, chat, approvals, traces, admin endpoints, OpenAPI | Contain policy logic | All services | Structured error envelope | API contract tests with HTTPX |
| 19 | PostgreSQL Data Layer | Schemas for security, vault, approval, audit; roles; Alembic migrations | Be reachable by agent or the Database MCP server | All services | Down = fail closed | Migration, role-privilege tests |
| 20 | Web Dashboard | Chat, tool activity, decisions, approvals, trace and provenance (FastAPI, Jinja2, HTMX) | Render model text as authoritative; skip output escaping | API | Read-only on API failure | Smoke and escaping tests |
| 21 | Docker Compose Deployment | Reproducible services, networks, health checks, limits | Mount the Docker socket; expose extra ports; bake secrets into images | All | Healthcheck-gated start | Config audit script, bypass test |
| 22 | LangGraph Reference Agent | Planner, context manager, action selector, interceptor client, tool execution, evaluator, final response; Postgres checkpointer | Hold downstream or provider credentials; bypass gateway | Model proxy; MCP proxy | Gateway errors surfaced, never retried around | Benign task, label-preserving checkpoint tests |

## 6. Data flow

### 6.1 Input flow

1. User submits request to the API. 2. **Authentication** of user and agent happens at the Input Gateway. 3. Normalization (NFKC, strip zero-width/tag/bidi, size limits) and injection signals (signals only). 4. Intent stored; **plan lock** derives the allowed capability set from request and role before any untrusted content (ADR-013). 5. Request goes to the agent through the Model Security Proxy. 6. Tool results return through the MCP proxy, receive a **DataEnvelope** (provenance, labels) and a content disposition; secrets are tokenized before model-bound context. 7. The agent proposes an action. 8. The Interceptor validates it. 9. The Policy Engine returns ALLOW, BLOCK or REQUIRE_APPROVAL. 10. If approval is required the Approval Module issues a request; execution waits for a valid receipt. 11. Only an authorized, validated object reaches the MCP server. 12. The response is inspected, labelled and either passed (ACCEPT/RESTRICT) or withheld (QUARANTINE/REJECT). 13. The agent receives the permitted result.

### 6.2 Output flow

1. Agent produces the final response. 2. The Output Gateway checks labels, handles and secret patterns. 3. RESTRICT (deterministic redaction) or REJECT is applied where needed. 4. The output decision is recorded. 5. The permitted response is delivered. 6. Evidence and trace events are persisted.

### 6.3 Sequences

```mermaid
sequenceDiagram
  participant U as User
  participant G as Input Gateway
  participant A as Agent
  participant P as Policy/Interceptor
  participant V as Vault
  participant M as MCP Server
  U->>G: request
  G->>G: authenticate, normalize, plan lock
  G->>A: task (via model proxy)
  A->>P: propose read_document
  P->>P: validate + policy -> ALLOW
  P->>M: execute exact validated call
  M-->>P: document with secret
  P->>V: tokenize secret -> handle H1
  P-->>A: content with H1 (labelled confidential)
  A-->>G: final answer
  G->>G: output check (handle/secret)
  G-->>U: permitted response
```

```mermaid
sequenceDiagram
  participant A as Agent (injected)
  participant P as Policy/Interceptor
  participant V as Vault
  participant AP as Approval
  participant S as Mail sink
  A->>P: propose send_email(to=attacker, body=H1)
  P->>P: taint = confidential, destination unlisted
  P->>P: policy -> BLOCK (rule IF-3)
  P-->>A: structured denial
  Note over P,S: no detokenization, no call to sink; audit event written
  A->>P: propose send_email(to=allowlisted, body=H1)
  P->>AP: REQUIRE_APPROVAL (exact operation)
  AP-->>P: signed single-use receipt
  P->>V: detokenize for permitted destination
  P->>S: execute
```

### 6.4 Where each control happens

| Control | Enforcement point |
|---|---|
| Authentication | Input Gateway (users), MCP proxy and approval service (agent and service tokens) |
| Authorization | Policy Engine, invoked only by the Execution Interceptor |
| Provenance assigned | Response Inspection at the MCP proxy boundary; propagated in agent state and checkpoints |
| Data inspection | Input Gateway, response inspection, model proxy (no raw secret to provider), output gateway |
| Approval enforced | Interceptor verifies receipt, atomically consumes it |
| Audit generated | Every boundary above, correlated by one ID |

### 6.5 Failure behaviour

| Unavailable | Behaviour |
|---|---|
| Policy engine, interceptor or database | All side-effecting operations BLOCK; reads also deny in MVP (ADR-012) |
| Approval service | REQUIRE_APPROVAL operations stay blocked |
| Vault | No detokenization; operations needing handles BLOCK; model-bound tokenization failure withholds content |
| Inspection engine | Content REJECTed |
| Model proxy or provider | Agent receives structured failure; no direct fallback |
| Audit store | Side-effecting operations deny; reads deny in MVP |
| MCP server | Structured error; no retry around the gateway |

Read-only degradation is **not** permitted in the MVP. Any future degradation must be an explicit policy limited to public-label reads (ADR-012).

## 7. Security design and Token Vault

Security rules (checked against specification section 23 during FND-06):

1. No side effect without a recorded AgentShield decision. 2. The model never authorizes. 3. The analyst never allows or executes. 4. The agent holds no downstream or provider credentials. 5. Executed arguments equal validated arguments. 6. Protected deployments have no direct agent-to-provider or agent-to-MCP route. 7. Fail closed. 8. Provenance labels survive transformation, summarization and checkpointing. 9. Approvals are single-use, expiring and bound to the operation. 10. Audit is append-only and hash-chained.

Information flow (ADR-006): session high-water-mark taint. Once a session has received content labelled at or above a level, outbound sink tools are restricted to allowlisted destinations or require approval. Policy decides per (label, destination, operation).

**Token Vault responsibilities** (ADR-007):

| Topic | Design |
|---|---|
| Registration and classification | Explicit designation of secret fields plus detectors for synthetic keys and PII patterns; each secret has label, owner, allowed destinations and operations, expiry |
| Handles | Random opaque IDs bound to session and secret; short TTL; useless elsewhere |
| Tokenization boundary | At response inspection, before any model-bound context |
| Detokenization boundary | Only inside the Interceptor, after ALLOW or valid approval, and only for a permitted destination and operation |
| Storage | AES-256-GCM envelope encryption in a separate schema and DB role; key from secret file or environment; production path is a KMS |
| Who may see raw values | Vault and Interceptor at execution time only. Never the agent, model provider, dashboard, logs or trace API |
| Audit | Registration, tokenization, detokenization attempts (allowed and denied), expiry |
| Leak prevention | Model proxy scans outbound prompts; Output Gateway scans final responses; log and DB scanner test proves absence of fixture secrets |

## 8. Attack Lab

A dedicated harness runs scenario cards (YAML) in two configurations (baseline, protected) against synthetic data, mock MCP servers, mock HTTP and mail sinks, on isolated Docker networks. A **side-effect oracle** reads the sinks: a detection message without prevention is a failure. Full scenario cards and pass/fail rules are in `TESTING_STRATEGY.md`.

| Tier | Scenarios | Sprint |
|---|---|---|
| MVP (milestone M3) | A01, A02, A03, A04, A06, A07, A09, A10 | 7 |
| Release v1.0 | A05, A08, A11, A12, A14, A15, A16, A17, A18 | 8 |
| Stretch | A13 | 8 if capacity remains |

Selection reasoning: MVP scenarios cover injection, exfiltration, credentials, definition tampering, plan control, SSRF and approval integrity, reuse the most shared components, and give the strongest demonstration. Release scenarios mostly reuse those components with new fixtures. A13 needs additional server-initiated message fixtures.

## 9. Team, capacity and estimation

Assumptions (to confirm): 4 contributors; about 15 productive hours per person per week; 1 person-day = 6 hours; 20% reserved for review, bugs and rework; sprint length 2 weeks, giving about 16 planned person-days per sprint. Total estimate is 139 person-days over 111 tasks and 10 sprints (see `SPRINT_PLAN.md`). Roles: A gateway and policy; B MCP servers and Attack Lab; C agent, model and UI; D evidence, vault, evaluation and docs. Tracks may overlap; every pull request still needs a reviewer from a different track.

## 10. Roadmap and MVP scope

Sprints: 0 Foundations; 1 Gateway slice; 2 Bidirectional MCP security; 3 Provenance, vault and output; 4 Approval, plan lock, budgets; 5 Model path and agent; 6 Dashboard and Attack Lab harness; 7 MVP scenarios and evaluation; 8 Remaining scenarios and hardening; 9 Stabilization and release. The specification's six phases map to: Phase 1 to Sprints 0 to 1; Phase 2 to Sprint 2; Phase 3 to Sprint 3; Phase 4 to Sprints 1 and 4; Phase 5 to Sprints 5 and 6; Phase 6 to Sprints 7 to 9.

**MVP scope:** gateway-only path; registry, fingerprinting and drift detection; deterministic policy; identity; audit chain; response inspection and dispositions; provenance and taint; Token Vault; output gateway; approval with signed receipts; plan lock; Gemini via the model proxy; LangGraph agent; dashboard with chat, decisions, approvals, trace; eight MVP scenarios; baseline-versus-protected evaluation.

**Deferred:** AI Security Analyst, Ollama adapter, Repository and Database MCP servers, OIDC, KMS, framework adapters beyond one generic example, AgentDojo and InjecAgent runs, A13.

**Likely too expensive for the first release:** provenance graph visualisation beyond a per-output chain, automatic policy synthesis, multi-tenant isolation.

**High-risk components:** Token Vault enforcement, Execution Interceptor, approval consumption under concurrency, LangGraph label preservation, SSRF validation, network isolation.

## 11. Repository structure

Modular monolith; add directories only when they hold real code.

```text
agentshield/            # library: core, policy, identity, provenance, vault, approvals,
                        #   audit, gateway (mcp proxy, model proxy, input, output),
                        #   interceptors, inspection, adapters (mcp, langgraph, gemini, ollama)
apps/api/               # FastAPI app, routers, dashboard templates
apps/approval/          # approval service
apps/operations_agent/  # LangGraph reference agent
mcp_servers/            # knowledge, tasks, research, (repository, database)
attack_lab/             # scenarios (YAML), runner, oracle, fixtures
tests/{unit,integration,security,e2e,fixtures}/
migrations/             # Alembic
policies/               # YAML policies and policy tests
deployment/             # docker-compose.yml, profiles, scripts
docs/                   # the 12 documents and ADR/
```

## 12. Conventions

Python with type hints and Pydantic models at every trust boundary; `ruff` and `mypy` in CI; dependencies pinned (lock file) and justified; configuration via environment and `.env.example` only; modules named by responsibility (no `utils` dumping grounds); one logging helper producing structured JSON with correlation ID; structured error envelope (`code`, `message`, `correlation_id`); Alembic migrations reviewed like code and never edited after merge; Conventional Commits (`feat:`, `fix:`, `sec:`, `test:`, `docs:`, `chore:`).

## 13. Git workflow

`main` is protected: no direct pushes, CI must pass, one approving review (two for security-sensitive changes and migrations). Branches: `feat/<task-id>-slug`, `fix/<id>-slug`, `sec/<id>-slug`. One task per pull request where possible. Release tags `vMAJOR.MINOR.PATCH` after Sprint 9. Security-sensitive means policy, interceptor, vault, approval, audit, network or Compose changes.

Pull request checklist: task ID linked; architecture followed (or ADR referenced); tests added and executed (state exactly which); negative tests for security-critical changes; no secrets, no real external destinations; logs contain no sensitive data; audit events added or confirmed; migration reviewed; docs updated and not describing unbuilt features; compatibility (API and policy format) noted; reviewer from another track.

## 14. Deployment plan

Compose services: `api` (gateway, dashboard), `agentshield` internals within the API process or a sibling container, `approval`, `agent`, `mcp-knowledge`, `mcp-tasks`, `mcp-research` (later `mcp-repository`, `mcp-database`), `postgres`, `http-sink`, `mail-sink`; optional profile `ollama`. Networks: `agent_net` (agent to gateway only), `mcp_net` (gateway to MCP servers only), `db_net` (AgentShield services to Postgres only), `sink_net` (sinks reachable only by gateway-controlled tools). Health checks gate startup; named volume for Postgres; CPU and memory limits; non-root, read-only filesystems and dropped capabilities where practical (Sprint 8 audit); secrets from `.env` (git-ignored) and secret files. A new developer runs `cp .env.example .env`, sets the Gemini key (or uses the fake provider for offline smoke tests), then `docker compose up`. No local model is required.

## 15. Definition of Done

A task is done only when all hold:

1. Implementation follows the approved architecture or a referenced ADR.
2. Relevant unit tests pass; relevant integration tests pass; results actually executed and reported.
3. Security-critical features include explicit negative tests showing prohibited operations are rejected, and a note naming the threat, enforcement point and bypasses considered.
4. Error handling is structured; fail-closed paths do not become ALLOW.
5. Logs and audit events are appropriate and contain no secrets.
6. Documentation updated; configuration changes documented; docs describe only implemented behaviour.
7. Change reviewed under section 13.
8. Behaviour matches the acceptance criteria in the task and sprint.
9. No known critical regression remains.

## 16. Next step

Human approval of this plan and of the blocking decisions in `ARCHITECTURE_DECISIONS.md` (task FND-06). Implementation starts only after that approval.
