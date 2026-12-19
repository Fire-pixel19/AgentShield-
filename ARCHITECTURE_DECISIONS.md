# ARCHITECTURE_DECISIONS

Status: all entries **ADR-001 through ADR-016 are Accepted (Option A)** as of `2026-12-19` following human approval (`FND-06`). Nothing here silently replaces an approved decision. Individual ADR records live in [docs/ADR/](docs/ADR/). The latest AgentShield specification (`AgentShield_Architecture_Technical_Specification.md`) is the primary authority; where the planning prompt or the earlier presentation conflicts with it, the conflict is recorded and a resolution is approved.

## 1. Source material reviewed

| Source | Role | Notes |
|---|---|---|
| Architecture specification (26 sections) | Primary authority | Stack, components, data model, roadmap, deployment |
| Master planning prompt | Planning constraints | Mandates LangGraph, FastAPI, PostgreSQL, Compose, Gemini plus optional Ollama, Token Vault, 18 attack scenarios, content dispositions |
| Presentation `AgentShield_YuktiVed_Audit_Revised.pptx` | Earlier concept | Local/offline stack, Token Vault idea, REDACT decision, 3-tool demo; superseded where it conflicts |
| `AgentShield_Final_Deck.pptx` | Merged presentation | Needs three corrections, see section 4 |
| Repository source code | Not found | No application code, configuration or dependency files exist. Every component is unbuilt |

## 2. Conflicts and resolutions

| # | Conflict | Technical impact | Recommended resolution |
|---|---|---|---|
| C1 | Specification allows the agent to reach the model provider (section 18.2) while its sequence (section 14.6) routes model calls through the gateway | A direct provider path bypasses input and output inspection and leaks keys to the agent | ADR-002: Model Security Proxy holds provider keys; agent has no route to providers in protected mode |
| C2 | Earlier deck lists REDACT as a policy decision; specification and prompt define three authorization outcomes | Mixing redaction into authorization lets a transformation stand in for permission | ADR-001: redaction is a content-handling transform under RESTRICT, never an authorization outcome |
| C3 | Earlier deck requires local/offline Ollama; specification uses Gemini only; prompt requires hosted support with optional Ollama | A mandatory local model blocks hosted deployments and weakens tool-calling reliability | ADR-003: provider abstraction, Gemini default, Ollama as optional Compose profile |
| C4 | Specification names a model "Gemini 4 Hydrogen" which could not be verified | A wrong model ID breaks the reference agent | ADR-004: model ID is configuration; verify in FND-10 |
| C5 | Specification has no Token Vault; prompt and earlier deck require one | Missing component for secret protection | ADR-007: add Token Vault inside the `agentshield` service |
| C6 | Specification roadmap is horizontal (phases 1 to 6) and puts identity in phase 4 while policy needs identity from the start | Late integration risk; policy cannot be tested without identity | ADR-015: re-sequence into vertical slices, identity in Sprint 1 |
| C7 | Specification metric text sets a "target: zero" for unauthorized execution | Absolute claims cannot be supported by finite tests | ADR-016: report "0 of N observed" with intervals |
| C8 | Earlier deck says the audit records the "causal" reason; specification section 15.3 forbids causal claims | Overclaiming provenance | Use "decision reason and provenance" in all documents and slides |
| C9 | Specification says audit is append-only "where practical" | Weak tamper evidence | ADR-012: append-only DB roles plus hash chain |
| C10 | Specification lists 10 Compose services; the prompt prefers a modular monolith | Operational cost for a small team | ADR-011: keep specified service boundaries, implement AgentShield internals as one FastAPI app |

## 3. Approved decisions (`FND-06`)

All decisions below were approved as Option A on `2026-12-19`.

| ID | Decision | Options | Approved decision | Blocking | Status |
|---|---|---|---|---|---|
| ADR-001 | Authorization versus content handling | A: three outcomes plus four content dispositions, redaction as transform. B: add REDACT as fourth outcome | A. Effective execution requires authorization ALLOW (or valid approval) **and** disposition ACCEPT or RESTRICT. BLOCK always wins | Yes | Accepted |
| ADR-002 | Model path | A: model proxy in gateway. B: in-process adapter only | A for protected deployments; adapter library kept for SDK mode and documented as advisory | Yes | Accepted |
| ADR-003 | Ollama | A: optional Compose profile. B: mandatory. C: drop | A; stack must run with no Ollama | No | Accepted |
| ADR-004 | Gemini model ID | A: configurable, verified at pin time | A | No | Accepted |
| ADR-005 | Policy format and engine | A: YAML plus Pydantic plus Python evaluator. B: OPA/Rego. C: Cedar | A for MVP (no new runtime, easy unit tests); revisit B or C only if rules outgrow it. Default deny, deny-overrides, versioned | Yes | Accepted |
| ADR-006 | Information-flow rule | A: session high-water-mark taint plus vault for designated secrets. B: per-field taint through LLM output | A (B cannot be done soundly through a model) | Yes | Accepted |
| ADR-007 | Token Vault design | A: AES-256-GCM envelope encryption, key from secret file or environment, session-bound opaque handles with TTL, authorization at detokenization. B: external KMS | A for MVP; document B as production path | Yes | Accepted |
| ADR-008 | Approval service and receipts | A: separate process and DB role, Ed25519 signed receipts. B: HMAC receipts | A: gateway holds only the public key | Yes | Accepted |
| ADR-009 | MVP identity | A: local users with JWT, agent service tokens. B: OIDC | A; OIDC deferred | Yes | Accepted |
| ADR-010 | MCP transport inside Compose | A: Streamable HTTP. B: stdio | A (network isolation needs HTTP); stdio only in unit tests. Verify against specification section 9.3 and the pinned MCP revision | Yes | Accepted |
| ADR-011 | Deployment topology and UI | A: keep specified services; AgentShield internals one FastAPI app; dashboard as FastAPI with Jinja2 and HTMX (no JS build). Start with Knowledge, Tasks, Research servers, add Repository and Database later | A | Yes | Accepted |
| ADR-012 | Audit integrity and failure policy | A: append-only roles plus hash chain; fail closed everywhere including reads. B: define read-only degradation | A for MVP. If B is wanted later it must be limited to public-label reads and recorded as an explicit policy | Yes | Accepted |
| ADR-013 | Plan lock | A: capability boundary derived deterministically from user request and role before untrusted content; LLM planner may only propose inside it | A | No | Accepted |
| ADR-014 | AI Security Analyst | A: advisory only, structured output, no tools, escalate-only enforced by policy engine; STRETCH tier | A; not on the MVP path | No | Accepted |
| ADR-015 | Roadmap sequencing | A: vertical slices (Sprint plan). B: specification phase order | A; the specification's six phases map onto sprints (see `SPRINT_PLAN.md`) | Yes | Accepted |
| ADR-016 | Evaluation claims | A: "0 of N observed" with Wilson intervals; AgentDojo and InjecAgent as pattern references only | A | No | Accepted |

Other open items (not ADRs): team size and weekly hours (assumed 4 and about 15, see `PROJECT_EXECUTION_PLAN.md` section 9); the event or submission deadline (not in the source material, so no calendar dates are assigned); the exact MCP specification revision (set in FND-10).

## 4. Disposition of existing documents and slides

| Existing item | Proposed action | Reason |
|---|---|---|
| `AgentShield_Audit.md` | Keep as historical input | Findings are folded into the ADRs above |
| `AgentShield_Build_Plan.md` | Mark superseded by `SPRINT_PLAN.md` | Different stack and sequencing |
| `Deck_Content_and_Plan_Merge.md` | Mark superseded | Assumes Ollama and no frameworks |
| `Deck_vs_Spec_Alignment.md` | Update | Replace "REDACT decision" with ADR-001 wording and add optional Ollama |
| `AgentShield_Final_Deck.pptx` | Update before use | Slides 3 and 6 list REDACT as a decision (use content disposition RESTRICT with redaction); mention optional Ollama; keep "decision reason and provenance" wording |

No existing file was overwritten or deleted.
