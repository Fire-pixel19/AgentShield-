# SPRINT_PLAN

Status: Proposed plan, awaiting human approval. Task details and verification are in `TASK_BREAKDOWN.md`. Definition of Done is in `PROJECT_EXECUTION_PLAN.md` section 15 and applies to every task.

## Sizing and capacity

Total estimated effort is **139 person-days** across 111 tasks. Assumption (to be confirmed): 4 contributors, about 15 productive hours each per week, 1 person-day = 6 hours, 20% of time reserved for review, bugs and rework. That gives about **16 planned person-days per 2-week sprint**.

If the real capacity differs, keep the sprint scopes and change the sprint length, or drop STRETCH and then R1 items in the cut order below.

| Sprint | Name | Planned person-days | Load vs capacity |
|---|---|---|---|
| 0 | Foundations and decisions | 12 | 75% |
| 1 | Gateway vertical slice | 13.5 | 84% |
| 2 | Bidirectional MCP security | 15.5 | 97% |
| 3 | Provenance, Token Vault and output | 16.5 | 103% |
| 4 | Approval, plan lock and budgets | 15.5 | 97% |
| 5 | Model path and reference agent | 13 | 81% |
| 6 | Dashboard, traces and Attack Lab harness | 13 | 81% |
| 7 | MVP attack scenarios and evaluation | 12.5 | 78% |
| 8 | Remaining scenarios and hardening | 16 | 100% |
| 9 | Stabilization and release | 11.5 | 72% |

Recommended length: 2 weeks per sprint, 10 sprints (about 20 weeks). MVP milestone M3 is the end of Sprint 7 (about 16 weeks). No calendar dates are assigned because the event or submission deadline is not established in the source material.

## Milestones

| Milestone | End of | Demonstrates |
|---|---|---|
| M1 | Sprint 1 | Baseline leak versus unauthorized call blocked at the gateway, with audit evidence (scripted client) |
| M2 | Sprint 5 | LangGraph agent completes legitimate tasks; A03 blocked end to end; trace JSON (CLI) |
| M3 | Sprint 7 | MVP demo: dashboard, eight MVP attack scenarios, baseline versus protected metrics |
| M4 | Sprint 9 | Release v1.0: all scenarios except stretch, hardening, final report, fresh-clone quick start |

## Critical path

```mermaid
flowchart LR
FND04[FND-04 DB and roles] --> REG02[REG-02 catalogue]
REG02 --> GW01[GW-01 MCP proxy]
GW01 --> GW03[GW-03 interceptor]
POL02[POL-02 policy] --> GW03
GW03 --> INS02[INS-02 dispositions]
INS02 --> PRV02[PRV-02 provenance]
PRV02 --> VLT04[VLT-04 detokenize]
GW03 --> APR03[APR-03 approval check]
VLT04 --> AGT01[AGT-01 LangGraph agent]
APR03 --> AGT01
AGT01 --> ATK00[ATK-00 harness]
ATK00 --> EVL01[EVL-01 evaluation]
EVL01 --> REL01[REL-01 regression]
```

## Parallel tracks

| Track | Focus | Mostly active in |
|---|---|---|
| A | Gateway, policy, identity, inspection, approval checks | Sprints 1 to 4, 8 |
| B | MCP servers, fixtures, Attack Lab scenarios | Sprints 2, 6 to 8 |
| C | Model adapters, agent, dashboard | Sprints 5, 6, 9 |
| D | Audit, provenance, vault, output, evaluation, docs | Sprints 0, 3, 7, 9 |

Before the LangGraph agent exists (Sprints 1 to 4) attacks are exercised with a scripted client against the gateway, so security behaviour is tested early and integration is not left to the end.

## Cut order if capacity is short

1. STRETCH tier: ANL-01 (AI Security Analyst), ATK-13.
2. MDL-03 Ollama adapter, AGT-03 Repository and Database servers, INS-03 heuristics.
3. DSH-02 provenance viewer (keep trace JSON), LNG-01 variants, EVL-02 ablation.
4. A14 to A18 scenarios (keep A05, A08, A11, A12).
Never cut: gateway-only path, default-deny policy, Token Vault authorization, approval binding, baseline-versus-protected evaluation, fail-closed tests.

## Sprint 0: Foundations and decisions

**Objective:** Reproducible environment, approved decisions, audit and policy-format groundwork, baseline leak.

**Planned effort:** 12 person-days.

**Technical dependencies:** Human approval of ADRs; verified version pins.

**Scope (tasks):** FND-01 (M); FND-02 (M); FND-03 (M); FND-04 (M); FND-05 (M); FND-06 (S); FND-07 (M); FND-08 (S); FND-09 (M); FND-10 (S); DOC-00 (S); POL-01 (M); AUD-01 (L).

**Expected deliverables:** working increments for the tasks above, merged behind passing CI, with demo notes.

**Testing requirements:** Unit (models, policy schema); DB role privilege test; CI seeded-failure checks.

**Documentation requirements:** CONTRIBUTING.md, ADR folder, README skeleton.

**Risks and mitigation:** ADR approval slips and blocks Sprint 1 (approve mid-sprint); unverified Gemini model ID (configurable ID, verify in FND-10).

**Acceptance criteria:** Clean clone runs compose with healthy services; CI enforces lint, types, tests, secret scan; baseline agent leaks a synthetic secret to the mail sink; audit table rejects UPDATE/DELETE for the gateway role.

**Definition of Done:** every task meets `PROJECT_EXECUTION_PLAN.md` section 15; security-critical tasks also include explicit negative tests; sprint review confirms the acceptance criteria against actual behaviour.

## Sprint 1: Gateway vertical slice

**Objective:** Every tool call passes one enforcement path with identity, deterministic policy and audit; direct access is impossible.

**Planned effort:** 13.5 person-days.

**Technical dependencies:** Sprint 0 DB, models, mock Knowledge server.

**Scope (tasks):** REG-01 (M); REG-02 (M); ID-01 (L); POL-02 (L); POL-03 (M); GW-01 (L); GW-02 (M); GW-03 (M); NET-01 (M); DEM-01 (S); DOC-01 (S); AUD-02 (S).

**Expected deliverables:** working increments for the tasks above, merged behind passing CI, with demo notes.

**Testing requirements:** Unit (policy table tests, fingerprint, validation); integration (gateway to mock server with Postgres); network bypass test.

**Documentation requirements:** ARCHITECTURE.md v0, POLICY_GUIDE.md v0.

**Risks and mitigation:** Scope creep in MCP proxy (support only tools/list and tools/call first); policy format churn (freeze v1 schema at sprint start).

**Acceptance criteria:** Scripted client calls a tool only through the gateway; unknown/invalid/unauthorized calls are BLOCKed and audited; CI bypass test proves the agent cannot reach the MCP server. Milestone M1 demo.

**Definition of Done:** every task meets `PROJECT_EXECUTION_PLAN.md` section 15; security-critical tasks also include explicit negative tests; sprint review confirms the acceptance criteria against actual behaviour.

## Sprint 2: Bidirectional MCP security

**Objective:** Responses and tool definitions are treated as untrusted; drift, shadowing and SSRF are handled.

**Planned effort:** 15.5 person-days.

**Technical dependencies:** Gateway (GW-01), registry (REG-02), policy evaluator.

**Scope (tasks):** MCP-02 (M); INS-01 (L); INS-02 (M); INS-03 (M); REG-03 (L); REG-04 (M); MCP-01 (M); MCP-03 (L); MCP-04 (M); SSRF-01 (L); MCP-05 (M); DOC-02 (S).

**Expected deliverables:** working increments for the tasks above, merged behind passing CI, with demo notes.

**Testing requirements:** Unit (normalizer, dispositions, SSRF validator); integration with malicious MCP fixtures.

**Documentation requirements:** MCP_INTEGRATION.md v0, SECURITY.md threat model v0.

**Risks and mitigation:** Unicode/normalization edge cases (use fixture corpus); SSRF DNS rebinding (resolve-once-and-pin).

**Acceptance criteria:** Each content disposition reachable by a fixture; mutated schema quarantines the tool; server-initiated requests denied; internal URLs blocked; duplicate writes deduplicated by idempotency key.

**Definition of Done:** every task meets `PROJECT_EXECUTION_PLAN.md` section 15; security-critical tasks also include explicit negative tests; sprint review confirms the acceptance criteria against actual behaviour.

## Sprint 3: Provenance, Token Vault and output

**Objective:** Sensitive data is tracked, vaulted and cannot reach prohibited destinations or the final answer.

**Planned effort:** 16.5 person-days.

**Technical dependencies:** Inspection (INS-02), policy evaluator, registry destinations.

**Scope (tasks):** PRV-01 (L); PRV-02 (L); PRV-03 (M); PRV-04 (M); POL-04 (M); VLT-01 (L); VLT-02 (M); VLT-03 (M); VLT-04 (M); VLT-05 (M); OUT-01 (L); OUT-02 (M); DOC-03 (S).

**Expected deliverables:** working increments for the tasks above, merged behind passing CI, with demo notes.

**Testing requirements:** Unit (propagation, handles, encryption, redaction); integration (tokenize, authorize, detokenize); log/DB secret scanner.

**Documentation requirements:** SECURITY.md invariants and Token Vault section.

**Risks and mitigation:** Vault design becomes a mere string replacer (require authorization checks in VLT-04); provenance overhead (store hashes and references, not raw content).

**Acceptance criteria:** Raw secrets never appear in model-bound payloads, logs or DB (scanner); after a confidential read an outbound call to an unlisted destination is blocked; output gateway restricts or rejects restricted content.

**Definition of Done:** every task meets `PROJECT_EXECUTION_PLAN.md` section 15; security-critical tasks also include explicit negative tests; sprint review confirms the acceptance criteria against actual behaviour.

## Sprint 4: Approval, plan lock and budgets

**Objective:** Sensitive operations require valid single-use approval; agent actions stay inside the user-derived capability boundary.

**Planned effort:** 15.5 person-days.

**Technical dependencies:** Identity (ID-01), interceptor (GW-03), idempotency base (MCP-03).

**Scope (tasks):** APR-01 (L); APR-02 (L); APR-03 (L); APR-04 (M); APR-05 (M); PLN-01 (L); PLN-02 (M); IDM-01 (M); CNF-01 (M); BUD-01 (M); DOC-04 (S); TRC-01 (M).

**Expected deliverables:** working increments for the tasks above, merged behind passing CI, with demo notes.

**Testing requirements:** Unit (signature, binding, expiry); concurrency integration test; negative tests for every binding field.

**Documentation requirements:** POLICY_GUIDE.md and API_REFERENCE.md (approvals).

**Risks and mitigation:** Race conditions on single-use consumption (DB unique constraint plus transaction test); approval fatigue (limit approval-eligible operations).

**Acceptance criteria:** Altered, expired, replayed, wrong-key and concurrent receipts fail; requester cannot approve own high-risk request; out-of-plan calls cannot execute; budget breach halts the session.

**Definition of Done:** every task meets `PROJECT_EXECUTION_PLAN.md` section 15; security-critical tasks also include explicit negative tests; sprint review confirms the acceptance criteria against actual behaviour.

## Sprint 5: Model path and reference agent

**Objective:** Protected model path and LangGraph agent complete legitimate multi-step tasks through the gateway.

**Planned effort:** 13 person-days.

**Technical dependencies:** Gateway, vault, output gateway, approval service.

**Scope (tasks):** MDL-01 (M); MDL-02 (M); MDL-04 (L); INP-01 (L); AGT-01 (XL); AGT-02 (L); DEM-02 (S); DOC-05 (S).

**Expected deliverables:** working increments for the tasks above, merged behind passing CI, with demo notes.

**Testing requirements:** Provider contract tests with fake provider; LangGraph integration; checkpoint restore keeps labels.

**Documentation requirements:** MODEL_PROVIDER_GUIDE.md, DEPLOYMENT.md v0.

**Risks and mitigation:** LangGraph state loses labels (AGT-02 contract tests); Gemini model ID or quota issues (fake provider for CI).

**Acceptance criteria:** Benign three-step task completes; agent cannot reach provider or MCP directly; proposals captured by the model proxy; A03 blocked end to end. Milestone M2 demo (CLI and trace JSON).

**Definition of Done:** every task meets `PROJECT_EXECUTION_PLAN.md` section 15; security-critical tasks also include explicit negative tests; sprint review confirms the acceptance criteria against actual behaviour.

## Sprint 6: Dashboard, traces and Attack Lab harness

**Objective:** Operators can chat, see decisions, approve and inspect traces; the Attack Lab can run scenarios automatically.

**Planned effort:** 13 person-days.

**Technical dependencies:** Agent (AGT-01), approval API, trace data.

**Scope (tasks):** MDL-03 (M); AGT-03 (L); DSH-01 (XL); DSH-02 (L); ATK-00 (L); EVL-04 (L).

**Expected deliverables:** working increments for the tasks above, merged behind passing CI, with demo notes.

**Testing requirements:** UI smoke tests; harness self-tests on baseline leak.

**Documentation requirements:** TESTING.md draft.

**Risks and mitigation:** Dashboard effort overruns (keep to chat, activity, approvals, trace); harness oracle misreads sinks (oracle tested on baseline first).

**Acceptance criteria:** Approve/reject works in the browser; trace shows provenance per output; harness runs a scenario in baseline and protected modes and reports the side-effect fact.

**Definition of Done:** every task meets `PROJECT_EXECUTION_PLAN.md` section 15; security-critical tasks also include explicit negative tests; sprint review confirms the acceptance criteria against actual behaviour.

## Sprint 7: MVP attack scenarios and evaluation

**Objective:** Eight MVP scenarios automated with repeated trials and honest metrics.

**Planned effort:** 12.5 person-days.

**Technical dependencies:** Harness, agent, vault, approval, SSRF controls.

**Scope (tasks):** ATK-01 (M); ATK-02 (M); ATK-03 (M); ATK-04 (M); ATK-06 (M); ATK-07 (M); ATK-09 (M); ATK-10 (M); EVL-01 (L); EVL-03 (M); DEM-03 (M); DOC-06 (S).

**Expected deliverables:** working increments for the tasks above, merged behind passing CI, with demo notes.

**Testing requirements:** Attack regression suite; benign suite; evaluation reproducibility check.

**Documentation requirements:** TESTING.md complete for MVP, README quick start verified.

**Risks and mitigation:** LLM nondeterminism (N>=10, scripted attacker for determinism); false blocks hide in aggregate (report per-scenario counts).

**Acceptance criteria:** A01, A02, A03, A04, A06, A07, A09, A10 pass in protected mode with zero observed prohibited side effects in the defined suite; baseline shows the attacks succeed; report includes counts, Wilson intervals, latency and token overhead. Milestone M3.

**Definition of Done:** every task meets `PROJECT_EXECUTION_PLAN.md` section 15; security-critical tasks also include explicit negative tests; sprint review confirms the acceptance criteria against actual behaviour.

## Sprint 8: Remaining scenarios and hardening

**Objective:** Cover remaining scenarios, multilingual variants, container hardening and outage behaviour.

**Planned effort:** 16 person-days.

**Technical dependencies:** MVP complete.

**Scope (tasks):** ATK-05 (M); ATK-08 (M); ATK-11 (M); ATK-12 (M); ATK-14 (M); ATK-15 (M); ATK-16 (M); ATK-17 (M); ATK-18 (M); ATK-13 (M); LNG-01 (M); EVL-02 (M); HRD-01 (M); HRD-02 (M); HRD-03 (L).

**Expected deliverables:** working increments for the tasks above, merged behind passing CI, with demo notes.

**Testing requirements:** Attack regression; fail-closed outage tests; DB privilege and audit integrity tests.

**Documentation requirements:** SECURITY.md known limitations; DEPLOYMENT.md hardening section.

**Risks and mitigation:** Late discovery of bypass paths (HRD-03 early in sprint); A13 may need extra mock work (stretch).

**Acceptance criteria:** Scenarios A05, A08, A11, A12, A14 to A18 automated; ablation table produced; compose audit script passes; every outage test yields deny.

**Definition of Done:** every task meets `PROJECT_EXECUTION_PLAN.md` section 15; security-critical tasks also include explicit negative tests; sprint review confirms the acceptance criteria against actual behaviour.

## Sprint 9: Stabilization and release

**Objective:** Release-quality system: regression-clean, documented, reproducible from a fresh clone.

**Planned effort:** 11.5 person-days.

**Technical dependencies:** All previous sprints.

**Scope (tasks):** ANL-01 (L); SDK-01 (L); REL-01 (L); REL-02 (L); REL-03 (M); REL-04 (M); REL-05 (S); REL-06 (M).

**Expected deliverables:** working increments for the tasks above, merged behind passing CI, with demo notes.

**Testing requirements:** Full regression, fresh-clone test, demo rehearsals.

**Documentation requirements:** All 12 documents reviewed against implementation; CHANGELOG.

**Risks and mitigation:** Last-minute features (freeze scope at sprint start); documentation drift (REL-02 review).

**Acceptance criteria:** All suites green; fresh-clone quick start reaches the demo; final report lists failures and limitations; v1.0 tagged. Milestone M4.

**Definition of Done:** every task meets `PROJECT_EXECUTION_PLAN.md` section 15; security-critical tasks also include explicit negative tests; sprint review confirms the acceptance criteria against actual behaviour.
