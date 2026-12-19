# DOCUMENTATION_PLAN

Status: Proposed. Documentation is a deliverable of every sprint, not a final-week activity. **Documents describe the implemented system only.** A planned feature is labelled `[Planned]` and is never written as done.

## 1. Rules

1. Every pull request that changes behaviour, configuration, API, policy format or deployment updates the affected document in the same pull request (checked by the PR checklist and by Definition of Done item 6).
2. Each document carries a header with status (`Draft`, `Current`), last verified commit and owner track.
3. Sections for unbuilt features use the label `[Planned]` and link to the task ID.
4. Quick start and deployment instructions are verified by someone other than the author (DOC-06, REL-03).
5. Sprint 9 task REL-02 reviews every document against the running system; the reviewer checklist is: every command runs, every endpoint exists, every configuration key is real, no unimplemented feature is described as available.
6. Tracks: A gateway and policy, B MCP servers and Attack Lab, C agent, model and UI, D evidence, vault, evaluation and docs. The owner writes; a different track reviews.

## 2. Document schedule

| Document | Owner | Created | Updated when | Tasks |
|---|---|---|---|---|
| README.md | D | Sprint 0 (skeleton: overview, prerequisites, planned features labelled) | Quick start added Sprint 5, verified Sprint 6, demo instructions Sprint 7, final Sprint 9; any change to run commands or configuration | DOC-00, DOC-05, DOC-06, REL-02 |
| ARCHITECTURE.md | A | Sprint 1 (slice: gateway, policy, audit, sequence for blocked call) | Sprint 3 (provenance, vault, output flow), Sprint 4 (approval), Sprint 5 (model path, agent), Sprint 9 (final); any component boundary change | DOC-01, DOC-03, DOC-04, DOC-05 |
| SECURITY.md | D | Sprint 2 (threat model v0, trust boundaries) | Sprint 3 (invariants, vault, authorization model), Sprint 8 (known limitations, disclosure guidance); each security fix | DOC-02, DOC-03 |
| API_REFERENCE.md | C | Sprint 4 (approval endpoints, generated from OpenAPI) | Complete Sprint 6; whenever an endpoint, schema or error code changes | DOC-04, DOC-06 |
| POLICY_GUIDE.md | A | Sprint 1 (format, outcomes, evaluation order) | Sprint 3 (information-flow rules), Sprint 4 (plan lock, approval, budgets); each new rule type; policy examples must be run by `make policy-test` | DOC-01, DOC-04 |
| MCP_INTEGRATION.md | B | Sprint 2 (proxy, registration, schema validation) | Sprint 8 (shadowing, server-initiated requests), Sprint 9 (generic agent example) | DOC-02, SDK-01 |
| MODEL_PROVIDER_GUIDE.md | C | Sprint 5 (abstraction, Gemini, adding a provider, failure handling) | Sprint 6 (Ollama profile); provider or model-ID changes | DOC-05, MDL-03 |
| TESTING.md | D | Sprint 6 (draft: architecture, running tests) | Sprint 7 (scenarios, evaluation method, expected results), Sprint 8 (new scenarios) | DOC-06 |
| DEPLOYMENT.md | A | Sprint 5 (v0: Compose, variables, database, networks) | Sprint 8 (hardening, production considerations), Sprint 9 (troubleshooting from fresh-clone test) | DOC-05, HRD-01, REL-03 |
| CONTRIBUTING.md | D | Sprint 0 | When workflow, conventions or checklists change | DOC-00 |
| CHANGELOG.md | D | Sprint 0 (Unreleased section) | Every pull request with user-visible, breaking or security change; v1.0 entry Sprint 9 | DOC-00, REL-05 |
| DECISIONS.md / ADR folder | D | Sprint 0 (from `ARCHITECTURE_DECISIONS.md`) | Each new or changed architectural decision gets its own ADR with alternatives and consequences | FND-06 |

## 3. Required contents (checklist per document)

- **README.md**: overview, features (implemented only), architecture summary, prerequisites, quick start, Compose setup, configuration, demo instructions.
- **ARCHITECTURE.md**: components and responsibilities, data flow, security boundaries, sequence diagrams, deployment architecture.
- **SECURITY.md**: threat model, invariants, trust boundaries, authorization model, known limitations (including that prompt injection can still occur and vault scope is designated fields), disclosure guidance.
- **API_REFERENCE.md**: endpoints, request and response formats, authentication, error envelope, runnable examples.
- **POLICY_GUIDE.md**: format, structure, outcomes (authorization versus content disposition), evaluation order, examples, policy testing.
- **MCP_INTEGRATION.md**: proxy architecture, server and tool registration, schema validation and drift, integration steps.
- **MODEL_PROVIDER_GUIDE.md**: abstraction, Gemini, Ollama (optional), adding providers, configuration, failure handling.
- **TESTING.md**: test architecture, how to run, attack scenarios, evaluation methodology, expected results with honest limitations.
- **DEPLOYMENT.md**: Compose deployment, environment variables, database, networks, troubleshooting, production considerations.
- **CONTRIBUTING.md**: setup, branching, conventions, pull request and testing requirements.
- **CHANGELOG.md**: versions, significant, breaking and security changes.
- **ADR**: decision, alternatives, reasons, consequences.

## 4. Presentation material

The final presentation is generated from the documents, not the other way round. Before the demo the deck is reconciled with `ARCHITECTURE_DECISIONS.md` section 4 (REDACT wording, optional Ollama, "decision reason and provenance"). Any statistic quoted from external benchmarks is re-checked against the source or removed.
