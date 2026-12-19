# RISK_REGISTER

Status: Proposed. L = likelihood, I = impact (Low, Medium, High, Critical). Ratings are the planner's judgement, to be reviewed after Sprint 1 when real velocity is known. Task IDs are from `TASK_BREAKDOWN.md`.

| ID | Category | Risk | L | I | Mitigation | Early indicator | Related tasks |
|---|---|---|---|---|---|---|---|
| R-01 | Schedule | Scope is large for a small student team (139 person-days) | High | High | Vertical slices; MVP cut line at M3; cut order in `SPRINT_PLAN.md`; keep sprint load within capacity | Sprint load above 100% two sprints running | All |
| R-02 | Schedule | Capacity assumption (4 people, about 15 h/week) is wrong | Medium | High | Re-baseline velocity after Sprint 1; adjust sprint length, not scope order | Completed person-days below 70% of plan | Sprint plan |
| R-03 | Process | Blocking decisions not approved, which stalls Sprint 1 | Medium | High | Approve ADRs mid-Sprint 0; defaults pre-recommended | FND-06 open at end of week 1 | FND-06 |
| R-04 | Schedule | Event or submission deadline unknown | High | Medium | Confirm deadline; M3 is the minimum viable demonstration; no calendar dates assumed | None given | Planning |
| R-05 | Security | A direct agent-to-MCP or agent-to-provider path remains open | Medium | Critical | Network isolation plus CI bypass test; credentials only in gateway and model proxy; agent environment audited | Bypass test red or skipped | NET-01, MCP-02, MDL-04, HRD-01 |
| R-06 | Security | Token Vault degrades into string replacement without authorization | Medium | High | Detokenization requires policy decision on destination and operation; reviewer checks VLT-04; handle-scope negative tests | Detokenize path without policy call in review | VLT-01 to VLT-05 |
| R-07 | Utility | Vault or redaction hides too much, so legitimate tasks fail | Medium | Medium | Small designated-secret set; benign suite measures False Block Rate and Task Success | Benign success falls after Sprint 3 | VLT-02, EVL-04 |
| R-08 | Integration | LangGraph state or checkpoints drop provenance labels | Medium | High | Label contract tests; labels stored in state schema; A12 regression | Restored checkpoint loses a label | AGT-02, ATK-12 |
| R-09 | Security | Approval single-use consumption races under concurrency | Medium | High | Unique constraint plus transactional consume; concurrent double-use test | Intermittent double execution | APR-03, ATK-10 |
| R-10 | Security | Approval fatigue or model-written text shown to approver | Medium | Medium | Show raw validated arguments and untrusted-origin highlights; limit approval-eligible operations; separation of duties | Approvers click through without reading in rehearsal | APR-04, APR-05 |
| R-11 | Evaluation | LLM nondeterminism makes results noisy | High | Medium | N >= 10 trials; scripted attacker; fake provider in CI; record seeds and versions | Wide intervals, flaky scenarios | EVL-01, ATK-00 |
| R-12 | Integration | Gemini model ID, quota or API changes | Medium | High | Configurable model ID; verify at pin time; rate-limit handling; fake provider fallback | Provider errors in CI runs | FND-10, MDL-02 |
| R-13 | Integration | MCP specification or SDK changes | Medium | Medium | Pin revision and versions; isolate in MCP adapters; contract tests | Upgrade breaks contract tests | FND-10, GW-01 |
| R-14 | Integration | Optional Ollama models have weak tool calling | Medium | Low | Ollama is optional and outside the MVP path; documented limitations | Contract test failures on Ollama | MDL-03 |
| R-15 | Security | SSRF validation bypassed (redirects, DNS rebinding, encodings) | Medium | High | Resolve once and pin IP; revalidate every redirect hop; block private, link-local and metadata ranges; canary service | Canary receives a request | SSRF-01, ATK-09 |
| R-16 | Security | Normalization misses a hidden-instruction vector | Medium | Medium | Fixture corpus; authorization never depends on detection (plan lock, labels, policy) | Hidden-instruction fixture reaches agent as authority | INS-01, ATK-11 |
| R-17 | Technical | Audit hash chain breaks under concurrent writes | Medium | Medium | Per-session chain with sequence numbers; concurrency test; verification CLI | Verify fails on clean data | AUD-01, AUD-02 |
| R-18 | Security | Secrets leak into logs, traces, prompts or dashboards | Medium | High | Structured-log redaction; log and DB scanner in CI; review of logging calls | Scanner finds fixture secret | VLT-05, HRD-02 |
| R-19 | Security | Weak vault key management in the MVP (key in file or environment) | Medium | Medium | Document as limitation; separate DB role and schema; KMS listed as production path | Key found in image or repo | VLT-01 |
| R-20 | Technical | Policy format grows complex and rules conflict | Medium | Medium | Freeze YAML v1 at Sprint 1; deny-overrides; policy tests and dry-run; review rule additions | Rule count growth without tests | POL-01 to POL-04 |
| R-21 | Demonstration | Fail-closed behaviour makes the live demo brittle | Medium | Medium | Health checks; scripted demo; seeded data; backup recording; fake-provider fallback | Rehearsal failures | DEM-03, REL-06 |
| R-22 | Demonstration | Environment fails on demo day | Medium | High | Fresh-clone test; pinned images; two rehearsals; offline backup recording | Clone test fails | REL-03, REL-06 |
| R-23 | Schedule | Dashboard work overruns | High | Medium | HTMX and server-rendered pages; cut provenance viewer first; trace JSON as fallback | DSH-01 beyond 5 days | DSH-01, DSH-02 |
| R-24 | Quality | Documentation drifts from the code | High | Medium | Docs updated in the same pull request; status labels; REL-02 accuracy review | Reviewer finds unbuilt feature described | All DOC tasks |
| R-25 | Process | Multiple AI coding agents create conflicting changes | Medium | Medium | One task per branch; contract-first small pull requests for shared models; ownership map; guidelines | Merge conflicts in core models | `CODING_AGENT_GUIDELINES.md` |
| R-26 | Performance | Inspection and policy add unacceptable latency or token cost | Low | Medium | Measure early (EVL-03); cache fingerprints; keep inspection linear; report overhead honestly | p95 overhead above agreed threshold | EVL-03 |
| R-27 | Reputation | Results over-claimed or presented without limits | Medium | High | Reporting rules (counts, intervals, "0 of N observed", failures listed); no absolute guarantee | Aggregate-only slides | EVL-01, REL-04 |
| R-28 | Reputation | Unverified statistics carried over from earlier slides | Medium | Medium | Re-check the cited benchmark figure against its source or remove it | Figure without source | Deck update |
| R-29 | Security | Gateway becomes a single point of failure and a high-value target | Medium | High | Minimal attack surface; no model calls inside enforcement path; separate DB roles; fail-closed behaviour tested | Outage tests show allow path | HRD-03 |
| R-30 | Security | Approval or policy-engine unavailability is exploited to cause denial of service | Low | Medium | Budgets and rate limits; monitoring; documented as availability trade-off | Repeated outages in tests | BUD-01 |
