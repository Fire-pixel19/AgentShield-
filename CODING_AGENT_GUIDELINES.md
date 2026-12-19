# CODING_AGENT_GUIDELINES

Permanent instructions for every AI coding agent working on AgentShield. They are written to be followed without further context. Priorities: correctness, security, maintainability, efficient use of context. Definition of Done, pull request checklist and conventions are in `PROJECT_EXECUTION_PLAN.md` (sections 12, 13, 15); do not restate or alter them.

## 1. Authority

1. The approved architecture specification and `PROJECT_EXECUTION_PLAN.md` define what to build. Accepted ADRs in `ARCHITECTURE_DECISIONS.md` override them where they differ.
2. If a decision is unresolved, **ask**; do not invent one. Do not silently replace an approved decision.
3. Do not assume a component exists because a document describes it. Inspect the code.

## 2. Before making changes

1. Read the task in `TASK_BREAKDOWN.md` and the relevant architecture section only.
2. Inspect the existing implementation of the component you will touch, its callers and its dependencies.
3. Check whether an equivalent implementation already exists; reuse it.
4. Identify the tests and documents the change will affect.
5. Post a short plan (files, approach, tests) before any substantial change. Wait for approval if the change touches security-critical code (section 4).
6. Do not rewrite a module you have not understood.

## 3. Implementation rules

- Follow the approved architecture; keep modules small and responsibility-named (no `utils` dumping grounds).
- Use explicit interfaces and type hints; Pydantic models at every trust boundary; validate all external input where it enters.
- Return structured errors (`code`, `message`, `correlation_id`); never swallow exceptions silently.
- Avoid new dependencies unless justified in the pull request; no duplicate implementations.
- Configuration comes from environment or settings files; **never hardcode secrets or credentials**.
- Use parameterized queries or the ORM; set timeouts and resource limits on every network call.
- Make write operations idempotent where the plan requires it.
- Keep security decisions deterministic and auditable.
- Do not trust model-generated decisions; do not let the agent hold downstream or provider credentials; do not bypass AgentShield for convenience; do not add direct agent-to-provider or agent-to-MCP paths in protected deployments.

## 4. Security rules

Security-critical code: policy engine, execution interceptor, Token Vault, approval module, audit, provenance, response inspection, output gateway, network and Compose configuration. These need extra scrutiny and two reviewers.

**Never:**
- Treat model output as authorization.
- Let the AI Security Analyst approve, allow or execute anything, or override a deterministic BLOCK.
- Execute unvalidated tool arguments, or reconstruct "a similar" operation instead of executing the exact validated object.
- Accept stale, expired, replayed, altered or mismatched approval receipts.
- Trust a tool because its name matches; always use the server-qualified ID and fingerprint.
- Remove provenance labels during transformation, summarization or checkpointing.
- Assume summarized content is safe.
- Log or return raw credentials or secrets.
- Disable a security check to make a test pass.
- Use real external destinations, real credentials or real email delivery in demonstrations.
- Turn a fail-closed failure into an automatic ALLOW.
- Use redaction as a substitute for an authorization decision (ADR-001).

**When you modify a security-critical component, state in the pull request:** the threat addressed; the enforcement point; the bypasses considered; the tests that prove the behaviour, including negative tests.

## 5. Efficient workflow

- Read only files relevant to the task; reuse documentation and interfaces as context; do not reload the whole repository.
- Do not rediscover established decisions; read the ADR.
- Split work into small units that can be reviewed independently; avoid speculative refactoring; do not produce multiple alternative implementations unless asked.
- Keep brief progress notes; record important decisions in the matching document or ADR.
- Run targeted tests first, then the relevant integration tests; run the whole suite before opening the pull request, not after every trivial edit.
- **Never claim tests passed unless you executed them.** If a test cannot be run, say why.

## 6. Working with other agents

- One task per branch (`feat/<task-id>-slug`); do not touch files outside the task's component without saying so.
- Shared contracts (`agentshield/core` models, policy schema, database migrations, API schemas) change only in their own small pull request, merged before dependent work continues.
- Do not edit a migration after it has merged; add a new one.
- If two tasks need the same file, stop and ask for sequencing.

## 7. Completion report (required)

Report: files created; files modified; files removed; important decisions; tests executed and their results; known limitations; documentation updated; follow-up tasks. Avoid unrelated modifications.

## 8. Quick self-check before finishing

1. Does the change follow the accepted ADRs? 2. Could the agent, model or analyst now cause a side effect without a recorded decision? 3. Do secrets appear in logs, traces, prompts or responses? 4. Is there a negative test for each new security behaviour? 5. Do the docs describe only what exists?
