# Contributing to AgentShield

> **Status:** Draft | **Last verified:** Sprint 0 | **Owner track:** D

## Setup

1. Install Python `3.12+`, `uv`, and Docker Compose.
2. Copy `.env.example` to `.env` (never commit `.env`).
3. Run `make setup` (or `.\scripts\dev.ps1 setup` on Windows PowerShell).
4. Verify checks with `make check` (`ruff`, `mypy`, `pytest`).

## Branching and Commits

- `main` is protected: no direct pushes, CI must pass.
- One task per branch: `feat/<task-id>-slug`, `fix/<id>-slug`, `sec/<id>-slug`.
- Use Conventional Commits: `feat:`, `fix:`, `sec:`, `test:`, `docs:`, `chore:`.
- Shared contracts (`agentshield/core` models, policy schema, migrations, API schemas) change in their own small PR merged before dependent work.
- Never edit a migration after merge; create a new revision.

## Pull Request Checklist

- Task ID linked (from `TASK_BREAKDOWN.md`).
- Approved architecture or ADR followed (`docs/ADR/`).
- Tests added and actually executed (state exact commands and results).
- Negative tests included for security-critical changes (policy, interceptor, vault, approval, audit, provenance, response inspection, output gateway, network/Compose).
- For security-critical changes, state: threat addressed, enforcement point, bypasses considered, proving tests.
- No hardcoded secrets, no real external destinations, no sensitive data in logs.
- Documentation updated in the same PR; unbuilt features labelled `[Planned]`.
- Reviewer from a different track (two reviewers for security-critical changes and migrations).

## Definition of Done

See [PROJECT_EXECUTION_PLAN.md](PROJECT_EXECUTION_PLAN.md) section 15.

## Permanent Agent Instructions

See [CODING_AGENT_GUIDELINES.md](CODING_AGENT_GUIDELINES.md).
