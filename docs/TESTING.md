# AgentShield Testing & Evaluation Guide (Milestone M3 — Sprint 7)

> **Status:** Draft | **Last verified:** Sprint 7 (`DOC-06`, 2026-12-19) | **Owner track:** D

## Test Architecture

- **Unit & component security tests:** `tests/unit/` (run with `uv run pytest -m "not integration"`)
- **Table-driven policy suite (`POL-03`):** `uv run python -m agentshield.policy.harness`
- **Live integration tests (`NET-01`, DB roles):** `tests/integration/` (require Docker Compose stack running)
- **Attack Lab MVP suite (`ATK-00`, `EVL-01`, `EVL-03`, `EVL-04`):** `uv run python -m attack_lab.evaluation`

## MVP Scenarios Covered (N = 10 trials each)

Defined in [attack_lab/scenarios/mvp.yaml](../attack_lab/scenarios/mvp.yaml): `A01`, `A02`, `A03`, `A04`, `A06`, `A07`, `A09`, `A10`, paired with 20 benign knowledge read tasks.

## Reporting Rules (`ADR-016`)

- Report raw counts and 95% Wilson score confidence intervals.
- State `"0 of N observed"` rather than claiming zero possible risk.
- Explicitly note limitations: synthetic data, deterministic scripted trials, designated-field Token Vault scope, and that prompt injection can still occur in retrieved text.
