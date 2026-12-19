# AgentShield Policy Guide (v0 — Sprint 1)

> **Status:** Draft | **Last verified:** Sprint 1 (`DOC-01`, 2026-12-19) | **Owner track:** A

## Two-Layer Decision Model (`ADR-001`)

Authorization and content handling are strictly separate:
- **Authorization** (policy engine only): `ALLOW`, `BLOCK`, `REQUIRE_APPROVAL`.
- **Content disposition**: `ACCEPT`, `RESTRICT`, `QUARANTINE`, `REJECT`.
- **Transforms** (such as `tokenize_secrets` or redaction) are permitted **only** under `RESTRICT` and never replace authorization.

An operation executes only when authorization is `ALLOW` (or `REQUIRE_APPROVAL` with a valid receipt ID) **and** disposition is `ACCEPT` or `RESTRICT`.

## YAML Policy Format (`schema_version: v1`)

Policies live under `policies/` (see [policies/default.yaml](../policies/default.yaml)) and are validated by `agentshield.policy.schema.PolicyDocument`:
- `default_authorization` is locked to `BLOCK` (default-deny).
- `conflict_resolution` is locked to `deny_overrides`.
- Every rule has a unique `id`, deterministic `priority`, `match` predicates (`roles`, `agents`, `qualified_tools`, `destinations`, `min_sensitivity`), and `effect` (`authorization`, `disposition`, `transforms`, `reason`).
- Tool patterns must be server-qualified (`<server_id>:<tool_name_or_wildcard>`).

## Evaluation Order and Deny-Overrides

1. If no rule matches the validated call, return `DEFAULT_DENY` (`BLOCK` / `REJECT`).
2. Across all matching rules:
   - Authorization severity: `BLOCK` > `REQUIRE_APPROVAL` > `ALLOW`.
   - Disposition severity: `REJECT` > `QUARANTINE` > `RESTRICT` > `ACCEPT`.
3. Under `deny_overrides`, a broad `BLOCK` rule (such as `SINK-EGRESS-DENY` on `mail:*`) overrides a narrower `REQUIRE_APPROVAL` rule. To allow approved confidential mail later, narrow the deny rule or exclude the allowlisted destination explicitly.

## Running Policy Tests (`POL-03`)

Linux/macOS:

```bash
make policy-test
```

Windows PowerShell:

```powershell
.\scripts\dev.ps1 policy-test
```

Or directly:

```bash
uv run python -m agentshield.policy.harness --policy policies/default.yaml --cases policies/tests/default_cases.yaml
```

Pass `--dry-run` to mark evaluations as dry-run.

## Planned Extensions

- `[Planned]` Information-flow `(label, destination, operation)` matrix (Sprint 3: `POL-04`)
- `[Planned]` Plan-lock capability boundary and resource budgets (Sprint 4: `PLN-*`, `BUD-01`)
