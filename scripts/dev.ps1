param(
    [Parameter(Position = 0)]
    [ValidateSet("setup", "lint", "typecheck", "policy-test", "test", "test-integration", "audit-deps", "check", "compose-config", "up", "down")]
    [string]$Task = "check"
)

$ErrorActionPreference = "Stop"

function Invoke-Step {
    param([scriptblock]$Command)
    & $Command
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

switch ($Task) {
    "setup" { Invoke-Step { uv sync --dev } }
    "lint" {
        Invoke-Step { uv run ruff check . }
        Invoke-Step { uv run ruff format --check . }
    }
    "typecheck" { Invoke-Step { uv run mypy agentshield apps mcp_servers attack_lab } }
    "policy-test" { Invoke-Step { uv run python -m agentshield.policy.harness } }
    "test" {
        Invoke-Step { uv run pytest -m "not integration" }
        Invoke-Step { uv run python -m agentshield.policy.harness }
    }
    "test-integration" { Invoke-Step { uv run pytest -m integration } }
    "audit-deps" { Invoke-Step { uv run pip-audit } }
    "check" {
        Invoke-Step { uv run ruff check . }
        Invoke-Step { uv run ruff format --check . }
        Invoke-Step { uv run mypy agentshield apps mcp_servers attack_lab }
        Invoke-Step { uv run pytest -m "not integration" }
    }
    "compose-config" { Invoke-Step { docker compose -f deployment/docker-compose.yml config --quiet } }
    "up" { Invoke-Step { docker compose -f deployment/docker-compose.yml up -d --build } }
    "down" { Invoke-Step { docker compose -f deployment/docker-compose.yml down } }
}
