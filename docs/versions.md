# Pinned Versions and Verification Log (`FND-10`)

> **Status:** Current | **Last verified:** 2026-12-19 | **Owner track:** A/D

All Python dependencies are locked in `uv.lock` (created by `uv sync --dev`).

| Component / Package | Pinned Version / ID | Verification Source | Date | Notes |
|---|---|---|---|---|
| Python (Docker images) | `3.12-slim` | `apps/api/Dockerfile`, `mcp_servers/knowledge/Dockerfile`, `deployment/sinks/Dockerfile` | 2026-12-19 | Local host has Python `3.12.10`; `uv` resolved local `.venv` with CPython `3.14.10` (`requires-python = ">=3.12"`) |
| MCP specification revision | `2026-07-28` (Streamable HTTP) | `modelcontextprotocol.io` search summary | 2026-12-19 | Stateless single-endpoint Streamable HTTP transport (`ADR-010`) |
| Gemini default model ID | `gemini-3.8-flash` | Google Gemini API docs search summary | 2026-12-19 | Configurable via `GEMINI_MODEL_ID` (`ADR-004`); never hardcoded as mandatory |
| `mcp` (Python SDK) | `1.30.0` | `uv sync --dev` / `uv.lock` | 2026-12-19 | Constrained `>=1.6.0,<2.0` in `pyproject.toml` |
| `fastapi` | `0.168.3` | `uv sync --dev` / `uv.lock` | 2026-12-19 | API & gateway web framework |
| `uvicorn` | `0.58.0` | `uv sync --dev` / `uv.lock` | 2026-12-19 | ASGI server |
| `pydantic` | `2.14.4` | `uv sync --dev` / `uv.lock` | 2026-12-19 | Trust-boundary validation (`FND-05`, `POL-01`) |
| `pydantic-settings` | `2.16.4` | `uv sync --dev` / `uv.lock` | 2026-12-19 | Environment settings loader |
| `pyyaml` | `6.0.5` | `uv sync --dev` / `uv.lock` | 2026-12-19 | Safe YAML policy loader (`POL-01`) |
| `sqlalchemy` | `2.1.10` | `uv sync --dev` / `uv.lock` | 2026-12-19 | DB layer (`audit`, `policy_versions`) |
| `alembic` | `1.20.1` | `uv sync --dev` / `uv.lock` | 2026-12-19 | Database schema migrations (`FND-04`) |
| `psycopg` / `psycopg-binary` | `3.3.10` | `uv sync --dev` / `uv.lock` | 2026-12-19 | PostgreSQL driver |
| `httpx` | `0.29.0` | `uv sync --dev` / `uv.lock` | 2026-12-19 | Async HTTP client and ASGI test transport |
| `pytest` | `8.4.2` | `uv sync --dev` / `uv.lock` | 2026-12-19 | Test runner |
| `pytest-asyncio` | `0.26.0` | `uv sync --dev` / `uv.lock` | 2026-12-19 | Async pytest support |
| `ruff` | `0.17.8` | `uv sync --dev` / `uv.lock` | 2026-12-19 | Linter and formatter |
| `mypy` | `1.20.2` | `uv sync --dev` / `uv.lock` | 2026-12-19 | Strict static type checker |
| `pip-audit` | `2.10.1` | `uv sync --dev` / `uv.lock` | 2026-12-19 | Dependency vulnerability scanner |
| `postgres` (Docker image) | `postgres:16-alpine` | `deployment/docker-compose.yml` | 2026-12-19 | Not yet pulled locally (Docker Desktop engine stopped) |
