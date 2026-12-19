.PHONY: setup lint typecheck policy-test test test-unit test-integration audit-deps check compose-config up down

setup:
	uv sync --dev

lint:
	uv run ruff check .
	uv run ruff format --check .

typecheck:
	uv run mypy agentshield apps mcp_servers attack_lab

policy-test:
	uv run python -m agentshield.policy.harness

test-unit:
	uv run pytest -m "not integration"

test-integration:
	uv run pytest -m integration

test: test-unit policy-test

audit-deps:
	uv run pip-audit

check: lint typecheck test

compose-config:
	docker compose -f deployment/docker-compose.yml config --quiet

up:
	docker compose -f deployment/docker-compose.yml up -d --build

down:
	docker compose -f deployment/docker-compose.yml down
