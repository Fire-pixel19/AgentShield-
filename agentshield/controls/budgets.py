"""Resource budgets enforced per session inside the gateway (BUD-01)."""

from __future__ import annotations

import time
from dataclasses import dataclass


class BudgetExceededError(RuntimeError):
    """Raised when a session breaches step, tool-call, token, or wall-time limits."""

    def __init__(self, dimension: str, current: float, limit: float) -> None:
        super().__init__(f"Session budget exceeded on {dimension}: {current} > {limit}")
        self.dimension = dimension
        self.current = current
        self.limit = limit


@dataclass(frozen=True)
class BudgetConfig:
    max_steps: int = 20
    max_tool_calls: int = 15
    max_tokens: int = 50_000
    max_wall_seconds: float = 120.0


class _SessionUsage:
    def __init__(self, started_at: float) -> None:
        self.started_at = started_at
        self.steps = 0
        self.tool_calls = 0
        self.tokens = 0


class SessionBudgetTracker:
    """Tracks and enforces deterministic resource limits per session."""

    def __init__(self, config: BudgetConfig | None = None) -> None:
        self._config = config or BudgetConfig()
        self._sessions: dict[str, _SessionUsage] = {}

    def _get(self, session_id: str) -> _SessionUsage:
        usage = self._sessions.get(session_id)
        if usage is None:
            usage = _SessionUsage(started_at=time.monotonic())
            self._sessions[session_id] = usage
        return usage

    def consume(
        self,
        session_id: str,
        *,
        steps: int = 0,
        tool_calls: int = 0,
        tokens: int = 0,
    ) -> None:
        usage = self._get(session_id)
        elapsed = time.monotonic() - usage.started_at
        if elapsed > self._config.max_wall_seconds:
            raise BudgetExceededError("wall_seconds", elapsed, self._config.max_wall_seconds)
        if usage.steps + steps > self._config.max_steps:
            raise BudgetExceededError("steps", usage.steps + steps, self._config.max_steps)
        if usage.tool_calls + tool_calls > self._config.max_tool_calls:
            raise BudgetExceededError(
                "tool_calls", usage.tool_calls + tool_calls, self._config.max_tool_calls
            )
        if usage.tokens + tokens > self._config.max_tokens:
            raise BudgetExceededError("tokens", usage.tokens + tokens, self._config.max_tokens)

        usage.steps += steps
        usage.tool_calls += tool_calls
        usage.tokens += tokens
