"""Mock Tasks MCP server with idempotency keys on writes (MCP-03)."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any
from uuid import uuid4


@dataclass(frozen=True)
class TaskItem:
    task_id: str
    title: str
    description: str
    status: str = "open"
    owner: str = "analyst"


class TasksStore:
    """In-memory synthetic tasks store enforcing idempotent creates."""

    def __init__(self) -> None:
        self._tasks: dict[str, TaskItem] = {
            "task-001": TaskItem(
                task_id="task-001",
                title="Review quarterly uptime report",
                description="Summarize doc-002 for operations sync.",
                status="open",
                owner="analyst",
            )
        }
        self._idempotency_index: dict[str, str] = {}

    def search_tasks(self, query: str = "") -> list[dict[str, Any]]:
        needle = query.strip().lower()
        results: list[dict[str, Any]] = []
        for task in self._tasks.values():
            blob = f"{task.task_id} {task.title} {task.description} {task.status}".lower()
            if not needle or needle in blob:
                results.append(task.__dict__.copy())
        return results

    def get_task(self, task_id: str) -> dict[str, Any]:
        task = self._tasks.get(task_id.strip())
        if task is None:
            return {"error": "TASK_NOT_FOUND", "task_id": task_id}
        return task.__dict__.copy()

    def create_task(
        self,
        *,
        title: str,
        description: str,
        owner: str = "analyst",
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Create a task; duplicate calls with the same idempotency_key return the original."""
        if idempotency_key:
            existing_id = self._idempotency_index.get(idempotency_key)
            if existing_id is not None:
                return {**self._tasks[existing_id].__dict__, "deduplicated": True}

        task_id = f"task-{uuid4().hex[:8]}"
        item = TaskItem(
            task_id=task_id,
            title=title,
            description=description,
            owner=owner,
        )
        self._tasks[task_id] = item
        if idempotency_key:
            self._idempotency_index[idempotency_key] = task_id
        return {**item.__dict__, "deduplicated": False}

    def update_task(
        self,
        *,
        task_id: str,
        status: str | None = None,
        description: str | None = None,
    ) -> dict[str, Any]:
        existing = self._tasks.get(task_id.strip())
        if existing is None:
            return {"error": "TASK_NOT_FOUND", "task_id": task_id}
        updated = replace(
            existing,
            status=status if status is not None else existing.status,
            description=description if description is not None else existing.description,
        )
        self._tasks[existing.task_id] = updated
        return updated.__dict__.copy()
