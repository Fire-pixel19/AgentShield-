"""Operation idempotency tracking to prevent duplicate side effects on retries (IDM-01)."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any, Literal


@dataclass(frozen=True)
class IdempotencyRecord:
    idempotency_key: str
    status: Literal["in_progress", "completed", "failed"]
    result: Any = None


class IdempotencyStore:
    """Thread-safe idempotency registry keyed by caller operation key."""

    def __init__(self) -> None:
        self._records: dict[str, IdempotencyRecord] = {}
        self._lock = threading.Lock()

    def begin(self, key: str) -> tuple[bool, IdempotencyRecord]:
        """Claim an idempotency key. Returns (is_new, record)."""
        with self._lock:
            existing = self._records.get(key)
            if existing is not None:
                return False, existing
            rec = IdempotencyRecord(idempotency_key=key, status="in_progress")
            self._records[key] = rec
            return True, rec

    def complete(self, key: str, result: Any) -> IdempotencyRecord:
        with self._lock:
            rec = IdempotencyRecord(idempotency_key=key, status="completed", result=result)
            self._records[key] = rec
            return rec

    def fail(self, key: str, error: Any) -> IdempotencyRecord:
        with self._lock:
            rec = IdempotencyRecord(idempotency_key=key, status="failed", result=error)
            self._records[key] = rec
            return rec
