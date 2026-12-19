"""Canonical JSON serialization and SHA-256 digest helpers."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any


def _json_default(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def canonical_json(data: Any) -> str:
    """Serialize data deterministically for hashing and signing."""
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=_json_default,
    )


def sha256_text(text: str) -> str:
    """Return lowercase hexadecimal SHA-256 digest of a UTF-8 string."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_canonical(data: Any) -> str:
    """Return lowercase hexadecimal SHA-256 digest of canonical JSON."""
    return sha256_text(canonical_json(data))
