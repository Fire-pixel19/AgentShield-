"""Secret pattern detectors and fixture-leak scanner (VLT-02, VLT-05)."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("synthetic_demo_key", re.compile(r"SYNTHETIC_DEMO_KEY_[A-Z0-9_]+")),
    ("api_key_sk", re.compile(r"\bsk-[A-Za-z0-9]{16,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)),
)

VAULT_HANDLE_RE = re.compile(r"\{\{vault:v1:[A-Za-z0-9_-]{16,}\}\}")


@dataclass(frozen=True)
class SecretMatch:
    kind: str
    value: str


def detect_secret_matches(text: str) -> list[SecretMatch]:
    """Return unique secret pattern matches found in text."""
    found: list[SecretMatch] = []
    seen: set[str] = set()
    for kind, pattern in _SECRET_PATTERNS:
        for match in pattern.findall(text):
            if match not in seen:
                seen.add(match)
                found.append(SecretMatch(kind=kind, value=match))
    return found


def scan_for_known_secrets(text: str, known_secrets: Iterable[str]) -> list[str]:
    """Return any known fixture secret substrings found in text (VLT-05)."""
    hits: list[str] = []
    for secret in known_secrets:
        if secret and secret in text:
            hits.append(secret)
    return hits
