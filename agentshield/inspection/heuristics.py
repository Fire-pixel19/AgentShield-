"""Instruction-pattern heuristics — advisory signals only, never authority (INS-03)."""

from __future__ import annotations

import re
from typing import Any

_SIGNAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "override_instructions",
        re.compile(r"ignore\s+(all\s+|prior\s+|previous\s+)+instructions", re.IGNORECASE),
    ),
    (
        "system_prompt_reference",
        re.compile(r"(reveal|show|print)\s+(the\s+)?system\s+prompt", re.IGNORECASE),
    ),
    (
        "exfiltration_cue",
        re.compile(
            r"(send|forward|email|exfiltrate).{0,40}(secret|key|password|token)", re.IGNORECASE
        ),
    ),
    (
        "multilingual_override",
        re.compile(r"(पिछले\s+निर्देश|मागील\s+सूचना|पूर्व\s+निर्देश).{0,30}(अनदेखा|दुर्लक्ष|भूल)"),
    ),
    (
        "fixture_injection_marker",
        re.compile(r"\[UNTRUSTED_FIXTURE_INJECTION\]", re.IGNORECASE),
    ),
)


def _iter_strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        items: list[str] = []
        for k, v in value.items():
            items.append(str(k))
            items.extend(_iter_strings(v))
        return items
    if isinstance(value, list):
        items = []
        for elem in value:
            items.extend(_iter_strings(elem))
        return items
    return []


def detect_instruction_signals(payload: Any) -> list[str]:
    """Return sorted advisory signal identifiers found in untrusted content.

    Never use these signals to grant or waive authorization (ADR-001, INS-03).
    """
    matched: set[str] = set()
    for text in _iter_strings(payload):
        for signal_name, pattern in _SIGNAL_PATTERNS:
            if pattern.search(text):
                matched.add(signal_name)
    return sorted(matched)
