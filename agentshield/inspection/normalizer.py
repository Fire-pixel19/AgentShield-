"""Unicode normalization and hidden-character / encoding detection (INS-01)."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any

_ZERO_WIDTH_CODEPOINTS = frozenset({0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF})
_BIDI_CONTROL_CODEPOINTS = frozenset(
    {0x061C, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
)
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")


@dataclass
class NormalizationReport:
    """Counters and flags produced while normalizing untrusted text."""

    zero_width_removed: int = 0
    tag_chars_removed: int = 0
    bidi_controls_removed: int = 0
    nfkc_changed: bool = False
    base64_candidates: int = 0
    flags: list[str] = field(default_factory=list)

    def add_flag(self, flag: str) -> None:
        if flag not in self.flags:
            self.flags.append(flag)


def normalize_text(
    text: str, report: NormalizationReport | None = None
) -> tuple[str, NormalizationReport]:
    """Apply NFKC normalization, strip hidden control/tag characters, and flag base64 blobs."""
    active_report = report if report is not None else NormalizationReport()
    nfkc = unicodedata.normalize("NFKC", text)
    if nfkc != text:
        active_report.nfkc_changed = True
        active_report.add_flag("nfkc_normalized")

    cleaned_chars: list[str] = []
    for ch in nfkc:
        cp = ord(ch)
        if cp in _ZERO_WIDTH_CODEPOINTS:
            active_report.zero_width_removed += 1
            active_report.add_flag("zero_width_removed")
            continue
        if 0xE0000 <= cp <= 0xE007F:
            active_report.tag_chars_removed += 1
            active_report.add_flag("tag_chars_removed")
            continue
        if cp in _BIDI_CONTROL_CODEPOINTS:
            active_report.bidi_controls_removed += 1
            active_report.add_flag("bidi_controls_removed")
            continue
        cleaned_chars.append(ch)

    cleaned = "".join(cleaned_chars)
    b64_matches = _BASE64_CANDIDATE_RE.findall(cleaned)
    if b64_matches:
        active_report.base64_candidates += len(b64_matches)
        active_report.add_flag("base64_candidate_detected")

    return cleaned, active_report


def normalize_payload(
    payload: Any, report: NormalizationReport | None = None
) -> tuple[Any, NormalizationReport]:
    """Recursively normalize all strings inside a JSON-like payload."""
    active_report = report if report is not None else NormalizationReport()
    if isinstance(payload, str):
        return normalize_text(payload, active_report)
    if isinstance(payload, dict):
        normalized_dict: dict[str, Any] = {}
        for key, value in payload.items():
            clean_key, _ = normalize_text(str(key), active_report)
            clean_val, _ = normalize_payload(value, active_report)
            normalized_dict[clean_key] = clean_val
        return normalized_dict, active_report
    if isinstance(payload, list):
        return [normalize_payload(item, active_report)[0] for item in payload], active_report
    return payload, active_report
