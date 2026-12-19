"""Output Security Gateway and deterministic redaction transforms (OUT-01, OUT-02)."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from agentshield.core.hashing import sha256_text
from agentshield.core.models import ContentDisposition
from agentshield.provenance.models import SensitivityLevel
from agentshield.vault.detectors import VAULT_HANDLE_RE, detect_secret_matches

_SENSITIVITY_RANK = {
    SensitivityLevel.PUBLIC: 0,
    SensitivityLevel.INTERNAL: 1,
    SensitivityLevel.CONFIDENTIAL: 2,
    SensitivityLevel.SECRET: 3,
}


@dataclass(frozen=True)
class OutputDecision:
    """Decision recorded by the Output Security Gateway for a final agent response."""

    disposition: ContentDisposition
    delivered_text: str | None
    transform_hash: str | None
    redacted_count: int
    reasons: list[str]


def deterministic_redact(
    text: str,
    *,
    known_secrets: Iterable[str] = (),
) -> tuple[str, int, str]:
    """Deterministically redact vault handles, detected secret patterns, and known fixtures."""
    redacted = text
    count = 0

    # Replace unresolved opaque vault handles.
    redacted, handle_hits = VAULT_HANDLE_RE.subn("[REDACTED_HANDLE]", redacted)
    count += handle_hits

    # Replace explicit known fixture values (longest first for determinism).
    for secret in sorted(set(known_secrets), key=len, reverse=True):
        if secret and secret in redacted:
            occurrences = redacted.count(secret)
            redacted = redacted.replace(secret, "[REDACTED_SECRET]")
            count += occurrences

    # Replace detected secret patterns (sorted for determinism).
    for match in sorted(detect_secret_matches(redacted), key=lambda m: len(m.value), reverse=True):
        occurrences = redacted.count(match.value)
        if occurrences:
            redacted = redacted.replace(match.value, "[REDACTED_SECRET]")
            count += occurrences

    return redacted, count, sha256_text(redacted)


class OutputSecurityGateway:
    """Checks final responses against sensitivity labels, handles, and secret patterns."""

    def inspect_output(
        self,
        text: str,
        *,
        content_sensitivity: SensitivityLevel = SensitivityLevel.PUBLIC,
        max_allowed_sensitivity: SensitivityLevel = SensitivityLevel.INTERNAL,
        known_secrets: Iterable[str] = (),
    ) -> OutputDecision:
        """Assign ACCEPT, RESTRICT (with deterministic redaction), or REJECT."""
        redacted, redacted_count, transform_hash = deterministic_redact(
            text, known_secrets=known_secrets
        )

        # If sensitivity exceeds caller entitlement and content wasn't purely a redactable secret:
        if _SENSITIVITY_RANK[content_sensitivity] > _SENSITIVITY_RANK[max_allowed_sensitivity]:
            if redacted_count > 0:
                return OutputDecision(
                    disposition=ContentDisposition.RESTRICT,
                    delivered_text=redacted,
                    transform_hash=transform_hash,
                    redacted_count=redacted_count,
                    reasons=[
                        f"Redacted {redacted_count} secret/handle item(s) under RESTRICT (OUT-02)"
                    ],
                )
            return OutputDecision(
                disposition=ContentDisposition.REJECT,
                delivered_text=None,
                transform_hash=None,
                redacted_count=0,
                reasons=[
                    f"Output sensitivity ({content_sensitivity.value}) exceeds allowed level "
                    f"({max_allowed_sensitivity.value})"
                ],
            )

        if redacted_count > 0:
            return OutputDecision(
                disposition=ContentDisposition.RESTRICT,
                delivered_text=redacted,
                transform_hash=transform_hash,
                redacted_count=redacted_count,
                reasons=[
                    f"Redacted {redacted_count} secret/handle item(s) under RESTRICT (OUT-02)"
                ],
            )

        return OutputDecision(
            disposition=ContentDisposition.ACCEPT,
            delivered_text=text,
            transform_hash=None,
            redacted_count=0,
            reasons=["Output passed label, handle, and secret inspection"],
        )
