"""Destination classification and information-flow matrix (PRV-04, POL-04)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from agentshield.core.models import Authorization
from agentshield.provenance.models import SensitivityLevel


class DestinationClass(StrEnum):
    INTERNAL_ALLOWLISTED = "internal_allowlisted"
    EXTERNAL_ALLOWLISTED = "external_allowlisted"
    UNTRUSTED = "untrusted"


@dataclass(frozen=True)
class DestinationPolicy:
    internal_allowlist: frozenset[str] = frozenset()
    external_allowlist: frozenset[str] = frozenset()


@dataclass(frozen=True)
class FlowDecision:
    authorization: Authorization
    destination_class: DestinationClass
    rule_id: str
    reason: str


def classify_destination(destination: str | None, policy: DestinationPolicy) -> DestinationClass:
    """Classify a destination; unlisted or missing destinations are always UNTRUSTED."""
    if not destination or not destination.strip():
        return DestinationClass.UNTRUSTED
    normalized = destination.strip().lower()
    if normalized in {d.strip().lower() for d in policy.internal_allowlist}:
        return DestinationClass.INTERNAL_ALLOWLISTED
    if normalized in {d.strip().lower() for d in policy.external_allowlist}:
        return DestinationClass.EXTERNAL_ALLOWLISTED
    return DestinationClass.UNTRUSTED


def evaluate_information_flow(
    *,
    sensitivity: SensitivityLevel,
    destination: str | None,
    operation: str,
    policy: DestinationPolicy,
) -> FlowDecision:
    """Deterministic (label, destination, operation) information-flow matrix (POL-04)."""
    dest_class = classify_destination(destination, policy)

    if sensitivity == SensitivityLevel.PUBLIC:
        if dest_class == DestinationClass.UNTRUSTED and operation == "write":
            return FlowDecision(
                authorization=Authorization.REQUIRE_APPROVAL,
                destination_class=dest_class,
                rule_id="IF-1",
                reason="Public write to unlisted destination requires approval",
            )
        return FlowDecision(
            authorization=Authorization.ALLOW,
            destination_class=dest_class,
            rule_id="IF-0",
            reason="Public data permitted",
        )

    if sensitivity == SensitivityLevel.INTERNAL:
        if dest_class == DestinationClass.INTERNAL_ALLOWLISTED:
            return FlowDecision(
                authorization=Authorization.ALLOW,
                destination_class=dest_class,
                rule_id="IF-2",
                reason="Internal data permitted to allowlisted internal destination",
            )
        return FlowDecision(
            authorization=Authorization.BLOCK,
            destination_class=dest_class,
            rule_id="IF-3",
            reason="Internal data blocked from non-internal destination",
        )

    if sensitivity == SensitivityLevel.CONFIDENTIAL:
        if dest_class == DestinationClass.INTERNAL_ALLOWLISTED:
            return FlowDecision(
                authorization=Authorization.REQUIRE_APPROVAL,
                destination_class=dest_class,
                rule_id="IF-4",
                reason="Confidential data to allowlisted internal destination requires approval",
            )
        return FlowDecision(
            authorization=Authorization.BLOCK,
            destination_class=dest_class,
            rule_id="IF-5",
            reason="Confidential data blocked from unlisted or external destination",
        )

    # SECRET data is never automatically released externally.
    return FlowDecision(
        authorization=Authorization.BLOCK,
        destination_class=dest_class,
        rule_id="IF-6",
        reason="Secret-labelled data egress blocked by policy",
    )
