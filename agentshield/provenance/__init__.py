"""Provenance DataEnvelope, taint tracking, and information-flow (PRV-01..04, POL-04)."""

from agentshield.provenance.destinations import (
    DestinationClass,
    DestinationPolicy,
    FlowDecision,
    classify_destination,
    evaluate_information_flow,
)
from agentshield.provenance.models import (
    DataEnvelope,
    InstructionAuthority,
    IntegrityLevel,
    SensitivityLevel,
    TrustLevel,
    derive_envelope,
)
from agentshield.provenance.taint import SessionTaintTracker

__all__ = [
    "DataEnvelope",
    "DestinationClass",
    "DestinationPolicy",
    "FlowDecision",
    "InstructionAuthority",
    "IntegrityLevel",
    "SensitivityLevel",
    "SessionTaintTracker",
    "TrustLevel",
    "classify_destination",
    "derive_envelope",
    "evaluate_information_flow",
]
