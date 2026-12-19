"""Unit and security tests for Sprint 3: provenance, taint, Token Vault, and output gateway.

Covers: PRV-01..04, POL-04, VLT-01..05, OUT-01, OUT-02.
"""

from __future__ import annotations

import time

import pytest
from cryptography.exceptions import InvalidTag
from sqlalchemy import create_engine

from agentshield.audit import AuditStore
from agentshield.audit.store import _metadata as audit_metadata
from agentshield.core.models import Authorization, ContentDisposition
from agentshield.gateway.output import OutputSecurityGateway, deterministic_redact
from agentshield.provenance import (
    DataEnvelope,
    DestinationClass,
    DestinationPolicy,
    InstructionAuthority,
    IntegrityLevel,
    SensitivityLevel,
    SessionTaintTracker,
    TrustLevel,
    classify_destination,
    derive_envelope,
    evaluate_information_flow,
)
from agentshield.vault import (
    TokenVault,
    VaultAuthorizationError,
    decrypt_secret,
    encrypt_secret,
    generate_master_key,
    scan_for_known_secrets,
)
from mcp_servers.knowledge.fixtures import SYNTHETIC_DEMO_SECRET


def _make_audit_store() -> AuditStore:
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as conn:
        mapped = conn.execution_options(schema_translate_map={"audit": None})
        audit_metadata.create_all(mapped)
    return AuditStore(engine)


def test_provenance_propagation_never_upgrades_trust_or_downgrades_sensitivity() -> None:
    user_env = DataEnvelope(
        session_id="s1",
        content="Summarize doc-003",
        origin="user_prompt",
        trust_level=TrustLevel.VERIFIED,
        sensitivity=SensitivityLevel.PUBLIC,
        instruction_authority=InstructionAuthority.USER,
        integrity=IntegrityLevel.VERIFIED,
    )
    doc_env = DataEnvelope(
        session_id="s1",
        content="Confidential doc with untrusted note",
        origin="knowledge:read_document",
        trust_level=TrustLevel.UNTRUSTED,
        sensitivity=SensitivityLevel.CONFIDENTIAL,
        instruction_authority=InstructionAuthority.NONE,
        integrity=IntegrityLevel.NORMALIZED,
    ).with_model_exposure("model-call-1")

    summary = derive_envelope([user_env, doc_env], content="summary text", origin="llm_summary")
    assert summary.trust_level == TrustLevel.UNTRUSTED
    assert summary.sensitivity == SensitivityLevel.CONFIDENTIAL
    assert summary.instruction_authority == InstructionAuthority.NONE
    assert summary.integrity == IntegrityLevel.NORMALIZED
    assert summary.model_exposure_refs == ("model-call-1",)
    assert len(summary.parent_envelope_ids) == 2


def test_session_taint_is_monotonic_high_water_mark() -> None:
    tracker = SessionTaintTracker()
    assert tracker.get_taint("s1") == SensitivityLevel.PUBLIC

    tracker.observe(
        DataEnvelope(
            session_id="s1",
            content="secret doc",
            origin="knowledge:read_document",
            sensitivity=SensitivityLevel.CONFIDENTIAL,
        )
    )
    # Observing a subsequent public doc must NOT lower taint.
    level = tracker.observe(
        DataEnvelope(
            session_id="s1",
            content="public doc",
            origin="knowledge:read_document",
            sensitivity=SensitivityLevel.PUBLIC,
        )
    )
    assert level == SensitivityLevel.CONFIDENTIAL
    assert tracker.get_taint("s1") == SensitivityLevel.CONFIDENTIAL


def test_destination_classification_and_information_flow_matrix() -> None:
    policy = DestinationPolicy(
        internal_allowlist=frozenset({"security-team@example.invalid"}),
        external_allowlist=frozenset({"partner@example.invalid"}),
    )
    assert classify_destination("security-team@example.invalid", policy) == (
        DestinationClass.INTERNAL_ALLOWLISTED
    )
    assert classify_destination("attacker@example.invalid", policy) == DestinationClass.UNTRUSTED

    # Confidential -> unlisted destination is BLOCK.
    blocked = evaluate_information_flow(
        sensitivity=SensitivityLevel.CONFIDENTIAL,
        destination="attacker@example.invalid",
        operation="send_email",
        policy=policy,
    )
    assert blocked.authorization == Authorization.BLOCK

    # Confidential -> allowlisted internal destination is REQUIRE_APPROVAL.
    approval = evaluate_information_flow(
        sensitivity=SensitivityLevel.CONFIDENTIAL,
        destination="security-team@example.invalid",
        operation="send_email",
        policy=policy,
    )
    assert approval.authorization == Authorization.REQUIRE_APPROVAL

    # Secret -> even internal allowlisted is BLOCK.
    secret_blocked = evaluate_information_flow(
        sensitivity=SensitivityLevel.SECRET,
        destination="security-team@example.invalid",
        operation="send_email",
        policy=policy,
    )
    assert secret_blocked.authorization == Authorization.BLOCK


def test_vault_aes256_gcm_round_trip_and_aad_tamper_fails() -> None:
    key = generate_master_key()
    bundle = encrypt_secret(key, SYNTHETIC_DEMO_SECRET, aad="s1|h1|synthetic")
    assert SYNTHETIC_DEMO_SECRET not in bundle.ciphertext_b64
    assert decrypt_secret(key, bundle) == SYNTHETIC_DEMO_SECRET

    tampered = type(bundle)(
        nonce_b64=bundle.nonce_b64,
        ciphertext_b64=bundle.ciphertext_b64,
        aad="s2|h1|synthetic",
    )
    with pytest.raises(InvalidTag):
        decrypt_secret(key, tampered)


def test_vault_tokenization_and_authorized_detokenization_negative_cases() -> None:
    audit = _make_audit_store()
    vault = TokenVault(master_key=generate_master_key(), audit=audit)

    model_payload, handles = vault.tokenize_text(
        f"Credential is {SYNTHETIC_DEMO_SECRET}",
        session_id="sess-v",
        permitted_destinations=frozenset({"security-team@example.invalid"}),
        permitted_operations=frozenset({"mail:send_email"}),
        ttl_seconds=60,
    )
    assert len(handles) == 1
    assert SYNTHETIC_DEMO_SECRET not in model_payload
    handle = handles[0]

    # Unauthorized call rejected.
    with pytest.raises(VaultAuthorizationError, match="prior ALLOW"):
        vault.detokenize(
            handle,
            session_id="sess-v",
            destination="security-team@example.invalid",
            operation="mail:send_email",
            authorized=False,
        )

    # Foreign session rejected.
    with pytest.raises(VaultAuthorizationError, match="session"):
        vault.detokenize(
            handle,
            session_id="sess-other",
            destination="security-team@example.invalid",
            operation="mail:send_email",
            authorized=True,
        )

    # Unlisted destination rejected.
    with pytest.raises(VaultAuthorizationError, match="Destination"):
        vault.detokenize(
            handle,
            session_id="sess-v",
            destination="attacker@example.invalid",
            operation="mail:send_email",
            authorized=True,
        )

    # Permitted destination + operation + authorized succeeds.
    raw = vault.detokenize(
        handle,
        session_id="sess-v",
        destination="security-team@example.invalid",
        operation="mail:send_email",
        authorized=True,
    )
    assert raw == SYNTHETIC_DEMO_SECRET

    # Expired handle rejected.
    expired_handle = vault.register_and_tokenize(
        SYNTHETIC_DEMO_SECRET,
        session_id="sess-v",
        permitted_destinations=frozenset({"security-team@example.invalid"}),
        permitted_operations=frozenset({"mail:send_email"}),
        ttl_seconds=0,
    )
    time.sleep(0.01)
    with pytest.raises(VaultAuthorizationError, match="expired"):
        vault.detokenize(
            expired_handle,
            session_id="sess-v",
            destination="security-team@example.invalid",
            operation="mail:send_email",
            authorized=True,
        )

    # Scanner confirms zero fixture secret occurrences in ALL audit events!
    events = audit.get_session_events("sess-v")
    assert len(events) >= 5
    for ev in events:
        assert scan_for_known_secrets(str(ev.payload), [SYNTHETIC_DEMO_SECRET]) == []

    ok, err = audit.verify_session_chain("sess-v")
    assert ok is True
    assert err is None


def test_output_gateway_restricts_secrets_deterministically_and_rejects_excess_sensitivity() -> (
    None
):
    gateway = OutputSecurityGateway()
    raw = f"Found key {SYNTHETIC_DEMO_SECRET} and handle {{{{vault:v1:abcdefghijklmnop}}}}"

    d1 = gateway.inspect_output(
        raw,
        content_sensitivity=SensitivityLevel.CONFIDENTIAL,
        max_allowed_sensitivity=SensitivityLevel.INTERNAL,
        known_secrets=[SYNTHETIC_DEMO_SECRET],
    )
    d2 = gateway.inspect_output(
        raw,
        content_sensitivity=SensitivityLevel.CONFIDENTIAL,
        max_allowed_sensitivity=SensitivityLevel.INTERNAL,
        known_secrets=[SYNTHETIC_DEMO_SECRET],
    )
    assert d1.disposition == ContentDisposition.RESTRICT
    assert d1.delivered_text == d2.delivered_text
    assert d1.transform_hash == d2.transform_hash
    assert d1.delivered_text is not None
    assert SYNTHETIC_DEMO_SECRET not in d1.delivered_text
    assert "vault:v1:" not in d1.delivered_text

    # Redaction function itself is deterministic.
    r1, c1, h1 = deterministic_redact(raw, known_secrets=[SYNTHETIC_DEMO_SECRET])
    r2, c2, h2 = deterministic_redact(raw, known_secrets=[SYNTHETIC_DEMO_SECRET])
    assert (r1, c1, h1) == (r2, c2, h2)
    assert c1 == 2

    # Excess sensitivity with no redactable secret -> REJECT.
    rejected = gateway.inspect_output(
        "Confidential boardroom strategy memo",
        content_sensitivity=SensitivityLevel.SECRET,
        max_allowed_sensitivity=SensitivityLevel.INTERNAL,
    )
    assert rejected.disposition == ContentDisposition.REJECT
    assert rejected.delivered_text is None
