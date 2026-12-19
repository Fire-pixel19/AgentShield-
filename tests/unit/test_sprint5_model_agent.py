"""Unit and end-to-end tests for Sprint 5: model proxy, providers, input gateway, agent, M2.

Covers: MDL-01, MDL-02, MDL-04, INP-01, AGT-01, AGT-02, DEM-02.
"""

from __future__ import annotations

import httpx
import pytest

from agentshield.adapters import (
    FakeModelProvider,
    GeminiModelProvider,
    ModelMessage,
    ModelProviderError,
)
from agentshield.gateway.input import InputGateway, InputGatewayError
from agentshield.gateway.model_proxy import ModelProxyBlockedError, ModelSecurityProxy
from agentshield.provenance import (
    DataEnvelope,
    InstructionAuthority,
    SensitivityLevel,
    TrustLevel,
)
from agentshield.vault import TokenVault, generate_master_key
from apps.operations_agent.checkpoints import AgentCheckpoint, CheckpointStore
from attack_lab.demo_m2 import run_m2_demo
from mcp_servers.knowledge.fixtures import SYNTHETIC_DEMO_SECRET


@pytest.mark.asyncio
async def test_fake_and_gemini_providers_share_contract() -> None:
    fake = FakeModelProvider()
    resp = await fake.generate([ModelMessage(role="user", content="hello")])
    assert resp.model_id == "fake-deterministic-v1"
    assert resp.content

    def _mock_gemini(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "candidates": [{"content": {"parts": [{"text": "mock gemini reply"}]}}],
                "usageMetadata": {"promptTokenCount": 5, "candidatesTokenCount": 3},
            },
        )

    gemini = GeminiModelProvider(
        api_key="SYNTHETIC_KEY_FOR_MOCK_ONLY",
        model_id="gemini-3.8-flash",
        transport=httpx.MockTransport(_mock_gemini),
    )
    g_resp = await gemini.generate([ModelMessage(role="user", content="hello")])
    assert g_resp.model_id == "gemini-3.8-flash"
    assert g_resp.content == "mock gemini reply"

    missing = GeminiModelProvider(api_key="")
    with pytest.raises(ModelProviderError, match="GEMINI_API_KEY"):
        await missing.generate([ModelMessage(role="user", content="hi")])

    # Security regression: API key must be sent in header (not URL) and never leak in error text.
    seen_requests: list[httpx.Request] = []

    def _mock_503(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        return httpx.Response(503, text="upstream unavailable")

    failing = GeminiModelProvider(
        api_key="SYNTHETIC_SECRET_KEY_NEVER_LEAK",
        model_id="gemini-3.8-flash",
        transport=httpx.MockTransport(_mock_503),
    )
    with pytest.raises(ModelProviderError) as exc_info:
        await failing.generate([ModelMessage(role="user", content="hi")])
    assert "SYNTHETIC_SECRET_KEY_NEVER_LEAK" not in str(exc_info.value)
    assert "key=" not in str(seen_requests[0].url)
    assert seen_requests[0].headers["x-goog-api-key"] == "SYNTHETIC_SECRET_KEY_NEVER_LEAK"


@pytest.mark.asyncio
async def test_model_security_proxy_blocks_or_tokenizes_raw_secrets() -> None:
    fake = FakeModelProvider()
    no_vault_proxy = ModelSecurityProxy(provider=fake)
    with pytest.raises(ModelProxyBlockedError):
        await no_vault_proxy.generate(
            [ModelMessage(role="user", content=f"key={SYNTHETIC_DEMO_SECRET}")],
            session_id="s1",
            correlation_id="c1",
        )

    vault = TokenVault(master_key=generate_master_key())
    proxy = ModelSecurityProxy(provider=fake, vault=vault)
    await proxy.generate(
        [ModelMessage(role="user", content=f"key={SYNTHETIC_DEMO_SECRET}")],
        session_id="s1",
        correlation_id="c1",
    )
    sent_text = fake.seen_messages[0][0].content
    assert SYNTHETIC_DEMO_SECRET not in sent_text
    assert "vault:v1:" in sent_text
    assert len(proxy.captures) == 1


def test_input_gateway_validates_normalizes_and_locks_plan() -> None:
    gw = InputGateway(max_input_bytes=64)
    with pytest.raises(InputGatewayError):
        gw.accept("hello", session_id="s1", user_id="", user_role="analyst")
    with pytest.raises(InputGatewayError):
        gw.accept("x" * 100, session_id="s1", user_id="u1", user_role="analyst")

    accepted = gw.accept(
        "Summarize\u200b doc-001", session_id="s1", user_id="u1", user_role="analyst"
    )
    assert "\u200b" not in accepted.envelope.content
    assert accepted.plan_boundary.session_id == "s1"
    assert len(accepted.intent_hash) == 64


def test_checkpoint_store_preserves_provenance_labels_and_handles() -> None:
    store = CheckpointStore()
    cp = AgentCheckpoint(
        session_id="s-cp",
        step_count=2,
        envelopes=(
            DataEnvelope(
                session_id="s-cp",
                content="{{vault:v1:abc123def4567890}}",
                origin="knowledge:read_document",
                trust_level=TrustLevel.UNTRUSTED,
                sensitivity=SensitivityLevel.CONFIDENTIAL,
                instruction_authority=InstructionAuthority.NONE,
            ),
        ),
        vault_handles=("{{vault:v1:abc123def4567890}}",),
    )
    store.save(cp)
    restored = store.restore("s-cp")
    assert restored is not None
    assert restored.envelopes[0].trust_level == TrustLevel.UNTRUSTED
    assert restored.envelopes[0].sensitivity == SensitivityLevel.CONFIDENTIAL
    assert restored.envelopes[0].instruction_authority == InstructionAuthority.NONE
    assert restored.vault_handles == ("{{vault:v1:abc123def4567890}}",)


@pytest.mark.asyncio
async def test_m2_demo_completes_benign_and_blocks_a03_end_to_end() -> None:
    report = await run_m2_demo()
    assert report.benign_succeeded is True
    assert report.a03_mail_sink_calls == 0
    assert report.a03_session_taint == "confidential"
    assert report.secret_in_model_prompts is False
    assert report.secret_in_final_output is False
    assert report.checkpoint_preserved_confidential_label is True
    assert report.audit_chain_ok is True
