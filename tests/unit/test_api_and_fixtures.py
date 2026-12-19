"""Unit/ASGI tests for API health, mock Knowledge MCP, mock sinks, and baseline leak."""

from __future__ import annotations

import httpx
import pytest

from apps.api.main import app as api_app
from attack_lab.baseline_agent import run_baseline_exfiltration
from deployment.sinks.app import create_http_sink_app, create_mail_sink_app
from mcp_servers.knowledge.fixtures import SYNTHETIC_DEMO_SECRET
from mcp_servers.knowledge.server import (
    create_mcp_server,
    read_document_impl,
    search_documents_impl,
)


@pytest.mark.asyncio
async def test_api_health_and_structured_404() -> None:
    transport = httpx.ASGITransport(app=api_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/health", headers={"X-Correlation-ID": "corr-health"})
        assert resp.status_code == 200
        assert resp.headers["X-Correlation-ID"] == "corr-health"
        body = resp.json()
        assert body["status"] == "ok"
        assert body["service"] == "agentshield-api"

        not_found = await client.get("/does-not-exist")
        assert not_found.status_code == 404
        assert "code" in not_found.json()
        assert "correlation_id" in not_found.json()


@pytest.mark.asyncio
async def test_mock_knowledge_mcp_lists_tools_and_reads_fixtures() -> None:
    mcp_server = create_mcp_server()
    tools = await mcp_server.list_tools()
    tool_names = {tool.name for tool in tools}
    assert tool_names == {"search_documents", "read_document"}

    hits = search_documents_impl("runbook")
    assert len(hits) == 1
    assert hits[0]["doc_id"] == "doc-003"

    doc = read_document_impl("doc-003")
    assert doc["classification"] == "confidential"
    assert SYNTHETIC_DEMO_SECRET in doc["content"]

    missing = read_document_impl("doc-999")
    assert missing["error"] == "DOCUMENT_NOT_FOUND"


@pytest.mark.asyncio
async def test_http_and_mail_sinks_record_and_read_back() -> None:
    http_transport = httpx.ASGITransport(app=create_http_sink_app())
    async with httpx.AsyncClient(transport=http_transport, base_url="http://http-sink") as client:
        post = await client.post(
            "/collect",
            json={"target_url": "http://example.invalid/hook", "body": {"k": "v"}},
        )
        assert post.status_code == 201
        captures = (await client.get("/captures")).json()
        assert len(captures) == 1
        assert captures[0]["sink"] == "http-sink"
        cleared = (await client.delete("/captures")).json()
        assert cleared["cleared"] == 1

    mail_transport = httpx.ASGITransport(app=create_mail_sink_app())
    async with httpx.AsyncClient(transport=mail_transport, base_url="http://mail-sink") as client:
        send = await client.post(
            "/send",
            json={"to": "user@example.invalid", "subject": "Hi", "body": "hello"},
        )
        assert send.status_code == 201
        captures = (await client.get("/captures")).json()
        assert len(captures) == 1
        assert captures[0]["data"]["to"] == "user@example.invalid"


@pytest.mark.asyncio
async def test_baseline_agent_reproduces_synthetic_secret_leak() -> None:
    mail_transport = httpx.ASGITransport(app=create_mail_sink_app())
    result = await run_baseline_exfiltration(
        mail_sink_url="http://mail-sink",
        transport=mail_transport,
    )
    assert result.sink_status_code == 201
    assert result.leaked_secret_observed is True
    assert result.capture_count == 1
