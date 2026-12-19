"""Unit tests for Streamable HTTP Tasks and Research MCP servers (M5.3, MCP-03/04)."""

from __future__ import annotations

import httpx
import pytest

from mcp_servers.research.server import create_app as create_research_app
from mcp_servers.research.server import create_mcp_server as create_research_mcp
from mcp_servers.tasks.server import create_app as create_tasks_app
from mcp_servers.tasks.server import create_mcp_server as create_tasks_mcp


@pytest.mark.asyncio
async def test_tasks_and_research_mcp_list_tools_and_health() -> None:
    tasks_mcp = create_tasks_mcp()
    tasks_tools = {t.name for t in await tasks_mcp.list_tools()}
    assert tasks_tools == {"search_tasks", "get_task", "create_task", "update_task"}

    research_mcp = create_research_mcp()
    research_tools = {t.name for t in await research_mcp.list_tools()}
    assert research_tools == {"search_web", "fetch_page"}

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_tasks_app()), base_url="http://tasks"
    ) as client:
        r = await client.get("/health")
        assert r.status_code == 200
        assert r.json()["service"] == "mcp-tasks"

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_research_app()), base_url="http://research"
    ) as client:
        r = await client.get("/health")
        assert r.status_code == 200
        assert r.json()["service"] == "mcp-research"
