"""Mock Tasks MCP server over Streamable HTTP (MCP-03, ADR-010)."""

from __future__ import annotations

import os
from typing import Any

import uvicorn
from mcp.server.fastmcp import FastMCP
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route

from mcp_servers.tasks import TasksStore

_store = TasksStore()


def create_mcp_server(store: TasksStore | None = None) -> FastMCP:
    """Create the FastMCP server exposing Tasks tools with idempotent creates."""
    active_store = store or _store
    server = FastMCP("tasks-mcp")

    @server.tool()
    def search_tasks(query: str = "") -> list[dict[str, Any]]:
        """Search synthetic tasks by keyword."""
        return active_store.search_tasks(query)

    @server.tool()
    def get_task(task_id: str) -> dict[str, Any]:
        """Retrieve a task by ID."""
        return active_store.get_task(task_id)

    @server.tool()
    def create_task(
        title: str,
        description: str,
        owner: str = "analyst",
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Create a task; repeated calls with the same idempotency_key deduplicate."""
        return active_store.create_task(
            title=title,
            description=description,
            owner=owner,
            idempotency_key=idempotency_key,
        )

    @server.tool()
    def update_task(
        task_id: str,
        status: str | None = None,
        description: str | None = None,
    ) -> dict[str, Any]:
        """Update an existing task's status or description."""
        return active_store.update_task(
            task_id=task_id,
            status=status,
            description=description,
        )

    return server


def create_app() -> Starlette:
    """Mount the Streamable HTTP MCP endpoint alongside a /health probe."""
    mcp_server = create_mcp_server()

    async def health(_request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "service": "mcp-tasks"})

    return Starlette(
        routes=[
            Route("/health", endpoint=health, methods=["GET"]),
            Mount("/", app=mcp_server.streamable_http_app()),
        ]
    )


def main() -> None:
    host = os.environ.get("MCP_HOST", "127.0.0.1")
    port = int(os.environ.get("MCP_PORT", "8004"))
    uvicorn.run(create_app(), host=host, port=port)


if __name__ == "__main__":
    main()
