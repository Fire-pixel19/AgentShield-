"""MCP Security Proxy: one client per registered server, no token passthrough (GW-01)."""

from __future__ import annotations

from typing import Any, Protocol

from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from agentshield.registry.models import McpServerRecord, ToolDefinitionInput
from agentshield.registry.service import RegistryService


class McpProxyError(RuntimeError):
    """Structured error raised when proxying to a downstream MCP server fails."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class McpServerClient(Protocol):
    """Protocol implemented by per-server MCP clients."""

    async def list_tools(self) -> list[ToolDefinitionInput]:
        """Return tool definitions published by the MCP server."""
        ...

    async def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> Any:
        """Invoke a tool on the downstream MCP server."""
        ...


class StreamableHttpMcpClient:
    """Streamable HTTP MCP client holding no agent credentials (ADR-010)."""

    def __init__(self, endpoint_url: str, *, headers: dict[str, str] | None = None) -> None:
        self._endpoint_url = endpoint_url
        self._headers = dict(headers) if headers else {}

    async def list_tools(self) -> list[ToolDefinitionInput]:
        try:
            async with (
                streamable_http_client(self._endpoint_url) as (read, write, _),
                ClientSession(read, write) as session,
            ):
                await session.initialize()
                response = await session.list_tools()
                return [
                    ToolDefinitionInput(
                        tool_name=tool.name,
                        description=tool.description or "",
                        input_schema=dict(tool.inputSchema)
                        if isinstance(tool.inputSchema, dict)
                        else {"type": "object"},
                    )
                    for tool in response.tools
                ]
        except Exception as exc:
            raise McpProxyError("MCP_LIST_FAILED", f"Failed to list tools: {exc}") from exc

    async def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> Any:
        try:
            async with (
                streamable_http_client(self._endpoint_url) as (read, write, _),
                ClientSession(read, write) as session,
            ):
                await session.initialize()
                result = await session.call_tool(tool_name, arguments)
                return result.model_dump(mode="json")
        except Exception as exc:
            raise McpProxyError("MCP_CALL_FAILED", f"Downstream tool call failed: {exc}") from exc


class McpClientPool:
    """Manages one isolated client per registered MCP server."""

    def __init__(
        self,
        registry: RegistryService,
        clients: dict[str, McpServerClient] | None = None,
    ) -> None:
        self._registry = registry
        self._clients: dict[str, McpServerClient] = dict(clients) if clients else {}

    def register_client(self, server_id: str, client: McpServerClient) -> None:
        self._clients[server_id] = client

    def get_active_server(self, server_id: str) -> McpServerRecord:
        server = self._registry.get_server(server_id)
        if server is None:
            raise McpProxyError("SERVER_NOT_REGISTERED", f"Unknown MCP server: {server_id!r}")
        if server.status != "active":
            raise McpProxyError("SERVER_DISABLED", f"MCP server {server_id!r} is disabled")
        return server

    def get_client(self, server_id: str) -> McpServerClient:
        server = self.get_active_server(server_id)
        client = self._clients.get(server_id)
        if client is None:
            if server.transport != "streamable_http":
                raise McpProxyError(
                    "TRANSPORT_UNSUPPORTED",
                    f"No client configured for non-HTTP server {server_id!r}",
                )
            client = StreamableHttpMcpClient(server.endpoint_url)
            self._clients[server_id] = client
        return client
