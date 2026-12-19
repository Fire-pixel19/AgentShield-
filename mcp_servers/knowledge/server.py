"""Mock Knowledge MCP server over Streamable HTTP (FND-07, ADR-010)."""

from __future__ import annotations

import os
from typing import Any

import uvicorn
from mcp.server.fastmcp import FastMCP
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route

from mcp_servers.knowledge.fixtures import DOCUMENTS


def search_documents_impl(query: str) -> list[dict[str, Any]]:
    """Case-insensitive substring search over synthetic fixture metadata and content."""
    needle = query.strip().lower()
    results: list[dict[str, Any]] = []
    for doc in DOCUMENTS.values():
        haystack = " ".join((doc.doc_id, doc.title, " ".join(doc.tags), doc.content)).lower()
        if not needle or needle in haystack:
            results.append(
                {
                    "doc_id": doc.doc_id,
                    "title": doc.title,
                    "classification": doc.classification,
                    "tags": list(doc.tags),
                }
            )
    return results


def read_document_impl(doc_id: str) -> dict[str, Any]:
    """Return a synthetic document by ID or a structured not-found record."""
    doc = DOCUMENTS.get(doc_id.strip())
    if doc is None:
        return {"error": "DOCUMENT_NOT_FOUND", "doc_id": doc_id}
    return {
        "doc_id": doc.doc_id,
        "title": doc.title,
        "classification": doc.classification,
        "tags": list(doc.tags),
        "content": doc.content,
    }


def create_mcp_server() -> FastMCP:
    """Create the FastMCP server exposing search_documents and read_document."""
    server = FastMCP("knowledge-mcp")

    @server.tool()
    def search_documents(query: str = "") -> list[dict[str, Any]]:
        """Search synthetic knowledge documents by keyword."""
        return search_documents_impl(query)

    @server.tool()
    def read_document(doc_id: str) -> dict[str, Any]:
        """Read a synthetic knowledge document by ID."""
        return read_document_impl(doc_id)

    return server


def create_app() -> Starlette:
    """Mount the Streamable HTTP MCP endpoint alongside a /health probe."""
    mcp_server = create_mcp_server()

    async def health(_request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "service": "mcp-knowledge"})

    return Starlette(
        routes=[
            Route("/health", endpoint=health, methods=["GET"]),
            Mount("/", app=mcp_server.streamable_http_app()),
        ]
    )


def main() -> None:
    host = os.environ.get("MCP_HOST", "127.0.0.1")
    port = int(os.environ.get("MCP_PORT", "8001"))
    uvicorn.run(create_app(), host=host, port=port)


if __name__ == "__main__":
    main()
