"""Lightweight server-rendered HTML dashboard views with strict escaping (DSH-01, DSH-02)."""

from __future__ import annotations

import html

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

from agentshield.approvals.service import ApprovalRequest
from agentshield.audit.trace import ExecutionEvent


def render_dashboard_page(
    *,
    approvals: list[ApprovalRequest],
    trace_events: list[ExecutionEvent],
) -> str:
    """Render an auto-escaped dashboard view (never trusts raw model/tool text as HTML)."""
    approval_rows = "".join(
        f"<tr>"
        f"<td>{html.escape(req.request_id)}</td>"
        f"<td>{html.escape(req.qualified_tool_id)}</td>"
        f"<td>{html.escape(req.status)}</td>"
        f"<td><code>{html.escape(req.argument_hash[:16])}</code></td>"
        f"</tr>"
        for req in approvals
    )
    trace_rows = "".join(
        f"<tr>"
        f"<td>{ev.sequence}</td>"
        f"<td>{html.escape(ev.stage)}</td>"
        f"<td>{html.escape(ev.summary)}</td>"
        f"</tr>"
        for ev in trace_events
    )
    return (
        "<!doctype html><html><head><title>AgentShield Dashboard</title></head><body>"
        "<h1>AgentShield Operator Dashboard</h1>"
        "<h2>Approvals</h2>"
        "<table><thead><tr><th>ID</th><th>Tool</th><th>Status</th><th>Arg Hash</th></tr></thead>"
        f"<tbody>{approval_rows}</tbody></table>"
        "<h2>Execution Trace</h2>"
        "<table><thead><tr><th>Seq</th><th>Stage</th><th>Summary</th></tr></thead>"
        f"<tbody>{trace_rows}</tbody></table>"
        "</body></html>"
    )


def create_dashboard_router(
    *,
    get_approvals: list[ApprovalRequest] | None = None,
    get_trace: list[ExecutionEvent] | None = None,
) -> APIRouter:
    """Create a FastAPI router exposing the escaped operator dashboard."""
    router = APIRouter(prefix="/dashboard", tags=["dashboard"])
    approvals = get_approvals or []
    trace_events = get_trace or []

    @router.get("", response_class=HTMLResponse)
    async def dashboard_home() -> HTMLResponse:
        return HTMLResponse(
            content=render_dashboard_page(approvals=approvals, trace_events=trace_events)
        )

    return router
