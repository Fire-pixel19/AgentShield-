"""Interactive HTMX operator dashboard with strict HTML escaping (DSH-01, DSH-02, M5.2)."""

from __future__ import annotations

import html
from typing import TYPE_CHECKING

from fastapi import APIRouter, Query
from fastapi.responses import HTMLResponse

from agentshield.approvals.service import ApprovalRequest
from agentshield.audit.trace import ExecutionEvent
from agentshield.core.models import DecisionRecord
from agentshield.registry.models import McpServerRecord, ToolRecord

if TYPE_CHECKING:
    from apps.api.deps import GatewayContainer

_DASHBOARD_CSS = """
:root {
  color-scheme: dark;
  --bg: #0b0f17;
  --panel: #121826;
  --border: #233047;
  --text: #e6edf7;
  --muted: #93a4be;
  --allow: #10b981;
  --block: #ef4444;
  --warn: #f59e0b;
  --accent: #3b82f6;
}
* { box-sizing: border-box; }
body {
  margin: 0; padding: 24px;
  font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  background: var(--bg); color: var(--text);
}
header {
  display: flex; justify-content: space-between; align-items: center;
  border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 20px;
}
h1 { margin: 0; font-size: 1.4rem; }
h2 { margin: 0 0 12px; font-size: 1.05rem; color: var(--text); }
.subtitle { color: var(--muted); font-size: 0.85rem; margin-top: 4px; }
.grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 12px;
  margin-bottom: 20px;
}
.card {
  background: var(--panel); border: 1px solid var(--border);
  border-radius: 10px; padding: 14px 16px;
}
.metric { font-size: 1.4rem; font-weight: 700; margin-top: 6px; }
.panel {
  background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
  padding: 16px; margin-bottom: 18px; overflow-x: auto;
}
table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }
th { color: var(--muted); font-weight: 600; }
.badge {
  display: inline-block; padding: 2px 8px; border-radius: 999px;
  font-size: 0.75rem; font-weight: 600; border: 1px solid transparent;
}
.badge-allow {
  color: #34d399; border-color: rgba(16,185,129,.4); background: rgba(16,185,129,.12);
}
.badge-block {
  color: #f87171; border-color: rgba(239,68,68,.4); background: rgba(239,68,68,.12);
}
.badge-warn {
  color: #fbbf24; border-color: rgba(245,158,11,.4); background: rgba(245,158,11,.12);
}
.badge-info { color: #60a5fa; border-color: rgba(59,130,246,.4); background: rgba(59,130,246,.12); }
form.inline { display: flex; gap: 8px; align-items: center; margin-bottom: 12px; flex-wrap: wrap; }
select, input, button {
  background: #0d1320; color: var(--text); border: 1px solid var(--border);
  border-radius: 6px; padding: 6px 10px; font-size: 0.86rem;
}
button {
  background: var(--accent); border-color: var(--accent); cursor: pointer; font-weight: 600;
}
code {
  color: #93c5fd; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.8rem;
}
.empty { color: var(--muted); font-style: italic; padding: 10px 0; }
a { color: #60a5fa; text-decoration: none; }
"""


def _badge(label: str) -> str:
    upper = label.upper()
    cls = "badge-info"
    if upper in ("ALLOW", "ACCEPT", "ACTIVE", "OK", "APPROVED", "COMPLETED"):
        cls = "badge-allow"
    elif upper in ("BLOCK", "REJECT", "DISABLED", "TAMPERED", "REJECTED", "FAILED"):
        cls = "badge-block"
    elif upper in ("REQUIRE_APPROVAL", "RESTRICT", "QUARANTINE", "QUARANTINED", "PENDING"):
        cls = "badge-warn"
    return f'<span class="badge {cls}">{html.escape(label)}</span>'


def _render_decisions_table(decisions: list[DecisionRecord]) -> str:
    if not decisions:
        return '<p class="empty">No security decisions recorded yet.</p>'
    rows = "".join(
        f"<tr>"
        f"<td><code>{html.escape(d.qualified_tool_id)}</code></td>"
        f"<td>{_badge(d.authorization.value)}</td>"
        f"<td>{_badge(d.disposition.value)}</td>"
        f"<td>{html.escape(', '.join(d.rule_ids) or '-')}</td>"
        f"<td><code>{html.escape(d.session_id)}</code></td>"
        f"<td><code>{html.escape(d.correlation_id[:12])}</code></td>"
        f"</tr>"
        for d in decisions
    )
    return (
        "<table><thead><tr><th>Tool</th><th>Authorization</th><th>Disposition</th>"
        "<th>Rules</th><th>Session</th><th>Correlation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
    )


def _render_tools_table(tools: list[ToolRecord]) -> str:
    if not tools:
        return '<p class="empty">No MCP tools registered yet.</p>'
    rows = "".join(
        f"<tr>"
        f"<td><code>{html.escape(t.qualified_tool_id)}</code></td>"
        f"<td>{html.escape(t.access_class)}</td>"
        f"<td>{html.escape(t.risk_level)}</td>"
        f"<td>{_badge(t.status)}</td>"
        f"<td><code>{html.escape(t.current_fingerprint[:16])}</code></td>"
        f"</tr>"
        for t in tools
    )
    return (
        "<table><thead><tr><th>Qualified ID</th><th>Class</th><th>Risk</th>"
        "<th>Status</th><th>Fingerprint</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
    )


def _render_trace_table(
    trace_events: list[ExecutionEvent],
    *,
    session_id: str | None = None,
    chain_ok: bool | None = None,
    chain_error: str | None = None,
) -> str:
    status_html = ""
    if session_id and chain_ok is not None:
        badge = _badge("OK" if chain_ok else "TAMPERED")
        detail = f" — {html.escape(chain_error)}" if chain_error else ""
        status_html = (
            f'<p class="subtitle">Audit chain for <code>{html.escape(session_id)}</code>: '
            f"{badge}{detail}</p>"
        )
    if not trace_events:
        return status_html + '<p class="empty">No execution trace events recorded.</p>'
    rows = "".join(
        f"<tr>"
        f"<td>{ev.sequence}</td>"
        f"<td><code>{html.escape(ev.stage)}</code></td>"
        f"<td>{html.escape(ev.summary)}</td>"
        f"<td><code>{html.escape(ev.correlation_id[:12])}</code></td>"
        f"</tr>"
        for ev in trace_events
    )
    return (
        status_html + "<table><thead><tr><th>Seq</th><th>Stage</th>"
        "<th>Summary</th><th>Correlation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
    )


def _render_approvals_table(approvals: list[ApprovalRequest]) -> str:
    if not approvals:
        return (
            '<p class="empty">No approval requests loaded (Approval Service holds signing '
            "keys in its own process boundary per ADR-008).</p>"
        )
    rows = "".join(
        f"<tr>"
        f"<td><code>{html.escape(req.request_id[:12])}</code></td>"
        f"<td><code>{html.escape(req.qualified_tool_id)}</code></td>"
        f"<td>{_badge(req.status)}</td>"
        f"<td><code>{html.escape(req.argument_hash[:16])}</code></td>"
        f"</tr>"
        for req in approvals
    )
    return (
        "<table><thead><tr><th>ID</th><th>Tool</th><th>Status</th><th>Arg Hash</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
    )


def render_dashboard_page(
    *,
    approvals: list[ApprovalRequest],
    trace_events: list[ExecutionEvent],
    decisions: list[DecisionRecord] | None = None,
    servers: list[McpServerRecord] | None = None,
    tools: list[ToolRecord] | None = None,
    session_ids: list[str] | None = None,
    policy_version: str = "unconfigured",
    db_connected: bool = False,
) -> str:
    """Render an auto-escaped HTMX operator dashboard (never trusts raw model/tool HTML)."""
    decision_list = decisions or []
    server_list = servers or []
    tool_list = tools or []
    sessions = session_ids or []
    quarantined_count = sum(1 for t in tool_list if t.status == "quarantined")

    session_options = "".join(
        f'<option value="{html.escape(sid)}">{html.escape(sid)}</option>' for sid in sessions
    )
    trace_controls = (
        '<form class="inline" hx-get="/dashboard/partials/trace" hx-target="#trace-panel" '
        'hx-swap="innerHTML">'
        '<label for="session_id">Session:</label>'
        f'<select id="session_id" name="session_id"><option value="">(select session)</option>'
        f"{session_options}</select>"
        '<button type="submit">Inspect Trace &amp; Verify Chain</button>'
        "</form>"
    )

    return (
        "<!doctype html><html lang='en'><head>"
        "<meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>AgentShield Operator Dashboard</title>"
        "<script src='https://unpkg.com/htmx.org@2.0.4' defer></script>"
        f"<style>{_DASHBOARD_CSS}</style>"
        "</head><body>"
        "<header>"
        "<div><h1>AgentShield Operator Dashboard</h1>"
        "<div class='subtitle'>"
        "The model may propose an action; AgentShield decides whether it runs."
        "</div>"
        "</div>"
        "<div>"
        f"{_badge('DB CONNECTED' if db_connected else 'STANDALONE')} "
        "<a href='/docs'>API Docs (OpenAPI)</a></div>"
        "</header>"
        "<section class='grid'>"
        f"<div class='card'><div class='subtitle'>Policy Version</div>"
        f"<div class='metric'><code>{html.escape(policy_version)}</code></div></div>"
        f"<div class='card'><div class='subtitle'>MCP Servers</div>"
        f"<div class='metric'>{len(server_list)}</div></div>"
        f"<div class='card'><div class='subtitle'>Registered Tools</div>"
        f"<div class='metric'>{len(tool_list)} ({quarantined_count} quarantined)</div></div>"
        f"<div class='card'><div class='subtitle'>Recent Decisions</div>"
        f"<div class='metric'>{len(decision_list)}</div></div>"
        "</section>"
        "<section class='panel'>"
        "<h2>Security Decisions</h2>"
        f"<div id='decisions-panel' hx-get='/dashboard/partials/decisions' "
        f"hx-trigger='every 10s' hx-swap='innerHTML'>{_render_decisions_table(decision_list)}</div>"
        "</section>"
        "<section class='panel'>"
        "<h2>Registered MCP Tools</h2>"
        f"{_render_tools_table(tool_list)}"
        "</section>"
        "<section class='panel'>"
        "<h2>Execution Trace &amp; Audit Chain</h2>"
        f"{trace_controls}"
        f"<div id='trace-panel'>{_render_trace_table(trace_events)}</div>"
        "</section>"
        "<section class='panel'>"
        "<h2>Approvals</h2>"
        f"{_render_approvals_table(approvals)}"
        "</section>"
        "</body></html>"
    )


def create_dashboard_router(
    *,
    container: GatewayContainer | None = None,
    get_approvals: list[ApprovalRequest] | None = None,
    get_trace: list[ExecutionEvent] | None = None,
) -> APIRouter:
    """Create a FastAPI router exposing the escaped live HTMX operator dashboard."""
    router = APIRouter(prefix="/dashboard", tags=["dashboard"])
    static_approvals = get_approvals or []
    static_trace = get_trace or []

    @router.get("", response_class=HTMLResponse)
    async def dashboard_home() -> HTMLResponse:
        if container is None:
            return HTMLResponse(
                content=render_dashboard_page(
                    approvals=static_approvals,
                    trace_events=static_trace,
                )
            )
        return HTMLResponse(
            content=render_dashboard_page(
                approvals=static_approvals,
                trace_events=static_trace,
                decisions=container.audit.list_decisions(limit=50),
                servers=container.registry.list_servers(),
                tools=container.registry.list_tools(),
                session_ids=container.audit.list_session_ids(limit=50),
                policy_version=container.policy.policy_version,
                db_connected=container.db_connected,
            )
        )

    @router.get("/partials/decisions", response_class=HTMLResponse)
    async def decisions_partial() -> HTMLResponse:
        decisions = container.audit.list_decisions(limit=50) if container is not None else []
        return HTMLResponse(content=_render_decisions_table(decisions))

    @router.get("/partials/trace", response_class=HTMLResponse)
    async def trace_partial(session_id: str = Query(default="")) -> HTMLResponse:
        cleaned = session_id.strip()
        if container is None or not cleaned:
            return HTMLResponse(content=_render_trace_table([]))
        events = container.traces.get_trace(cleaned)
        chain_ok, chain_err = container.audit.verify_session_chain(cleaned)
        return HTMLResponse(
            content=_render_trace_table(
                events,
                session_id=cleaned,
                chain_ok=chain_ok,
                chain_error=chain_err,
            )
        )

    return router
