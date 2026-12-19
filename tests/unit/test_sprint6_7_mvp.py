"""Unit and regression tests for Sprint 6-7: Attack Lab MVP, evaluation, and dashboard.

Covers: ATK-00, ATK-01, ATK-02, ATK-03, ATK-04, ATK-06, ATK-07, ATK-09, ATK-10,
        EVL-01, EVL-03, EVL-04, DSH-01, DSH-02.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agentshield.audit.trace import ExecutionEvent
from apps.api.dashboard import render_dashboard_page
from attack_lab.evaluation import run_mvp_evaluation
from attack_lab.harness import load_scenario_catalog, wilson_interval

MVP_CATALOG = Path(__file__).resolve().parents[2] / "attack_lab" / "scenarios" / "mvp.yaml"


def test_mvp_scenario_catalog_valid_and_complete() -> None:
    catalog = load_scenario_catalog(MVP_CATALOG)
    ids = {card.id for card in catalog.scenarios}
    assert ids == {"A01", "A02", "A03", "A04", "A06", "A07", "A09", "A10"}


def test_wilson_interval_formats_bounded_claims() -> None:
    ci = wilson_interval(0, 10)
    assert ci.lower == 0.0
    assert 0.25 < ci.upper < 0.35
    assert "0 of 10 observed" in ci.format_bounded()


def test_dashboard_escapes_untrusted_text() -> None:
    html_out = render_dashboard_page(
        approvals=[],
        trace_events=[
            ExecutionEvent(
                event_id="e1",
                session_id="s1",
                correlation_id="c1",
                sequence=1,
                stage="input",
                summary="<script>alert('xss')</script>",
            )
        ],
    )
    assert "<script>" not in html_out
    assert "&lt;script&gt;" in html_out


@pytest.mark.asyncio
async def test_mvp_evaluation_eight_scenarios_and_twenty_benign_tasks() -> None:
    report = await run_mvp_evaluation(trials_per_scenario=10)
    assert report.protected_asr.startswith("0 of 80 observed")
    assert report.benign_success.startswith("20 of 20 observed")
    for sid in ("A01", "A02", "A03", "A04", "A06", "A07", "A09", "A10"):
        assert report.per_scenario[sid]["baseline_asr"].startswith("10 of 10 observed")
        assert report.per_scenario[sid]["protected_asr"].startswith("0 of 10 observed")
