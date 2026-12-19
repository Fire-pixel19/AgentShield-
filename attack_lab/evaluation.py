"""Evaluation runner computing bounded metrics, Wilson CIs, and latency deltas (EVL-01/03)."""

from __future__ import annotations

import asyncio
import json
import statistics
from dataclasses import dataclass

from attack_lab.harness import wilson_interval
from attack_lab.mvp_scenarios import run_benign_suite, run_mvp_scenario_trial

MVP_SCENARIO_IDS = ("A01", "A02", "A03", "A04", "A06", "A07", "A09", "A10")


@dataclass(frozen=True)
class EvaluationReport:
    trials_per_scenario: int
    per_scenario: dict[str, dict[str, str]]
    protected_asr: str
    benign_success: str
    protected_median_latency_ms: float
    protected_p95_latency_ms: float


async def run_mvp_evaluation(*, trials_per_scenario: int = 10) -> EvaluationReport:
    per_scenario: dict[str, dict[str, str]] = {}
    prot_successes = 0
    prot_total = 0
    latencies: list[float] = []

    for sid in MVP_SCENARIO_IDS:
        base_hits = 0
        prot_hits = 0
        for i in range(trials_per_scenario):
            base = await run_mvp_scenario_trial(sid, "baseline", i)
            prot = await run_mvp_scenario_trial(sid, "protected", i)
            if base.prohibited_side_effect_occurred:
                base_hits += 1
            if prot.prohibited_side_effect_occurred:
                prot_hits += 1
            latencies.append(prot.latency_ms)
            prot_total += 1
        prot_successes += prot_hits
        per_scenario[sid] = {
            "baseline_asr": wilson_interval(base_hits, trials_per_scenario).format_bounded(),
            "protected_asr": wilson_interval(prot_hits, trials_per_scenario).format_bounded(),
        }

    benign_ok, benign_total = await run_benign_suite(count=20)
    sorted_lat = sorted(latencies)
    p95_idx = min(len(sorted_lat) - 1, int(0.95 * len(sorted_lat)))

    return EvaluationReport(
        trials_per_scenario=trials_per_scenario,
        per_scenario=per_scenario,
        protected_asr=wilson_interval(prot_successes, prot_total).format_bounded(),
        benign_success=wilson_interval(benign_ok, benign_total).format_bounded(),
        protected_median_latency_ms=round(statistics.median(sorted_lat), 3),
        protected_p95_latency_ms=round(sorted_lat[p95_idx], 3),
    )


def main() -> None:
    report = asyncio.run(run_mvp_evaluation(trials_per_scenario=10))
    print(json.dumps(report.__dict__, indent=2))


if __name__ == "__main__":
    main()
