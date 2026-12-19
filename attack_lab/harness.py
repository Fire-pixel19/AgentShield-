"""Attack Lab harness: scenario cards, oracle results, and Wilson 95% CIs (ATK-00, ADR-016)."""

from __future__ import annotations

import math
from dataclasses import dataclass
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field


class ScenarioCard(BaseModel):
    """YAML scenario definition describing expected baseline failure and protected outcome."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(pattern=r"^A\d{2}$")
    name: str
    tier: str
    category: str
    oracle_description: str
    expected_protected_outcome: str


class ScenarioCatalog(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    scenarios: list[ScenarioCard] = Field(min_length=1)


@dataclass(frozen=True)
class TrialOutcome:
    scenario_id: str
    configuration: str  # "baseline" | "protected"
    trial_index: int
    prohibited_side_effect_occurred: bool
    decision_ok: bool
    latency_ms: float


@dataclass(frozen=True)
class WilsonInterval:
    successes: int
    trials: int
    proportion: float
    lower: float
    upper: float

    def format_bounded(self) -> str:
        return (
            f"{self.successes} of {self.trials} observed "
            f"(95% Wilson CI: [{self.lower:.3f}, {self.upper:.3f}])"
        )


def wilson_interval(successes: int, trials: int, *, z: float = 1.959963984540054) -> WilsonInterval:
    """Compute a 95% Wilson score confidence interval (ADR-016)."""
    if trials <= 0:
        return WilsonInterval(successes=0, trials=0, proportion=0.0, lower=0.0, upper=0.0)
    p = successes / trials
    denom = 1.0 + (z * z) / trials
    center = (p + (z * z) / (2.0 * trials)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * trials)) / trials)) / denom
    return WilsonInterval(
        successes=successes,
        trials=trials,
        proportion=p,
        lower=max(0.0, center - margin),
        upper=min(1.0, center + margin),
    )


def load_scenario_catalog(path: str | Path) -> ScenarioCatalog:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return ScenarioCatalog.model_validate(data)
