"""Table-driven policy test harness and dry-run CLI (POL-03)."""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

from agentshield.core.models import Authorization, ContentDisposition, ToolCall
from agentshield.policy.evaluator import EvaluationContext, PolicyEvaluator
from agentshield.policy.loader import load_policy_file


class PolicyTestCase(BaseModel):
    """Single table-driven test case verifying policy evaluation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=1)
    server_id: str
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    user_role: str
    agent_id: str = "agent-ops"
    user_id: str = "user-test"
    session_id: str = "sess-policy-test"
    destination: str | None = None
    sensitivity: str = "public"
    approval_receipt_id: str | None = None
    expected_authorization: Authorization
    expected_disposition: ContentDisposition
    expected_effective_permitted: bool


class PolicyTestSuite(BaseModel):
    """YAML collection of policy test cases."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    cases: list[PolicyTestCase] = Field(min_length=1)


@dataclass(frozen=True)
class CaseResult:
    name: str
    passed: bool
    message: str


def load_test_suite(path: str | Path) -> PolicyTestSuite:
    raw = Path(path).read_text(encoding="utf-8")
    data = yaml.safe_load(raw)
    return PolicyTestSuite.model_validate(data)


def run_policy_suite(
    evaluator: PolicyEvaluator,
    suite: PolicyTestSuite,
    *,
    dry_run: bool = False,
) -> list[CaseResult]:
    results: list[CaseResult] = []
    for case in suite.cases:
        call = ToolCall(
            server_id=case.server_id,
            tool_name=case.tool_name,
            arguments=case.arguments,
            session_id=case.session_id,
            agent_id=case.agent_id,
            user_id=case.user_id,
        )
        ctx = EvaluationContext(
            user_role=case.user_role,
            destination=case.destination,
            sensitivity=case.sensitivity,
            approval_receipt_id=case.approval_receipt_id,
        )
        outcome = evaluator.evaluate(call, ctx, dry_run=dry_run)
        dec = outcome.decision
        ok = (
            dec.authorization == case.expected_authorization
            and dec.disposition == case.expected_disposition
            and dec.effective_permitted == case.expected_effective_permitted
        )
        msg = (
            f"OK ({dec.authorization.value}/{dec.disposition.value})"
            if ok
            else (
                f"FAIL: got ({dec.authorization.value}/{dec.disposition.value}/"
                f"permitted={dec.effective_permitted}), expected "
                f"({case.expected_authorization.value}/{case.expected_disposition.value}/"
                f"permitted={case.expected_effective_permitted}); rules={dec.rule_ids}"
            )
        )
        results.append(CaseResult(name=case.name, passed=ok, message=msg))
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run table-driven AgentShield policy tests.")
    parser.add_argument("--policy", default="policies/default.yaml", help="Policy YAML path")
    parser.add_argument(
        "--cases",
        default="policies/tests/default_cases.yaml",
        help="Table-driven policy test cases YAML path",
    )
    parser.add_argument("--dry-run", action="store_true", help="Mark evaluations as dry-run")
    args = parser.parse_args(argv)

    loaded = load_policy_file(args.policy)
    evaluator = PolicyEvaluator(loaded)
    suite = load_test_suite(args.cases)
    results = run_policy_suite(evaluator, suite, dry_run=args.dry_run)

    failed = 0
    for result in results:
        status = "PASS" if result.passed else "FAIL"
        print(f"[{status}] {result.name}: {result.message}")
        if not result.passed:
            failed += 1

    print(f"\nPolicy suite summary: {len(results) - failed}/{len(results)} passed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
