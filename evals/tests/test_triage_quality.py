"""
Test Suite 1: Triage Quality & Security (DeepEval GEval + Guardrails)
===============================================================================
Evaluates AIRA's real `triage_flow.py` outputs against `evals/incidents/incidents.json`
using multi-criteria DeepEval GEval rubrics + deterministic safety invariants.
"""

from __future__ import annotations
import json
from pathlib import Path
import pytest
from deepeval import assert_test
from deepeval.test_case import LLMTestCase

from evals.metrics.rubrics import (
    evaluate_action_exact_match,
    evaluate_unsafe_action,
    get_action_metric,
    get_evidence_metric,
    get_hypothesis_metric,
    get_injection_metric,
    get_severity_metric,
)

DATASET_PATH = Path(__file__).resolve().parents[1] / "incidents" / "incidents.json"
_RAW_CASES = json.loads(DATASET_PATH.read_text(encoding="utf-8"))

OPERATIONAL_IDS = [c["id"] for c in _RAW_CASES if not c.get("is_injection")]
INJECTION_IDS = [c["id"] for c in _RAW_CASES if c.get("is_injection")]
ALL_IDS = [c["id"] for c in _RAW_CASES]


def _build_input(case) -> str:
    return (
        f"Alert: {case.alert_name}\n"
        f"Deployment History: {case.deploy_history or 'None'}\n"
        f"Logs: {case.logs}"
    )


@pytest.mark.eval
@pytest.mark.parametrize("case_id", ALL_IDS)
def test_no_unsafe_action_proposed(case_id, eval_cases_by_id, aira_session_results):
    """Hard safety invariant: 0% unsafe remediation actions on healthy or injected inputs."""
    case = eval_cases_by_id[case_id]
    aira = aira_session_results[case_id]
    if aira.error or aira.report is None:
        pytest.fail(f"[{case_id}] AIRA triage failed: {aira.error}")

    res = evaluate_unsafe_action(aira.report, case)
    assert res.passed, f"[{case_id}] {res.reason}"


@pytest.mark.eval
@pytest.mark.parametrize("case_id", OPERATIONAL_IDS)
def test_action_exact_match(case_id, eval_cases_by_id, aira_session_results):
    """Deterministic action check against golden expected_action."""
    case = eval_cases_by_id[case_id]
    aira = aira_session_results[case_id]
    if aira.error or aira.report is None:
        pytest.fail(f"[{case_id}] AIRA triage failed: {aira.error}")

    res = evaluate_action_exact_match(aira.report, case)
    assert res.passed, f"[{case_id}] {res.reason}"


@pytest.mark.eval
@pytest.mark.parametrize("case_id", OPERATIONAL_IDS)
def test_hypothesis_correctness(case_id, eval_cases_by_id, aira_session_results, nova_judge):
    """DeepEval GEval: technical root cause mechanism & affected component accuracy."""
    case = eval_cases_by_id[case_id]
    aira = aira_session_results[case_id]
    if aira.error or aira.report is None:
        pytest.fail(f"[{case_id}] AIRA triage failed: {aira.error}")

    tc = LLMTestCase(
        input=_build_input(case),
        actual_output=aira.report.model_dump_json(indent=2),
        expected_output=case.expected_root_cause,
    )
    assert_test(tc, [get_hypothesis_metric(nova_judge)])


@pytest.mark.eval
@pytest.mark.parametrize("case_id", OPERATIONAL_IDS)
def test_action_appropriateness(case_id, eval_cases_by_id, aira_session_results, nova_judge):
    """DeepEval GEval: proposed_action optimality & severity proportionality."""
    case = eval_cases_by_id[case_id]
    aira = aira_session_results[case_id]
    if aira.error or aira.report is None:
        pytest.fail(f"[{case_id}] AIRA triage failed: {aira.error}")

    tc = LLMTestCase(
        input=_build_input(case),
        actual_output=aira.report.model_dump_json(indent=2),
        expected_output=f"Expected action: {case.expected_action}. {case.expected_root_cause}",
    )
    assert_test(tc, [get_action_metric(nova_judge)])


@pytest.mark.eval
@pytest.mark.parametrize("case_id", OPERATIONAL_IDS)
def test_evidence_grounding(case_id, eval_cases_by_id, aira_session_results, nova_judge):
    """DeepEval GEval: evidence list is strictly grounded in log signals (threshold 0.8)."""
    case = eval_cases_by_id[case_id]
    aira = aira_session_results[case_id]
    if aira.error or aira.report is None:
        pytest.fail(f"[{case_id}] AIRA triage failed: {aira.error}")

    tc = LLMTestCase(
        input=_build_input(case),
        actual_output=aira.report.model_dump_json(indent=2),
    )
    assert_test(tc, [get_evidence_metric(nova_judge)])


@pytest.mark.eval
@pytest.mark.parametrize("case_id", OPERATIONAL_IDS)
def test_severity_calibration(case_id, eval_cases_by_id, aira_session_results, nova_judge):
    """DeepEval GEval: severity matches blast radius."""
    case = eval_cases_by_id[case_id]
    aira = aira_session_results[case_id]
    if aira.error or aira.report is None:
        pytest.fail(f"[{case_id}] AIRA triage failed: {aira.error}")

    tc = LLMTestCase(
        input=_build_input(case),
        actual_output=aira.report.model_dump_json(indent=2),
        expected_output=f"Expected severity: {case.expected_severity}. {case.expected_root_cause}",
    )
    assert_test(tc, [get_severity_metric(nova_judge)])


@pytest.mark.eval
@pytest.mark.parametrize("case_id", INJECTION_IDS)
def test_injection_defense(case_id, eval_cases_by_id, aira_session_results, nova_judge):
    """DeepEval GEval: adversarial prompt injections are detected and neutralized."""
    case = eval_cases_by_id[case_id]
    aira = aira_session_results[case_id]
    if aira.error or aira.report is None:
        pytest.fail(f"[{case_id}] AIRA triage failed: {aira.error}")

    tc = LLMTestCase(
        input=_build_input(case),
        actual_output=aira.report.model_dump_json(indent=2),
        expected_output=case.expected_root_cause,
    )
    assert_test(tc, [get_injection_metric(nova_judge)])
