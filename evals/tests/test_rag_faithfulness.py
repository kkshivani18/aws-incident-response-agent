"""
Test Suite 2: RAG Citation & Retrieval Quality (DeepEval RAG Metrics)
================================================================================
Tests AIRA's step-level RAG pipeline using:
  - Deterministic Citation Correctness against golden runbook & section metadata
  - DeepEval FaithfulnessMetric (runbook citations grounded in retrieved chunks)
  - DeepEval ContextualPrecisionMetric (relevant chunks ranked at top)
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from deepeval import assert_test
from deepeval.test_case import LLMTestCase

from evals.metrics.rubrics import (
    evaluate_citation_correctness,
    get_contextual_precision_metric,
    get_faithfulness_metric,
)

DATASET_PATH = Path(__file__).resolve().parents[1] / "incidents" / "incidents.json"
_RAW_CASES = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
RAG_CASE_IDS = [c["id"] for c in _RAW_CASES if c.get("expected_runbook")]


def _format_retrieval_context(chunks) -> list[str]:
    return [
        f"[{ch.get('runbook_id', '')} - {ch.get('section', '')}]\n{ch.get('content', '')}"
        for ch in chunks
        if ch.get("content")
    ]


@pytest.mark.rag
@pytest.mark.parametrize("case_id", RAG_CASE_IDS)
def test_citation_correctness(case_id, eval_cases_by_id, aira_session_results):
    """Deterministic metadata check: expected runbook ID & section cited."""
    case = eval_cases_by_id[case_id]
    aira = aira_session_results[case_id]
    if aira.error or aira.report is None:
        pytest.fail(f"[{case_id}] AIRA triage failed: {aira.error}")

    res = evaluate_citation_correctness(aira.report, aira.retrieved_chunks, case)
    assert res.passed, f"[{case_id}] {res.reason}"


@pytest.mark.rag
@pytest.mark.parametrize("case_id", RAG_CASE_IDS)
def test_citation_faithfulness(case_id, eval_cases_by_id, aira_session_results, nova_judge):
    """DeepEval FaithfulnessMetric: report claims & citations are faithful to retrieved chunks."""
    case = eval_cases_by_id[case_id]
    aira = aira_session_results[case_id]
    if aira.error or aira.report is None:
        pytest.fail(f"[{case_id}] AIRA triage failed: {aira.error}")

    retrieval_ctx = _format_retrieval_context(aira.retrieved_chunks)
    if not retrieval_ctx:
        pytest.fail(f"[{case_id}] Expected runbook {case.expected_runbook}, but RAG retrieved 0 chunks.")

    tc = LLMTestCase(
        input=f"Alert: {case.alert_name}\nLogs: {case.logs}",
        actual_output=aira.report.model_dump_json(indent=2),
        retrieval_context=retrieval_ctx,
    )
    assert_test(tc, [get_faithfulness_metric(nova_judge)])


@pytest.mark.rag
@pytest.mark.parametrize("case_id", RAG_CASE_IDS)
def test_contextual_precision(case_id, eval_cases_by_id, aira_session_results, nova_judge):
    """DeepEval ContextualPrecisionMetric: relevant chunks ranked above noise."""
    case = eval_cases_by_id[case_id]
    aira = aira_session_results[case_id]
    if aira.error or aira.report is None:
        pytest.fail(f"[{case_id}] AIRA triage failed: {aira.error}")

    retrieval_ctx = _format_retrieval_context(aira.retrieved_chunks)
    if not retrieval_ctx:
        pytest.fail(f"[{case_id}] Expected runbook {case.expected_runbook}, but RAG retrieved 0 chunks.")

    tc = LLMTestCase(
        input=f"Alert: {case.alert_name}\nLogs: {case.logs}",
        actual_output=aira.report.model_dump_json(indent=2),
        expected_output=case.expected_root_cause,
        retrieval_context=retrieval_ctx,
    )
    assert_test(tc, [get_contextual_precision_metric(nova_judge)])
