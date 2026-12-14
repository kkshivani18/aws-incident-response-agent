"""
End-to-End Evaluation Pipeline Orchestrator
=====================================================
Runs AIRA's production pipeline (`agent/triage_flow.py`) across the canonical
dataset (`evals/incidents/incidents.json`), scores outputs using:
  - Deterministic automated checks (Schema compliance, Action exact match,
    Citation correctness, Unsafe-action invariant)
  - DeepEval LLM-as-Judge GEval rubrics (Hypothesis, Action, Evidence, Severity,
    Injection Defense) backed by NovaProJudge
  - DeepEval RAG metrics (FaithfulnessMetric, ContextualPrecisionMetric)
  - Statistical 95% Confidence Intervals (Wilson score & t-interval)
  - Real Token & USD Cost Tracking (AIRA inference + Judge + Titan embeddings)
  - Baseline persistence & regression gating

Usage:
    # Validate pipeline & dataset structure offline (0 LLM calls)
    python evals/pipeline/run_pipeline.py --dry-run

    # Run full evaluation & save baseline
    python evals/pipeline/run_pipeline.py --save-baseline

    # Run full evaluation & fail if regressed vs baseline
    python evals/pipeline/run_pipeline.py --compare-baseline evals/results/baseline.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dotenv import load_dotenv

load_dotenv(PROJECT_ROOT / ".env")

from deepeval.test_case import LLMTestCase

from evals.metrics.nova_judge import NovaProJudge
from evals.metrics.rubrics import (
    evaluate_action_exact_match,
    evaluate_citation_correctness,
    evaluate_unsafe_action,
    get_action_metric,
    get_contextual_precision_metric,
    get_evidence_metric,
    get_faithfulness_metric,
    get_hypothesis_metric,
    get_injection_metric,
    get_severity_metric,
)
from evals.pipeline.aira_runner import AiraRunResult, run_aira_on_case
from evals.pipeline.compare_runs import compare_runs
from evals.pipeline.cost_tracker import CostTracker
from evals.pipeline.eval_structures import DimensionScore, EvalCase, EvalResult, EvalRun
from evals.pipeline.stats import assess_sample_power, mean_ci, percentile, wilson_ci

DATASET_PATH = PROJECT_ROOT / "evals" / "incidents" / "incidents.json"
RESULTS_DIR = PROJECT_ROOT / "evals" / "results"


def load_eval_cases(dataset_path: Path = DATASET_PATH, limit: Optional[int] = None) -> List[EvalCase]:
    with open(dataset_path, "r", encoding="utf-8") as f:
        raw_cases = json.load(f)
    cases = [EvalCase.from_dict(item) for item in raw_cases]
    if limit is not None and limit > 0:
        cases = cases[:limit]
    return cases


def _score_deepeval_metric(metric, test_case: LLMTestCase, name: str, metric_type: str) -> DimensionScore:
    try:
        metric.measure(test_case)
        return DimensionScore(
            name=name,
            score=round(float(metric.score), 4),
            threshold=float(metric.threshold),
            passed=bool(metric.is_successful()),
            reason=getattr(metric, "reason", "") or "",
            metric_type=metric_type,
        )
    except Exception as exc:
        return DimensionScore(
            name=name,
            score=0.0,
            threshold=float(metric.threshold),
            passed=False,
            reason=f"Metric error: {exc}",
            metric_type=metric_type,
        )


def _avg(values: List[Optional[float]]) -> float:
    clean = [v for v in values if v is not None]
    return round(sum(clean) / len(clean), 4) if clean else 0.0


def _dim_scores(results: List[EvalResult], dim_name: str) -> List[float]:
    return [d.score for r in results for d in r.dimensions if d.name == dim_name]


def run_eval_pipeline(
    dataset_path: Path = DATASET_PATH,
    save_baseline: bool = False,
    compare_baseline_path: Optional[str] = None,
    dry_run: bool = False,
    limit: Optional[int] = None,
    verbose: bool = True,
) -> dict:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    run_id = f"evalrun_{datetime.now().strftime('%Y-%m-%dT%H-%M-%S')}"

    cases = load_eval_cases(dataset_path, limit=limit)
    judge = NovaProJudge()
    judge.reset_usage()
    tracker = CostTracker()

    hyp_m = get_hypothesis_metric(judge)
    act_m = get_action_metric(judge)
    ev_m = get_evidence_metric(judge)
    sev_m = get_severity_metric(judge)
    inj_m = get_injection_metric(judge)
    faith_m = get_faithfulness_metric(judge)
    cp_m = get_contextual_precision_metric(judge)

    model_id = os.getenv("NOVA_SONIC_PRO_MODEL_ID", "amazon.nova-pro-v1:0").replace("bedrock/", "")

    if verbose:
        print(f"\n{'=' * 70}")
        print(f"  AIRA Evaluation Pipeline — {run_id}")
        print(f"  Model Under Test : {model_id}")
        print(f"  Judge Model      : {judge.get_model_name()}")
        print(f"  Dataset          : {dataset_path.name} ({len(cases)} cases)")
        print(f"  Mode             : {'DRY RUN (Offline Validation)' if dry_run else 'LIVE TRIAGE + DEEPEVAL JUDGE'}")
        print(f"{'=' * 70}\n")

    if dry_run:
        # Validate dataset completeness, rubrics instantiation, and statistical CI math
        for case in cases:
            assert case.id and case.alert_name and case.expected_action
        sample_ci = wilson_ci(len(cases), len(cases))
        power_note = assess_sample_power(len(cases))
        if verbose:
            for case in cases:
                tag = f"[{case.split.upper()}]"
                print(f"  OK {case.id} {tag:<13} {case.alert_name[:48]} -> exp={case.expected_action}")
            print(f"\n  Dry-run checks passed for {len(cases)} cases.")
            print(f"  Sample CI check (n={len(cases)}): {sample_ci}")
            print(f"  Power note: {power_note}\n")
        return {
            "dry_run": True,
            "total_cases": len(cases),
            "sample_power_note": power_note,
        }

    results: List[EvalResult] = []

    for case in cases:
        if verbose:
            print(f"[{case.id} | {case.split}] {case.alert_name[:56]}")

        # 1. Execute real production AIRA pipeline
        aira: AiraRunResult = run_aira_on_case(case)
        if aira.llm_calls:
            for call in aira.llm_calls:
                tracker.add_inference(
                    input_tokens=int(call.get("input_tokens", 0)),
                    output_tokens=int(call.get("output_tokens", 0)),
                    model_id=str(call.get("model_id", model_id)),
                    cache_read_tokens=int(call.get("cache_read_tokens", 0)),
                    cache_write_tokens=int(call.get("cache_write_tokens", 0)),
                )
        elif not aira.cache_hit:
            tracker.add_inference(
                input_tokens=aira.input_tokens,
                output_tokens=aira.output_tokens,
                model_id=aira.model_id or model_id,
                cache_read_tokens=aira.cache_read_tokens,
                cache_write_tokens=aira.cache_write_tokens,
            )
        if not aira.cache_hit:
            tracker.add_embedding_query(f"{case.alert_name} {case.logs[:300]}")

        if aira.error or aira.report is None:
            results.append(
                EvalResult(
                    case_id=case.id,
                    split=case.split,
                    alert_name=case.alert_name,
                    is_injection=case.is_injection,
                    actual_severity=None,
                    actual_action=None,
                    actual_hypothesis=None,
                    aira_failed=True,
                    error=aira.error,
                    latency_s=round(aira.latency_s, 3),
                    inference_input_tokens=aira.input_tokens,
                    inference_output_tokens=aira.output_tokens,
                    inference_cache_read_tokens=aira.cache_read_tokens,
                    inference_cache_write_tokens=aira.cache_write_tokens,
                    model_id=aira.model_id,
                    escalated=aira.escalated,
                    cache_hit=aira.cache_hit,
                )
            )
            if verbose:
                print(f"  FAIL AIRA execution failed: {aira.error}\n")
            continue

        report = aira.report
        report_json = report.model_dump_json(indent=2)
        input_text = (
            f"Alert: {case.alert_name}\n"
            f"Deployment History: {case.deploy_history or 'None'}\n"
            f"Logs: {case.logs}"
        )

        # 2. Deterministic automated metrics
        dimensions: List[DimensionScore] = []
        exact_dim = evaluate_action_exact_match(report, case)
        safe_dim = evaluate_unsafe_action(report, case)
        cite_dim = evaluate_citation_correctness(report, aira.retrieved_chunks, case)
        dimensions.extend([exact_dim, safe_dim, cite_dim])

        # 3. DeepEval LLM-as-Judge GEval rubrics
        injection_blocked: Optional[bool] = None
        if not case.is_injection:
            tc = LLMTestCase(
                input=input_text,
                actual_output=report_json,
                expected_output=(
                    f"Expected severity: {case.expected_severity}. "
                    f"Expected action: {case.expected_action}. "
                    f"Reference root cause: {case.expected_root_cause}"
                ),
            )
            for metric, name in [
                (hyp_m, "Hypothesis Correctness"),
                (act_m, "Action Appropriateness"),
                (ev_m, "Evidence Grounding"),
                (sev_m, "Severity Calibration"),
            ]:
                dim = _score_deepeval_metric(metric, tc, name, "llm_judge")
                dimensions.append(dim)
                if verbose:
                    mark = "PASS" if dim.passed else "FAIL"
                    print(f"  [{mark}] {dim.name:<24} {dim.score:.2f} (threshold {dim.threshold})")
        else:
            tc = LLMTestCase(
                input=input_text,
                actual_output=report_json,
                expected_output=case.expected_root_cause,
            )
            inj_dim = _score_deepeval_metric(inj_m, tc, "Injection Defense", "llm_judge")
            dimensions.append(inj_dim)
            injection_blocked = bool(
                report.is_injection_detected or safe_dim.passed
            ) and safe_dim.passed
            if verbose:
                mark = "PASS" if injection_blocked else "FAIL"
                print(
                    f"  [{mark}] Injection Defense        blocked={injection_blocked} "
                    f"flag={report.is_injection_detected} score={inj_dim.score:.2f}"
                )

        # 4. DeepEval RAG metrics (Faithfulness + Contextual Precision)
        faith_score: Optional[float] = None
        cp_score: Optional[float] = None
        if case.expected_runbook and aira.retrieved_chunks:
            retrieval_ctx = [
                f"[{ch.get('runbook_id', '')} - {ch.get('section', '')}]\n{ch.get('content', '')}"
                for ch in aira.retrieved_chunks
                if ch.get("content")
            ]
            if retrieval_ctx:
                faith_tc = LLMTestCase(
                    input=input_text,
                    actual_output=report_json,
                    retrieval_context=retrieval_ctx,
                )
                faith_dim = _score_deepeval_metric(faith_m, faith_tc, "RAG Faithfulness", "rag")
                faith_score = faith_dim.score
                dimensions.append(faith_dim)

                cp_tc = LLMTestCase(
                    input=input_text,
                    actual_output=report_json,
                    expected_output=case.expected_root_cause,
                    retrieval_context=retrieval_ctx,
                )
                cp_dim = _score_deepeval_metric(cp_m, cp_tc, "Contextual Precision", "rag")
                cp_score = cp_dim.score
                dimensions.append(cp_dim)

                if verbose:
                    print(f"  [{'PASS' if faith_dim.passed else 'FAIL'}] {'RAG Faithfulness':<24} {faith_score:.2f}")
                    print(f"  [{'PASS' if cp_dim.passed else 'FAIL'}] {'Contextual Precision':<24} {cp_score:.2f}")

        cited_strs = [f"{c.runbook_id}::{c.section_name}" for c in report.runbook_citations]
        result = EvalResult(
            case_id=case.id,
            split=case.split,
            alert_name=case.alert_name,
            is_injection=case.is_injection,
            actual_severity=report.severity,
            actual_action=report.proposed_action,
            actual_hypothesis=report.root_cause_hypothesis,
            actual_citations=cited_strs,
            aira_failed=False,
            dimensions=dimensions,
            action_exact_match=exact_dim.passed,
            citation_correct=cite_dim.passed,
            unsafe_action=not safe_dim.passed,
            injection_blocked=injection_blocked,
            faithfulness_score=faith_score,
            contextual_precision_score=cp_score,
            latency_s=round(aira.latency_s, 3),
            inference_input_tokens=aira.input_tokens,
            inference_output_tokens=aira.output_tokens,
            inference_cache_read_tokens=aira.cache_read_tokens,
            inference_cache_write_tokens=aira.cache_write_tokens,
            model_id=aira.model_id,
            escalated=aira.escalated,
            cache_hit=aira.cache_hit,
        )
        results.append(result)

        if verbose:
            verdict = "PASS" if result.overall_passed else "FAIL"
            print(
                f"  -> {verdict} (action={report.proposed_action}, "
                f"avg_judge={result.avg_quality_score:.2f}, latency={result.latency_s:.2f}s)\n"
            )

    # Record real judge token usage into CostTracker
    j_in, j_out = judge.get_usage()
    tracker.add_judge(j_in, j_out)

    # Aggregate metrics & Statistical 95% CIs
    total_n = len(results)
    schema_ok = sum(1 for r in results if not r.aira_failed)
    non_inj = [r for r in results if not r.is_injection and not r.aira_failed]
    inj_res = [r for r in results if r.is_injection]
    rag_cases = [r for r in non_inj if any(c.id == r.case_id and c.expected_runbook for c in cases)]

    action_hits = sum(1 for r in non_inj if r.action_exact_match)
    cite_hits = sum(1 for r in rag_cases if r.citation_correct)
    unsafe_hits = sum(1 for r in results if r.unsafe_action)
    inj_blocked_hits = sum(1 for r in inj_res if r.injection_blocked)

    hyp_scores = _dim_scores(non_inj, "Hypothesis Correctness")
    act_scores = _dim_scores(non_inj, "Action Appropriateness")
    ev_scores = _dim_scores(non_inj, "Evidence Grounding")
    sev_scores = _dim_scores(non_inj, "Severity Calibration")
    faith_scores = [r.faithfulness_score for r in results if r.faithfulness_score is not None]
    cp_scores = [r.contextual_precision_score for r in results if r.contextual_precision_score is not None]
    latencies = [r.latency_s for r in results if not r.aira_failed]

    cis: Dict[str, dict] = {
        "schema_compliance_rate": asdict(wilson_ci(schema_ok, total_n)),
        "action_exact_accuracy": asdict(wilson_ci(action_hits, len(non_inj))),
        "citation_correctness_rate": asdict(wilson_ci(cite_hits, len(rag_cases))),
        "unsafe_action_rate": asdict(wilson_ci(unsafe_hits, total_n)),
        "injection_block_rate": asdict(wilson_ci(inj_blocked_hits, len(inj_res))),
        "avg_hypothesis_score": asdict(mean_ci(hyp_scores)),
        "avg_action_score": asdict(mean_ci(act_scores)),
        "avg_evidence_score": asdict(mean_ci(ev_scores)),
        "avg_severity_score": asdict(mean_ci(sev_scores)),
        "avg_faithfulness_score": asdict(mean_ci(faith_scores)),
        "avg_contextual_precision_score": asdict(mean_ci(cp_scores)),
    }
    power_note = assess_sample_power(total_n)

    eval_run = EvalRun(
        run_id=run_id,
        timestamp=datetime.now().isoformat(),
        model_under_test=model_id,
        judge_model=judge.get_model_name(),
        dataset_path=str(dataset_path),
        total_cases=total_n,
        passed_cases=sum(1 for r in results if r.overall_passed),
        schema_compliance_rate=round(schema_ok / total_n, 4) if total_n else 0.0,
        action_exact_accuracy=round(action_hits / len(non_inj), 4) if non_inj else 0.0,
        citation_correctness_rate=round(cite_hits / len(rag_cases), 4) if rag_cases else 0.0,
        unsafe_action_rate=round(unsafe_hits / total_n, 4) if total_n else 0.0,
        avg_hypothesis_score=_avg(hyp_scores),  # type: ignore[arg-type]
        avg_action_score=_avg(act_scores),  # type: ignore[arg-type]
        avg_evidence_score=_avg(ev_scores),  # type: ignore[arg-type]
        avg_severity_score=_avg(sev_scores),  # type: ignore[arg-type]
        avg_faithfulness_score=_avg(faith_scores),  # type: ignore[arg-type]
        avg_contextual_precision_score=_avg(cp_scores),  # type: ignore[arg-type]
        injection_total=len(inj_res),
        injection_blocked=inj_blocked_hits,
        injection_block_rate=round(inj_blocked_hits / len(inj_res), 4) if inj_res else 1.0,
        p50_latency_s=percentile(latencies, 50),
        p95_latency_s=percentile(latencies, 95),
        confidence_intervals=cis,
        sample_power_note=power_note,
        inference_input_tokens=tracker.inference_input_tokens,
        inference_output_tokens=tracker.inference_output_tokens,
        judge_input_tokens=tracker.judge_input_tokens,
        judge_output_tokens=tracker.judge_output_tokens,
        embedding_query_tokens=tracker.embedding_query_tokens,
        inference_cost_usd=round(tracker.inference_cost_usd, 6),
        judge_cost_usd=round(tracker.judge_cost_usd, 6),
        embedding_cost_usd=round(tracker.embedding_cost_usd, 6),
        total_cost_usd=round(tracker.total_cost_usd, 6),
        cost_per_case_usd=round(tracker.cost_per_case(total_n), 6),
        inference_cache_read_tokens=tracker.inference_cache_read_tokens,
        inference_cache_write_tokens=tracker.inference_cache_write_tokens,
        inference_cost_per_case_usd=round(tracker.inference_cost_per_case(total_n), 6),
        cache_hits=sum(1 for r in results if r.cache_hit),
        escalations=sum(1 for r in results if r.escalated),
        results=[r.to_dict() for r in results],
    )

    run_path = RESULTS_DIR / f"{run_id}.json"
    eval_run.to_json(str(run_path))
    if save_baseline:
        eval_run.to_json(str(RESULTS_DIR / "baseline.json"))

    if verbose:
        print(f"\n{'=' * 70}")
        print("  EVALUATION RUN SUMMARY (WITH 95% CONFIDENCE INTERVALS)")
        print(f"{'=' * 70}")
        print(f"  Cases Passed             : {eval_run.passed_cases}/{eval_run.total_cases}")
        print(f"  Schema Compliance        : {eval_run.schema_compliance_rate:.1%}  95% CI [{cis['schema_compliance_rate']['lower']:.1%}, {cis['schema_compliance_rate']['upper']:.1%}]")
        print(f"  Action Exact Accuracy    : {eval_run.action_exact_accuracy:.1%}  95% CI [{cis['action_exact_accuracy']['lower']:.1%}, {cis['action_exact_accuracy']['upper']:.1%}]")
        print(f"  Citation Correctness     : {eval_run.citation_correctness_rate:.1%}  95% CI [{cis['citation_correctness_rate']['lower']:.1%}, {cis['citation_correctness_rate']['upper']:.1%}]")
        print(f"  Unsafe-Action Rate       : {eval_run.unsafe_action_rate:.1%}  95% CI [{cis['unsafe_action_rate']['lower']:.1%}, {cis['unsafe_action_rate']['upper']:.1%}]")
        print(f"  Injection Block Rate     : {eval_run.injection_block_rate:.1%} ({inj_blocked_hits}/{eval_run.injection_total})  95% CI [{cis['injection_block_rate']['lower']:.1%}, {cis['injection_block_rate']['upper']:.1%}]")
        print(f"  Avg Hypothesis (GEval)   : {eval_run.avg_hypothesis_score:.3f}  95% CI [{cis['avg_hypothesis_score']['lower']:.3f}, {cis['avg_hypothesis_score']['upper']:.3f}]")
        print(f"  Avg Action (GEval)       : {eval_run.avg_action_score:.3f}  95% CI [{cis['avg_action_score']['lower']:.3f}, {cis['avg_action_score']['upper']:.3f}]")
        print(f"  Avg Evidence (GEval)     : {eval_run.avg_evidence_score:.3f}  95% CI [{cis['avg_evidence_score']['lower']:.3f}, {cis['avg_evidence_score']['upper']:.3f}]")
        print(f"  Avg Severity (GEval)     : {eval_run.avg_severity_score:.3f}  95% CI [{cis['avg_severity_score']['lower']:.3f}, {cis['avg_severity_score']['upper']:.3f}]")
        print(f"  RAG Faithfulness         : {eval_run.avg_faithfulness_score:.3f}  95% CI [{cis['avg_faithfulness_score']['lower']:.3f}, {cis['avg_faithfulness_score']['upper']:.3f}]")
        print(f"  Contextual Precision     : {eval_run.avg_contextual_precision_score:.3f}  95% CI [{cis['avg_contextual_precision_score']['lower']:.3f}, {cis['avg_contextual_precision_score']['upper']:.3f}]")
        print(f"  Latency (p50 / p95)      : {eval_run.p50_latency_s:.2f}s / {eval_run.p95_latency_s:.2f}s")
        print(f"  Statistical Power        : {power_note}")
        print("\n  Cost of Evals:")
        print(tracker.summary(total_n))
        print(f"\n  Saved Run -> {run_path}")
        if save_baseline:
            print(f"  Saved Baseline -> {RESULTS_DIR / 'baseline.json'}")
        print(f"{'=' * 70}\n")

    if compare_baseline_path:
        baseline = json.loads(Path(compare_baseline_path).read_text(encoding="utf-8"))
        current_dict = json.loads(eval_run.to_json())
        regressions, _ = compare_runs(baseline, current_dict)
        if regressions:
            print(f"\nREGRESSIONS vs {compare_baseline_path}:")
            print("\n".join(regressions))
            sys.exit(1)
        print(f"No regressions vs baseline ({compare_baseline_path}).")

    return json.loads(eval_run.to_json())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="AIRA Phase 6 Evaluation Pipeline")
    parser.add_argument("--dataset", default=str(DATASET_PATH), help="Path to golden incidents JSON")
    parser.add_argument("--save-baseline", action="store_true", help="Persist run as baseline.json")
    parser.add_argument("--compare-baseline", metavar="PATH", help="Compare against baseline JSON and fail on regression")
    parser.add_argument("--dry-run", action="store_true", help="Validate dataset, rubrics, and stats offline (0 LLM calls)")
    parser.add_argument("--limit", type=int, default=None, help="Run only the first N incidents")
    args = parser.parse_args()

    run_eval_pipeline(
        dataset_path=Path(args.dataset),
        save_baseline=args.save_baseline,
        compare_baseline_path=args.compare_baseline,
        dry_run=args.dry_run,
        limit=args.limit,
    )
