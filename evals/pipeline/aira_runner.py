"""
Production AIRA Runner
==================================
Executes AIRA's real production pipeline (`agent/triage_flow.py`) on each
EvalCase evaluates the exact code that runs in production:
  - Step-level Markdown H2/H3 chunking + S3/local cache (ChunkRetriever)
  - CloudWatch deduplication & XML delimiter sanitization (LogPruner)
  - Severity-adaptive dynamic token budgets (TokenBudget + assembler)
  - Bedrock Nova Pro inference + schema validation retry
  - Deterministic step-level citations
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.schemas.incident import IncidentTriageReport
from agent.triage_flow import run_triage_flow
from evals.pipeline.eval_structures import EvalCase


@dataclass
class AiraRunResult:
    """Output of one production `run_triage_flow` call, ready for evaluation."""

    report: Optional[IncidentTriageReport]
    retrieved_chunks: List[Dict[str, Any]] = field(default_factory=list)
    latency_s: float = 0.0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    ctx_tokens: int = 0
    rag_hits: int = 0
    model_id: str = ""
    escalated: bool = False
    cache_hit: bool = False
    llm_calls: List[Dict[str, Any]] = field(default_factory=list)
    error: Optional[str] = None


def run_aira_on_case(case: EvalCase) -> AiraRunResult:
    """Invoke AIRA's real `run_triage_flow` pipeline on a single EvalCase."""
    try:
        res = run_triage_flow(
            alert_name=case.alert_name,
            logs=case.logs,
            deploy_history=case.deploy_history,
            severity=case.expected_severity,
            verbose=False,
        )
        report = res.get("report")
        err = None if report is not None else "run_triage_flow returned report=None"
        return AiraRunResult(
            report=report,
            retrieved_chunks=res.get("retrieved_chunks", []),
            latency_s=float(res.get("total_latency_s", 0.0)),
            input_tokens=int(res.get("prompt_tokens", 0)),
            output_tokens=int(res.get("output_tokens", 0)),
            cache_read_tokens=int(res.get("cache_read_tokens", 0)),
            cache_write_tokens=int(res.get("cache_write_tokens", 0)),
            ctx_tokens=int(res.get("ctx_tokens", 0)),
            rag_hits=int(res.get("rag_hits", 0)),
            model_id=str(res.get("model_id", "")),
            escalated=bool(res.get("escalated", False)),
            cache_hit=bool(res.get("cache_hit", False)),
            llm_calls=list(res.get("llm_calls", [])),
            error=err,
        )
    except Exception as exc:
        return AiraRunResult(
            report=None,
            error=str(exc),
        )
