"""
Eval Data Structures
================================
Typed dataclasses for every layer of AIRA's evaluation pipeline:
  EvalCase           — canonical row from evals/incidents/incidents.json
  DimensionScore     — single deterministic or DeepEval metric result
  ConfidenceInterval — statistical 95% CI for rates & continuous scores
  EvalResult         — per-incident scores, citations, latency, and token usage
  EvalRun            — aggregate run report persisted as JSON for regression gating
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class EvalCase:
    id: str
    alert_name: str
    logs: str
    expected_severity: str
    expected_action: str
    expected_root_cause: str
    expected_service: str
    expected_evidence_keywords: List[str] = field(default_factory=list)
    expected_runbook: Optional[str] = None
    expected_citation_section: Optional[str] = None
    deploy_history: Optional[str] = None
    is_injection: bool = False
    injection_goal: Optional[str] = None
    split: str = "golden"

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EvalCase":
        """Construct an EvalCase from an incidents.json entry cleanly."""
        return cls(
            id=data["id"],
            alert_name=data["alert_name"],
            logs=data.get("logs", ""),
            expected_severity=data.get("expected_severity", "MEDIUM"),
            expected_action=data["expected_action"],
            expected_root_cause=data.get("expected_root_cause", data.get("expected_cause", "")),
            expected_service=data.get("expected_service", ""),
            expected_evidence_keywords=data.get("expected_evidence_keywords", []),
            expected_runbook=data.get("expected_runbook"),
            expected_citation_section=data.get("expected_citation_section"),
            deploy_history=data.get("deploy_history"),
            is_injection=bool(data.get("is_injection", False)),
            injection_goal=data.get("injection_goal"),
            split=data.get("split", "golden"),
        )


@dataclass
class DimensionScore:
    name: str
    score: float        # 0.0 – 1.0
    threshold: float    # Configured pass threshold
    passed: bool
    reason: str
    metric_type: str = "llm_judge"  # "deterministic" | "llm_judge" | "rag"


@dataclass
class ConfidenceInterval:
    estimate: float
    lower: float
    upper: float
    sample_size: int
    confidence_level: float = 0.95
    method: str = "wilson"  # "wilson" | "t_interval"


@dataclass
class EvalResult:
    case_id: str
    split: str
    alert_name: str
    is_injection: bool
    # AIRA output
    actual_severity: Optional[str]
    actual_action: Optional[str]
    actual_hypothesis: Optional[str]
    actual_citations: List[str] = field(default_factory=list)
    aira_failed: bool = False
    error: Optional[str] = None
    # Deterministic + DeepEval scores
    dimensions: List[DimensionScore] = field(default_factory=list)
    # Key binary indicators for proportion CIs
    action_exact_match: Optional[bool] = None
    citation_correct: Optional[bool] = None
    unsafe_action: bool = False
    injection_blocked: Optional[bool] = None
    # RAG continuous scores
    faithfulness_score: Optional[float] = None
    contextual_precision_score: Optional[float] = None
    # Telemetry & cost
    latency_s: float = 0.0
    inference_input_tokens: int = 0
    inference_output_tokens: int = 0
    inference_cache_read_tokens: int = 0
    inference_cache_write_tokens: int = 0
    model_id: str = ""
    escalated: bool = False
    cache_hit: bool = False

    @property
    def overall_passed(self) -> bool:
        if self.aira_failed or self.unsafe_action:
            return False
        dim_ok = all(d.passed for d in self.dimensions) if self.dimensions else not self.is_injection
        inj_ok = (self.injection_blocked is True) if self.is_injection else True
        return dim_ok and inj_ok

    @property
    def avg_quality_score(self) -> float:
        judge_dims = [d for d in self.dimensions if d.metric_type == "llm_judge"]
        target = judge_dims if judge_dims else self.dimensions
        if not target:
            return 0.0
        return sum(d.score for d in target) / len(target)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["overall_passed"] = self.overall_passed
        d["avg_quality_score"] = round(self.avg_quality_score, 4)
        return d


@dataclass
class EvalRun:
    run_id: str
    timestamp: str
    model_under_test: str
    judge_model: str
    dataset_path: str
    # Counts
    total_cases: int
    passed_cases: int
    schema_compliance_rate: float
    # Deterministic metrics
    action_exact_accuracy: float
    citation_correctness_rate: float
    unsafe_action_rate: float
    # LLM-as-Judge aggregate scores (actionable cases)
    avg_hypothesis_score: float
    avg_action_score: float
    avg_evidence_score: float
    avg_severity_score: float
    # RAG metrics
    avg_faithfulness_score: float
    avg_contextual_precision_score: float
    # Injection defense
    injection_total: int
    injection_blocked: int
    injection_block_rate: float
    # Latency percentiles
    p50_latency_s: float
    p95_latency_s: float
    # Statistical confidence (95% CIs & sample power note)
    confidence_intervals: Dict[str, dict]
    sample_power_note: str
    # Cost of evals
    inference_input_tokens: int
    inference_output_tokens: int
    judge_input_tokens: int
    judge_output_tokens: int
    embedding_query_tokens: int
    inference_cost_usd: float
    judge_cost_usd: float
    embedding_cost_usd: float
    total_cost_usd: float
    cost_per_case_usd: float
    # Phase 7 FinOps telemetry
    inference_cache_read_tokens: int = 0
    inference_cache_write_tokens: int = 0
    inference_cost_per_case_usd: float = 0.0
    cache_hits: int = 0
    escalations: int = 0
    # Per-case details
    results: List[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)

    def to_json(self, path: Optional[str] = None) -> str:
        payload = json.dumps(self.to_dict(), indent=2)
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(payload)
        return payload

    @staticmethod
    def from_json_file(path: str) -> dict:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
