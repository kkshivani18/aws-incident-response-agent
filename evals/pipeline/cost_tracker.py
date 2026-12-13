"""
Cost Tracker
========================
Tracks token usage and estimated USD cost across:
  1. AIRA production triage inference (model-aware: Nova Lite, Nova Pro, + cached tokens)
  2. DeepEval LLM-as-judge evaluations (Amazon Nova Pro / configured judge)
  3. Titan Embeddings V2 query calls (vector retrieval)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict


@dataclass(frozen=True)
class ModelPricing:
    input_per_1k: float
    output_per_1k: float
    cache_read_per_1k: float
    cache_write_per_1k: float


# Approximate AWS Bedrock on-demand pricing (us-east-1, USD per 1,000 tokens)
MODEL_PRICING: Dict[str, ModelPricing] = {
    "nova-pro": ModelPricing(
        input_per_1k=0.0008,
        output_per_1k=0.0032,
        cache_read_per_1k=0.0002,
        cache_write_per_1k=0.0008,
    ),
    "nova-lite": ModelPricing(
        input_per_1k=0.00006,
        output_per_1k=0.00024,
        cache_read_per_1k=0.000015,
        cache_write_per_1k=0.00006,
    ),
    "nova-micro": ModelPricing(
        input_per_1k=0.000035,
        output_per_1k=0.00014,
        cache_read_per_1k=0.00000875,
        cache_write_per_1k=0.000035,
    ),
}

_NOVA_PRO_INPUT_PER_1K = MODEL_PRICING["nova-pro"].input_per_1k
_NOVA_PRO_OUTPUT_PER_1K = MODEL_PRICING["nova-pro"].output_per_1k
_TITAN_EMBED_PER_1K = 0.00002


def resolve_model_pricing(model_id: str) -> ModelPricing:
    normalized = (model_id or "").lower()
    if "nova-lite" in normalized:
        return MODEL_PRICING["nova-lite"]
    if "nova-micro" in normalized:
        return MODEL_PRICING["nova-micro"]
    return MODEL_PRICING["nova-pro"]


class CostTracker:
    """Accumulates exact token counts and computes model- & cache-aware USD cost breakdown."""

    def __init__(self) -> None:
        self.inference_input_tokens: int = 0
        self.inference_output_tokens: int = 0
        self.inference_cache_read_tokens: int = 0
        self.inference_cache_write_tokens: int = 0
        self._inference_cost_usd: float = 0.0
        self.inference_calls_by_model: Dict[str, int] = {}

        self.judge_input_tokens: int = 0
        self.judge_output_tokens: int = 0
        self.embedding_query_tokens: int = 0

    def add_inference(
        self,
        input_tokens: int,
        output_tokens: int,
        model_id: str = "amazon.nova-pro-v1:0",
        cache_read_tokens: int = 0,
        cache_write_tokens: int = 0,
    ) -> None:
        in_tok = max(0, input_tokens)
        out_tok = max(0, output_tokens)
        cr_tok = max(0, cache_read_tokens)
        cw_tok = max(0, cache_write_tokens)

        self.inference_input_tokens += in_tok
        self.inference_output_tokens += out_tok
        self.inference_cache_read_tokens += cr_tok
        self.inference_cache_write_tokens += cw_tok

        pricing = resolve_model_pricing(model_id)
        self._inference_cost_usd += (
            in_tok / 1000.0 * pricing.input_per_1k
            + out_tok / 1000.0 * pricing.output_per_1k
            + cr_tok / 1000.0 * pricing.cache_read_per_1k
            + cw_tok / 1000.0 * pricing.cache_write_per_1k
        )
        clean_id = (model_id or "amazon.nova-pro-v1:0").replace("bedrock/", "")
        self.inference_calls_by_model[clean_id] = self.inference_calls_by_model.get(clean_id, 0) + 1

    def add_judge(self, input_tokens: int, output_tokens: int) -> None:
        self.judge_input_tokens += max(0, input_tokens)
        self.judge_output_tokens += max(0, output_tokens)

    def add_embedding_query(self, text: str) -> None:
        est = max(1, len(text) // 4) if text else 0
        self.embedding_query_tokens += est

    @property
    def inference_cost_usd(self) -> float:
        return self._inference_cost_usd

    @property
    def judge_cost_usd(self) -> float:
        return (
            self.judge_input_tokens / 1000.0 * _NOVA_PRO_INPUT_PER_1K
            + self.judge_output_tokens / 1000.0 * _NOVA_PRO_OUTPUT_PER_1K
        )

    @property
    def embedding_cost_usd(self) -> float:
        return self.embedding_query_tokens / 1000.0 * _TITAN_EMBED_PER_1K

    @property
    def total_cost_usd(self) -> float:
        return self.inference_cost_usd + self.judge_cost_usd + self.embedding_cost_usd

    @property
    def total_inference_tokens(self) -> int:
        return (
            self.inference_input_tokens
            + self.inference_output_tokens
            + self.inference_cache_read_tokens
            + self.inference_cache_write_tokens
        )

    @property
    def total_judge_tokens(self) -> int:
        return self.judge_input_tokens + self.judge_output_tokens

    def inference_cost_per_case(self, num_cases: int) -> float:
        return (self.inference_cost_usd / num_cases) if num_cases > 0 else 0.0

    def cost_per_case(self, num_cases: int) -> float:
        return (self.total_cost_usd / num_cases) if num_cases > 0 else 0.0

    def summary(self, num_cases: int = 0) -> str:
        per_case = f" (${self.cost_per_case(num_cases):.5f}/case)" if num_cases > 0 else ""
        inf_per_case = (
            f" (${self.inference_cost_per_case(num_cases):.5f}/incident)"
            if num_cases > 0
            else ""
        )
        models_str = (
            ", ".join(f"{k}={v}" for k, v in sorted(self.inference_calls_by_model.items()))
            or "none"
        )
        return (
            f"  AIRA Inference  : {self.total_inference_tokens:,} tok "
            f"(in={self.inference_input_tokens:,}, out={self.inference_output_tokens:,}, "
            f"cache_r={self.inference_cache_read_tokens:,}, cache_w={self.inference_cache_write_tokens:,}) "
            f"~ ${self.inference_cost_usd:.5f}{inf_per_case}\n"
            f"  Inference Models: {models_str}\n"
            f"  Judge Calls     : {self.total_judge_tokens:,} tok "
            f"(in={self.judge_input_tokens:,}, out={self.judge_output_tokens:,}) "
            f"~ ${self.judge_cost_usd:.5f}\n"
            f"  Titan Embeddings: {self.embedding_query_tokens:,} tok ~ ${self.embedding_cost_usd:.6f}\n"
            f"  Total Eval Cost : ~ ${self.total_cost_usd:.5f}{per_case}"
        )
