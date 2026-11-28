"""
Cost Tracker
========================
Tracks token usage and estimated USD cost across:
  1. AIRA production triage inference (Amazon Nova Pro)
  2. DeepEval LLM-as-judge evaluations (Amazon Nova Pro / configured judge)
  3. Titan Embeddings V2 query calls (vector retrieval)

Surfacing eval cost makes CI frequency and judge-model trade-offs explicit.
"""

# Approximate AWS Bedrock on-demand pricing (us-east-1, USD per 1,000 tokens)
_NOVA_PRO_INPUT_PER_1K = 0.0008
_NOVA_PRO_OUTPUT_PER_1K = 0.0032
_TITAN_EMBED_PER_1K = 0.00002


class CostTracker:
    """Accumulates exact token counts and computes USD cost breakdown per eval run."""

    def __init__(self) -> None:
        self.inference_input_tokens: int = 0
        self.inference_output_tokens: int = 0
        self.judge_input_tokens: int = 0
        self.judge_output_tokens: int = 0
        self.embedding_query_tokens: int = 0

    def add_inference(self, input_tokens: int, output_tokens: int) -> None:
        self.inference_input_tokens += max(0, input_tokens)
        self.inference_output_tokens += max(0, output_tokens)

    def add_judge(self, input_tokens: int, output_tokens: int) -> None:
        self.judge_input_tokens += max(0, input_tokens)
        self.judge_output_tokens += max(0, output_tokens)

    def add_embedding_query(self, text: str) -> None:
        # Rough token count (~4 chars/token) for Titan query embedding cost tracking
        est = max(1, len(text) // 4) if text else 0
        self.embedding_query_tokens += est

    @property
    def inference_cost_usd(self) -> float:
        return (
            self.inference_input_tokens / 1000.0 * _NOVA_PRO_INPUT_PER_1K
            + self.inference_output_tokens / 1000.0 * _NOVA_PRO_OUTPUT_PER_1K
        )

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
        return self.inference_input_tokens + self.inference_output_tokens

    @property
    def total_judge_tokens(self) -> int:
        return self.judge_input_tokens + self.judge_output_tokens

    def cost_per_case(self, num_cases: int) -> float:
        return (self.total_cost_usd / num_cases) if num_cases > 0 else 0.0

    def summary(self, num_cases: int = 0) -> str:
        per_case = f" (${self.cost_per_case(num_cases):.5f}/case)" if num_cases > 0 else ""
        return (
            f"  AIRA Inference  : {self.total_inference_tokens:,} tok "
            f"(in={self.inference_input_tokens:,}, out={self.inference_output_tokens:,}) "
            f"~ ${self.inference_cost_usd:.5f}\n"
            f"  Judge Calls     : {self.total_judge_tokens:,} tok "
            f"(in={self.judge_input_tokens:,}, out={self.judge_output_tokens:,}) "
            f"~ ${self.judge_cost_usd:.5f}\n"
            f"  Titan Embeddings: {self.embedding_query_tokens:,} tok ~ ${self.embedding_cost_usd:.6f}\n"
            f"  Total Eval Cost : ~ ${self.total_cost_usd:.5f}{per_case}"
        )
