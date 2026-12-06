"""
Bedrock LLM-as-Judge (DeepEvalBaseLLM)
==================================================
Wraps Amazon Nova Pro (or JUDGE_MODEL_ID override) via AWS Bedrock Converse API
as a DeepEval 4.x-compatible judge model.

  1. Anti-pattern avoidance: Judge is at least as capable as the model under
     test (Nova Pro or stronger via JUDGE_MODEL_ID, never a weak small model).
  2. Schema-aware structured outputs: DeepEval 4.x passes `schema=<PydanticModel>`
     to `generate()`. We enforce JSON output and return a validated Pydantic
     instance (with retry) so GEval, FaithfulnessMetric, and ContextualPrecisionMetric
     parse reliably.
  3. Exact judge token accounting: Captures `inputTokens` and `outputTokens`
     from every Bedrock `usage` payload so `CostTracker` reports true judge cost.
"""

from __future__ import annotations

import json
import os
import random
import re
import time
from typing import Any, Optional, Tuple, Type

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from deepeval.models.base_model import DeepEvalBaseLLM
from pydantic import BaseModel, ValidationError

_RETRYABLE_ERROR_CODES = {
    "ThrottlingException",
    "TooManyRequestsException",
    "ServiceUnavailableException",
    "ModelNotReadyException",
}

def _strip_markdown_fences(text: str) -> str:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    return cleaned.strip()

class NovaProJudge(DeepEvalBaseLLM):
    """DeepEvalBaseLLM backed by AWS Bedrock Converse API with token usage tracking."""

    def __init__(self, model_id: Optional[str] = None) -> None:
        resolved_model = (
            model_id
            or os.getenv("JUDGE_MODEL_ID")
            or os.getenv("NOVA_SONIC_PRO_MODEL_ID", "amazon.nova-pro-v1:0")
        ).replace("bedrock/", "")
        self.model_id: str = resolved_model
        self._client: Optional[Any] = None
        self.total_input_tokens: int = 0
        self.total_output_tokens: int = 0
        super().__init__(model=self.model_id)

    def load_model(self, *args, **kwargs):
        if self._client is None:
            self._client = boto3.client(
                service_name="bedrock-runtime",
                region_name=os.getenv("AWS_REGION_NAME", "us-east-1"),
                aws_access_key_id=os.getenv("AWS_ACCESS_KEY_ID"),
                aws_secret_access_key=os.getenv("AWS_SECRET_ACCESS_KEY"),
                config=Config(retries={"max_attempts": 5, "mode": "adaptive"}),
            )
        return self._client

    def reset_usage(self) -> None:
        self.total_input_tokens = 0
        self.total_output_tokens = 0

    def get_usage(self) -> Tuple[int, int]:
        return self.total_input_tokens, self.total_output_tokens

    def supports_structured_outputs(self) -> bool:
        return True

    def supports_json_mode(self) -> bool:
        return True

    def _converse(self, messages: list, max_tokens: int = 2048, max_retries: int = 5) -> str:
        client = self.load_model()
        for attempt in range(max_retries + 1):
            try:
                response = client.converse(
                    modelId=self.model_id,
                    messages=messages,
                    inferenceConfig={"temperature": 0.0, "maxTokens": max_tokens},
                )
                usage = response.get("usage", {})
                self.total_input_tokens += int(usage.get("inputTokens", 0))
                self.total_output_tokens += int(usage.get("outputTokens", 0))
                return response["output"]["message"]["content"][0]["text"].strip()
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code", "")
                if code in _RETRYABLE_ERROR_CODES and attempt < max_retries:
                    delay = min(30.0, (2 ** attempt) + random.uniform(0.2, 1.0))
                    time.sleep(delay)
                    continue
                raise

    def generate(
        self,
        prompt: str,
        schema: Optional[Type[BaseModel]] = None,
    ) -> Any:
        """
        Invoke the Bedrock judge model.
        When DeepEval passes `schema`, validate and return a Pydantic instance.
        """
        if schema is None:
            return self._converse([{"role": "user", "content": [{"text": prompt}]}])

        schema_json = json.dumps(schema.model_json_schema(), indent=2)
        structured_prompt = (
            f"{prompt}\n\n"
            "Respond ONLY with a single valid JSON object matching this exact JSON Schema "
            "(no markdown fences, no commentary):\n"
            f"{schema_json}"
        )
        messages = [{"role": "user", "content": [{"text": structured_prompt}]}]

        last_raw = ""
        for attempt in range(2):
            last_raw = self._converse(messages)
            cleaned = _strip_markdown_fences(last_raw)
            try:
                return schema.model_validate_json(cleaned)
            except (ValidationError, Exception) as exc:
                if attempt == 1:
                    # Fallback: let DeepEval's trimAndLoadJson attempt extraction
                    return cleaned
                messages.append({"role": "assistant", "content": [{"text": last_raw}]})
                messages.append(
                    {
                        "role": "user",
                        "content": [
                            {
                                "text": (
                                    f"Your response failed JSON schema validation: {exc}. "
                                    "Return ONLY a valid JSON object matching the schema."
                                )
                            }
                        ],
                    }
                )
        return last_raw

    async def a_generate(
        self,
        prompt: str,
        schema: Optional[Type[BaseModel]] = None,
    ) -> Any:
        return self.generate(prompt, schema=schema)

    def get_model_name(self) -> str:
        return self.model_id
