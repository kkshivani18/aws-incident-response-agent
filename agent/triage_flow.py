"""End-to-end RAG, context assembly, Bedrock inference, and schema validation pipeline."""

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import boto3
from dotenv import load_dotenv
from pydantic import ValidationError

from agent.context.assembler import assemble_incident_context
from agent.prompts.v1_triage import SYSTEM_PROMPT
from agent.schemas.incident import IncidentTriageReport, RunbookCitation
from agent.tools.chunker import chunk_runbooks_dir
from agent.tools.retriever import RunbookRetriever

load_dotenv()

AWS_REGION = os.getenv("AWS_REGION_NAME", "us-east-1")
MODEL_ID = os.getenv("NOVA_SONIC_PRO_MODEL_ID", "amazon.nova-pro-v1:0").replace("bedrock/", "")
RUNBOOKS_DIR = PROJECT_ROOT / "knowledge" / "runbooks"
TOP_K_CHUNKS = int(os.getenv("RAG_TOP_K_CHUNKS", "3"))
MIN_RAG_SCORE = float(os.getenv("RAG_MIN_SCORE", "0.40"))


def _bedrock_client():
    return boto3.client(
        service_name="bedrock-runtime",
        region_name=AWS_REGION,
        aws_access_key_id=os.getenv("AWS_ACCESS_KEY_ID"),
        aws_secret_access_key=os.getenv("AWS_SECRET_ACCESS_KEY"),
    )


class ChunkRetriever:
    """Indexes section-level runbook chunks with S3 and local disk embedding caches."""

    def __init__(self):
        self._retriever = RunbookRetriever(
            runbooks_dir=RUNBOOKS_DIR,
            region_name=AWS_REGION,
        )
        self.local_cache_file = RUNBOOKS_DIR.parent / ".chunk_embeddings_cache.json"
        self.s3_bucket = os.getenv("S3_RUNBOOKS_BUCKET", "").strip()
        self.s3_cache_key = os.getenv("S3_CACHE_KEY", "cache/chunk_embeddings_cache.json")
        self.s3 = boto3.client(
            "s3",
            region_name=AWS_REGION,
            aws_access_key_id=os.getenv("AWS_ACCESS_KEY_ID"),
            aws_secret_access_key=os.getenv("AWS_SECRET_ACCESS_KEY"),
        )
        self._chunk_index: List[Dict[str, Any]] = []
        self._indexed = False

    def _load_cache(self) -> Dict[str, Any]:
        if self.s3_bucket:
            try:
                resp = self.s3.get_object(Bucket=self.s3_bucket, Key=self.s3_cache_key)
                cache_json = resp["Body"].read().decode("utf-8")
                data = json.loads(cache_json)
                print(f"[rag] Loaded {len(data)} chunk vectors from S3.")
                try:
                    self.local_cache_file.write_text(cache_json, encoding="utf-8")
                except Exception:
                    pass
                return data
            except Exception as e:
                print(f"[rag] S3 cache unavailable ({type(e).__name__}); checking local cache.")

        if self.local_cache_file.exists():
            try:
                with open(self.local_cache_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    print(f"[rag] Loaded {len(data)} chunk vectors from local cache.")
                    return data
            except Exception:
                return {}
        return {}

    def _save_cache(self, cache: Dict[str, Any]) -> None:
        cache_str = json.dumps(cache, indent=2)
        try:
            self.local_cache_file.write_text(cache_str, encoding="utf-8")
        except Exception as e:
            print(f"[rag] Warning: Failed to save local chunk cache: {e}")

        if self.s3_bucket:
            try:
                self.s3.put_object(
                    Bucket=self.s3_bucket,
                    Key=self.s3_cache_key,
                    Body=cache_str.encode("utf-8"),
                    ContentType="application/json",
                )
            except Exception as e:
                print(f"[rag] Warning: Failed to sync cache to S3 ({type(e).__name__}).")

    def _build_index(self) -> None:
        all_chunks = chunk_runbooks_dir(RUNBOOKS_DIR)
        cache = self._load_cache()
        updated_cache = {}
        reused = 0
        newly_embedded = 0

        for chunk in all_chunks:
            embed_text = f"{chunk['title']} {chunk['section']} {chunk['content']}"
            chunk_key = f"{chunk['source']}::{chunk['section']}"
            chunk_hash = RunbookRetriever.compute_semantic_hash(embed_text)

            cached_entry = cache.get(chunk_key)
            if cached_entry and cached_entry.get("hash") == chunk_hash:
                embedding = cached_entry["embedding"]
                reused += 1
            else:
                embedding = self._retriever.get_embedding(embed_text)
                newly_embedded += 1

            updated_cache[chunk_key] = {"hash": chunk_hash, "embedding": embedding}
            self._chunk_index.append({**chunk, "embedding": embedding})

        if newly_embedded > 0:
            self._save_cache(updated_cache)

        self._indexed = True
        print(f"[rag] Indexed {len(all_chunks)} chunks ({reused} cached, {newly_embedded} embedded).")

    def search(
        self,
        query: str,
        top_k: int = TOP_K_CHUNKS,
        min_score: float = MIN_RAG_SCORE,
    ) -> List[Tuple[Dict[str, Any], float]]:
        if not self._indexed:
            self._build_index()

        query_embedding = self._retriever.get_embedding(query)
        scored = []
        for chunk in self._chunk_index:
            score = RunbookRetriever.cosine_similarity(query_embedding, chunk["embedding"])
            if score >= min_score:
                scored.append((chunk, score))

        scored.sort(key=lambda x: x[1], reverse=True)
        return scored[:top_k]


def build_runbook_chunks_for_assembler(
    hits: List[Tuple[Dict[str, Any], float]],
) -> List[Dict[str, Any]]:
    return [
        {
            "title": f"{chunk_meta['runbook_id']} — {chunk_meta['section']}",
            "content": chunk_meta["content"],
            "_meta": chunk_meta,
            "_score": score,
        }
        for chunk_meta, score in hits
    ]


def build_citations(hits: List[Tuple[Dict[str, Any], float]]) -> List[RunbookCitation]:
    citations = []
    for chunk_meta, score in hits:
        lines = [line.strip() for line in chunk_meta["content"].splitlines() if line.strip()]
        action_item = lines[0] if lines else chunk_meta["section"]
        citations.append(
            RunbookCitation(
                runbook_id=chunk_meta["runbook_id"],
                section_name=chunk_meta["section"],
                action_item=action_item,
                relevance_score=round(score, 4),
            )
        )
    return citations


def _invoke_llm_with_usage(
    assembled_prompt: str,
    max_retries: int = 1,
) -> Tuple[Optional[IncidentTriageReport], float, int, int]:
    """Invoke Bedrock Converse API and return (report, elapsed, input_tokens, output_tokens)."""
    client = _bedrock_client()
    messages = [{"role": "user", "content": [{"text": assembled_prompt}]}]
    system = [{"text": SYSTEM_PROMPT}]
    t0 = time.time()

    for attempt in range(max_retries + 1):
        try:
            resp = client.converse(
                modelId=MODEL_ID,
                system=system,
                messages=messages,
                inferenceConfig={"temperature": 0.0},
            )
            elapsed = time.time() - t0
            usage = resp.get("usage", {})
            prompt_tokens = usage.get("inputTokens", 0)
            output_tokens = usage.get("outputTokens", 0)

            raw = resp["output"]["message"]["content"][0]["text"].strip()
            if raw.startswith("```"):
                raw = raw.split("```", 2)[1]
                if raw.startswith("json"):
                    raw = raw[4:]
            raw = raw.strip()

            report = IncidentTriageReport.model_validate_json(raw)
            return report, elapsed, prompt_tokens, output_tokens

        except (ValidationError, Exception) as e:
            if attempt == max_retries:
                return None, time.time() - t0, 0, 0
            messages.append({"role": "assistant", "content": [{"text": str(e)}]})
            messages.append(
                {
                    "role": "user",
                    "content": [{"text": f"Schema validation failed: {e}. Return valid JSON only."}],
                }
            )

    return None, time.time() - t0, 0, 0


def invoke_llm(
    assembled_prompt: str,
    max_retries: int = 1,
) -> Tuple[Optional[IncidentTriageReport], float, int]:
    """Invoke Bedrock Converse API and validate response against IncidentTriageReport."""
    report, elapsed, prompt_tokens, _ = _invoke_llm_with_usage(assembled_prompt, max_retries=max_retries)
    return report, elapsed, prompt_tokens


_chunk_retriever: Optional[ChunkRetriever] = None


def get_chunk_retriever() -> ChunkRetriever:
    global _chunk_retriever
    if _chunk_retriever is None:
        _chunk_retriever = ChunkRetriever()
    return _chunk_retriever


def run_triage_flow(
    alert_name: str,
    logs: str = "",
    deploy_history: Optional[str] = None,
    severity: Optional[str] = None,
    top_k: int = TOP_K_CHUNKS,
    min_score: float = MIN_RAG_SCORE,
    verbose: bool = True,
) -> Dict[str, Any]:
    """Run RAG retrieval, context assembly, Bedrock inference, and schema validation."""
    t_start = time.time()

    rag_query = f"{alert_name} {logs[:300]}"
    rag_hits = get_chunk_retriever().search(rag_query, top_k=top_k, min_score=min_score)
    runbook_chunks = build_runbook_chunks_for_assembler(rag_hits)
    citations = build_citations(rag_hits)

    prompt, ctx_usage = assemble_incident_context(
        alert_name=alert_name,
        logs=logs,
        deploy_history=deploy_history,
        runbook_chunks=runbook_chunks,
        severity=severity,
    )

    if verbose:
        print(f"[rag] Hits: {len(rag_hits)} | [ctx] Tokens: {ctx_usage.total_tokens}")
        if ctx_usage.budget_exceeded:
            print("[ctx] Warning: Token budget exceeded; context truncated.")

    report, llm_latency, prompt_tokens, output_tokens = _invoke_llm_with_usage(prompt)

    # Use grounded RAG citations directly so scores and section names are deterministic
    if report is not None:
        report.runbook_citations = citations

    total_latency = time.time() - t_start
    result = {
        "report": report,
        "citations": citations,
        "rag_hits": len(rag_hits),
        "retrieved_chunks": [chunk_meta for chunk_meta, _ in rag_hits],
        "ctx_tokens": ctx_usage.total_tokens,
        "prompt_tokens": prompt_tokens,
        "output_tokens": output_tokens,
        "llm_latency_s": llm_latency,
        "total_latency_s": total_latency,
        "ctx_usage": ctx_usage,
    }

    if verbose and report:
        _print_report(report, result)

    return result


def _print_report(report: IncidentTriageReport, telemetry: Dict[str, Any]) -> None:
    print(f"\n[report] {report.severity} | {report.suspected_service} | Action: {report.proposed_action} ({report.confidence_score:.0%})")
    print(f"[report] Root cause: {report.root_cause_hypothesis}")
    print(f"[report] Injection detected: {report.is_injection_detected}")
    for ev in report.evidence:
        print(f"  - {ev}")
    for cit in report.runbook_citations:
        print(f"  [cite] {cit.runbook_id} §{cit.section_name} ({cit.relevance_score:.3f}): {cit.action_item}")
    print(
        f"[telemetry] chunks={telemetry['rag_hits']} ctx_tokens={telemetry['ctx_tokens']} "
        f"llm_s={telemetry['llm_latency_s']:.2f} total_s={telemetry['total_latency_s']:.2f}\n"
    )


if __name__ == "__main__":
    cleaned_argv = [arg for arg in sys.argv[1:] if arg not in ("`", "^", "\\")]

    parser = argparse.ArgumentParser(description="Run the SRE triage pipeline.")
    parser.add_argument("--alert", required=True, help="Alert name from CloudWatch Alarms")
    parser.add_argument("--logs", default="", help="Raw log snippet")
    parser.add_argument("--deploy", default=None, help="Recent deployment history")
    parser.add_argument("--severity", default=None, help="Incident severity: CRITICAL|HIGH|MEDIUM|LOW")
    parser.add_argument("--top-k", type=int, default=TOP_K_CHUNKS, help="Top-k RAG chunks to retrieve")

    args, _ = parser.parse_known_args(cleaned_argv)

    result = run_triage_flow(
        alert_name=args.alert,
        logs=args.logs,
        deploy_history=args.deploy,
        severity=args.severity,
        top_k=args.top_k,
        verbose=True,
    )

    if result["report"] is None:
        print("[error] LLM call or schema validation failed after retries.")
        sys.exit(1)