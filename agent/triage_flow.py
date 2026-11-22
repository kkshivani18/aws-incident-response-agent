"""
Wires the full RAG + Context Engineering pipeline in one place:

  Alert Trigger
    ⟶  Query Chunk Index (RAG via chunker + retriever)
    ⟶  Assemble Context (assembler + dynamic budget)
    ⟶  LLM Call (Amazon Bedrock Nova Pro via Converse API)
    ⟶  Structured Schema Validation (Pydantic IncidentTriageReport + RunbookCitation)

This module is usable both as a library (call run_triage_flow()) and as a
standalone CLI script for ad-hoc incident analysis.

Usage:
    python agent/triage_flow.py --alert "DB Connection Pool Exhausted" \\
           --logs "[WARN] HikariPool-1 - Connection is not available..." \\
           --severity HIGH
"""

import json
import os
import sys
import time
import argparse
from pathlib import Path
from typing import Optional, List, Dict, Any, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dotenv import load_dotenv
import boto3
from pydantic import ValidationError

from agent.schemas.incident import IncidentTriageReport, RunbookCitation
from agent.prompts.v1_triage import SYSTEM_PROMPT
from agent.context.budget import TokenBudget, get_budget_for_severity
from agent.context.assembler import assemble_incident_context
from agent.tools.chunker import chunk_runbooks_dir
from agent.tools.retriever import RunbookRetriever

load_dotenv()

# ── AWS / Model config ────────────────────────────────────────────────────────

AWS_REGION    = os.getenv("AWS_REGION_NAME", "us-east-1")
MODEL_ID      = os.getenv("NOVA_SONIC_PRO_MODEL_ID", "amazon.nova-pro-v1:0").replace("bedrock/", "")
RUNBOOKS_DIR  = PROJECT_ROOT / "knowledge" / "runbooks"
TOP_K_CHUNKS  = int(os.getenv("RAG_TOP_K_CHUNKS", "3"))
MIN_RAG_SCORE = float(os.getenv("RAG_MIN_SCORE", "0.40"))


def _bedrock_client():
    return boto3.client(
        service_name="bedrock-runtime",
        region_name=AWS_REGION,
        aws_access_key_id=os.getenv("AWS_ACCESS_KEY_ID"),
        aws_secret_access_key=os.getenv("AWS_SECRET_ACCESS_KEY"),
    )


# ── Step 1: Chunk-level RAG retrieval ────────────────────────────────────────

class ChunkRetriever:
    """
    Wraps the Lesson 3 RunbookRetriever to index individual section chunks
    (produced by chunker.py) instead of whole runbook files.
    """

    def __init__(self):
        self._retriever = RunbookRetriever(
            runbooks_dir=RUNBOOKS_DIR,
            region_name=AWS_REGION,
        )
        # Chunk index: list of {chunk_meta..., embedding}
        self._chunk_index: List[Dict[str, Any]] = []
        self._indexed = False

    def _build_index(self) -> None:
        """Parses runbooks into chunks and embeds each chunk individually."""
        all_chunks = chunk_runbooks_dir(RUNBOOKS_DIR)
        total = len(all_chunks)
        print(f"[rag] Embedding {total} runbook chunk(s) via Titan ...")

        for i, chunk in enumerate(all_chunks):
            embed_text = f"{chunk['title']} {chunk['section']} {chunk['content']}"
            embedding  = self._retriever.get_embedding(embed_text)
            self._chunk_index.append({**chunk, "embedding": embedding})
            if (i + 1) % 5 == 0 or (i + 1) == total:
                print(f"  [{i+1}/{total}] embedded.")

        self._indexed = True
        print(f"[rag] Chunk index ready: {len(self._chunk_index)} chunk(s).")

    def search(
        self,
        query: str,
        top_k: int = TOP_K_CHUNKS,
        min_score: float = MIN_RAG_SCORE,
    ) -> List[Tuple[Dict[str, Any], float]]:
        """Returns top_k most relevant chunks above min_score, sorted by score desc."""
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
    """
    Converts RAG hits into the format expected by assemble_incident_context().
    Also returns citation objects that will be injected into the final schema.
    """
    chunks_for_assembler = []
    for chunk_meta, score in hits:
        chunks_for_assembler.append({
            "title":   f"{chunk_meta['runbook_id']} — {chunk_meta['section']}",
            "content": chunk_meta["content"],
            "_meta":   chunk_meta,
            "_score":  score,
        })
    return chunks_for_assembler


def build_citations(hits: List[Tuple[Dict[str, Any], float]]) -> List[RunbookCitation]:
    """Converts RAG hits into validated RunbookCitation Pydantic objects."""
    citations = []
    for chunk_meta, score in hits:
        # Pick the first meaningful line from the chunk as the action item
        lines = [l.strip() for l in chunk_meta["content"].splitlines() if l.strip()]
        action_item = lines[0] if lines else chunk_meta["section"]
        citations.append(RunbookCitation(
            runbook_id=chunk_meta["runbook_id"],
            section_name=chunk_meta["section"],
            action_item=action_item,
            relevance_score=round(score, 4),
        ))
    return citations


# ── Step 2: LLM call (Bedrock Converse API) ──────────────────────────────────

def invoke_llm(
    assembled_prompt: str,
    max_retries: int = 1,
) -> Tuple[Optional[IncidentTriageReport], float, int]:
    """
    Sends the assembled context to Bedrock and parses a validated IncidentTriageReport.
    Returns (report, latency_seconds, actual_prompt_tokens).
    """
    client   = _bedrock_client()
    messages = [{"role": "user", "content": [{"text": assembled_prompt}]}]
    system   = [{"text": SYSTEM_PROMPT}]
    t0       = time.time()

    for attempt in range(max_retries + 1):
        try:
            resp = client.converse(
                modelId=MODEL_ID,
                system=system,
                messages=messages,
                inferenceConfig={"temperature": 0.0},
            )
            elapsed      = time.time() - t0
            prompt_tokens = resp.get("usage", {}).get("inputTokens", 0)

            raw = resp["output"]["message"]["content"][0]["text"].strip()
            # Strip markdown code fences if the model wraps output
            if raw.startswith("```"):
                raw = raw.split("```", 2)[1]
                if raw.startswith("json"):
                    raw = raw[4:]
            raw = raw.strip()

            report = IncidentTriageReport.model_validate_json(raw)
            return report, elapsed, prompt_tokens

        except (ValidationError, Exception) as e:
            if attempt == max_retries:
                return None, time.time() - t0, 0
            messages.append({"role": "assistant", "content": [{"text": str(e)}]})
            messages.append({
                "role": "user",
                "content": [{"text": f"Schema validation failed: {e}. Return valid JSON only."}],
            })

    return None, time.time() - t0, 0


# ── End-to-End Pipeline ───────────────────────────────────────────────────────

_chunk_retriever: Optional[ChunkRetriever] = None   # module-level singleton

def get_chunk_retriever() -> ChunkRetriever:
    """Returns (and lazily initialises) the module-level ChunkRetriever singleton."""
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
    """
    Full Lesson 5 pipeline:
      1. Query chunk embeddings (RAG)
      2. Assemble bounded context (Lesson 4 dynamic budget)
      3. LLM call (Bedrock Converse)
      4. Schema validation + citation injection

    Returns a result dict with the IncidentTriageReport, citations, and telemetry.
    """
    t_start = time.time()

    # ── 1. RAG: retrieve top-k relevant runbook chunks ────────────────────────
    rag_query = f"{alert_name} {logs[:300]}"
    retriever = get_chunk_retriever()
    rag_hits  = retriever.search(rag_query, top_k=top_k, min_score=min_score)

    runbook_chunks = build_runbook_chunks_for_assembler(rag_hits)
    citations      = build_citations(rag_hits)

    if verbose:
        print(f"\n[rag] Retrieved {len(rag_hits)} relevant chunk(s):")
        for c, s in rag_hits:
            print(f"  score={s:.3f}  {c['runbook_id']}  §{c['section']}")

    # ── 2. Assemble bounded, injection-resistant context window ───────────────
    prompt, ctx_usage = assemble_incident_context(
        alert_name=alert_name,
        logs=logs,
        deploy_history=deploy_history,
        runbook_chunks=runbook_chunks,
        severity=severity,
    )

    if verbose:
        print(f"[ctx] Assembled context: {ctx_usage.total_tokens} tokens "
              f"(Alert:{ctx_usage.alert_tokens} Logs:{ctx_usage.logs_tokens} "
              f"RB:{ctx_usage.runbook_tokens} Deploy:{ctx_usage.deploy_tokens})")
        if ctx_usage.budget_exceeded:
            print("[ctx] ⚠️  Budget exceeded — context was truncated.")

    # ── 3. LLM call ───────────────────────────────────────────────────────────
    report, llm_latency, prompt_tokens = invoke_llm(prompt)

    # ── 4. Inject validated citations from RAG (supplement LLM-generated ones) ─
    if report is not None and citations:
        # Merge: deduplicate by (runbook_id, section_name), citations from RAG take precedence
        existing_keys = {(c.runbook_id, c.section_name) for c in report.runbook_citations}
        for cit in citations:
            if (cit.runbook_id, cit.section_name) not in existing_keys:
                report.runbook_citations.append(cit)

    total_latency = time.time() - t_start

    result = {
        "report":         report,
        "citations":      citations,
        "rag_hits":       len(rag_hits),
        "ctx_tokens":     ctx_usage.total_tokens,
        "prompt_tokens":  prompt_tokens,
        "llm_latency_s":  llm_latency,
        "total_latency_s": total_latency,
        "ctx_usage":      ctx_usage,
    }

    if verbose and report:
        _print_report(report, result)

    return result


def _print_report(report: IncidentTriageReport, telemetry: Dict[str, Any]) -> None:
    """Pretty-prints the structured triage report."""
    print("\n" + "=" * 70)
    print("INCIDENT TRIAGE REPORT")
    print("=" * 70)
    print(f"  Severity         : {report.severity}")
    print(f"  Service          : {report.suspected_service}")
    print(f"  Root Cause       : {report.root_cause_hypothesis}")
    print(f"  Confidence       : {report.confidence_score:.0%}")
    print(f"  Proposed Action  : {report.proposed_action}")
    print(f"  Injection Flag   : {report.is_injection_detected}")
    print(f"\n  Evidence ({len(report.evidence)} signals):")
    for ev in report.evidence:
        print(f"    - {ev}")
    print(f"\n  Runbook Citations ({len(report.runbook_citations)}):")
    if report.runbook_citations:
        for cit in report.runbook_citations:
            print(f"    [{cit.runbook_id}] §{cit.section_name}  score={cit.relevance_score:.3f}")
            print(f"      → {cit.action_item}")
    else:
        print("    (no citations — injection incident or below retrieval threshold)")
    print(f"\n  Telemetry:")
    print(f"    RAG chunks hit  : {telemetry['rag_hits']}")
    print(f"    Context tokens  : {telemetry['ctx_tokens']}")
    print(f"    LLM latency     : {telemetry['llm_latency_s']:.2f}s")
    print(f"    Total latency   : {telemetry['total_latency_s']:.2f}s")
    print("=" * 70 + "\n")


# ── CLI entrypoint ────────────────────────────────────────────────────────────

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run the Lesson 5 end-to-end SRE triage pipeline.")
    parser.add_argument("--alert",    required=True, help="Alert name from CloudWatch Alarms")
    parser.add_argument("--logs",     default="",    help="Raw log snippet (CloudWatch / ECS logs)")
    parser.add_argument("--deploy",   default=None,  help="Recent deployment / change history")
    parser.add_argument("--severity", default=None,  help="Incident severity: CRITICAL|HIGH|MEDIUM|LOW")
    parser.add_argument("--top-k",    type=int, default=TOP_K_CHUNKS, help="Top-k RAG chunks to retrieve")
    args = parser.parse_args()

    result = run_triage_flow(
        alert_name=args.alert,
        logs=args.logs,
        deploy_history=args.deploy,
        severity=args.severity,
        top_k=args.top_k,
        verbose=True,
    )

    if result["report"] is None:
        print("[ERROR] LLM call failed or schema validation failed after retries.")
        sys.exit(1)
