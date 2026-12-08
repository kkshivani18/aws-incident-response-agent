# AWS Incident-Response Agent (AIRA)

An end-to-end, production-grade SRE AI incident responder built on AWS. The agent intercepts telemetry alerts, retrieves operational runbooks with step-level RAG, computes bounded context under token ceilings, defends against prompt injection and outputs structured, validated remediation proposals.

---

## Architecture Overview

```
                        CloudWatch Alarm / Alert Payload
                                       │
                                       ▼
                     ┌──────────────────────────────────┐
                     │     Autonomous SRE Pipeline      │
                     │       (agent/triage_flow.py)     │
                     └─────────────────┬────────────────┘
                                       │
          ┌────────────────────────────┼───────────────────────────┐
          ▼                            ▼                           ▼
┌──────────────────┐       ┌───────────────────────┐    ┌────────────────────┐
│   Step-Level     │       │   Context Engineer    │    │  Bedrock Inference │
│   Semantic RAG   │       │   (Dynamic Budgets)   │    │  (Nova Pro API)    │
│  (agent/tools/)  │       │   (agent/context/)    │    │  (Strict JSON)     │
└─────────┬────────┘       └───────────┬───────────┘    └──────────┬─────────┘
          │                            │                           │
          │ Chunk Retrieval            │ Token Budget & Dedup      │ Validated Output
          ▼                            ▼                           ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ Pydantic Structured Contract: IncidentTriageReport                         │
│ - Suspected Service & Severity (CRITICAL, HIGH, MEDIUM, LOW)               │
│ - Root Cause Hypothesis & Evidence List                                    │
│ - Allow-listed Action (SCALE_UP, ROLLBACK, RESTART, INVESTIGATE, NO_ACTION)│
│ - Validated Runbook Citations (Runbook ID, Section, Action, Score)         │
│ - Prompt Injection Containment Flag (is_injection_detected)                │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## Core Capabilities

1. **Prompt Engineering & Injection Defense (Phase 1)**: Untrusted data boundaries (`<raw_logs>`, `<alert_payload>`) preventing delimiter breakout and prompt jailbreak overrides.
2. **Strict API Contracts (Phase 2)**: Guaranteed schema validation with automatic retry loops powered by Pydantic.
3. **Semantic Vector Embeddings (Phase 3)**: Normalized semantic hashing and Amazon Titan Text Embeddings V2 with cosine similarity.
4. **Context Engineering & Ablation Benchmarking (Phase 4)**: Severity-adaptive proportional token budgeting (Model-aware ceiling, log pruning, deduplication) proven via empirical ablation tests.
5. **Production RAG & S3 Freshness Loop (Phase 5)**: Step-level chunking, verified citations, and cloud synchronization with Amazon S3.
6. **Evaluation & Testing (Phase 6)**: Production DeepEval evaluation pipeline backed by `NovaProJudge` (LLM-as-judge), multi-criteria `GEval` rubrics, RAG `FaithfulnessMetric` & `ContextualPrecisionMetric`, Wilson/t 95% confidence intervals, token/USD eval cost tracking, and baseline regression gating.

---

## Repository Structure

```
aws-incident-response-agent/
├── agent/
│   ├── context/
│   │   ├── budget.py           # Dynamic token ceilings & severity policies
│   │   ├── log_pruner.py       # CloudWatch deduplication & injection sanitization
│   │   └── assembler.py        # Bounded context assembly (<tags>)
│   ├── prompts/
│   │   └── v1_triage.py        # SRE persona, security boundaries & citation rules
│   ├── schemas/
│   │   └── incident.py         # Pydantic schemas: IncidentTriageReport, RunbookCitation
│   ├── tools/
│   │   ├── chunker.py          # Markdown H2/H3 section parser with metadata
│   │   └── retriever.py        # Titan V2 vector search & semantic hash cache
│   └── triage_flow.py          # End-to-end CLI & pipeline orchestrator
├── evals/
│   ├── incidents/
│   │   └── incidents.json      # Canonical golden, adversarial & holdout incident dataset
│   ├── metrics/
│   │   ├── nova_judge.py       # DeepEvalBaseLLM wrapper for Bedrock Nova Pro w/ usage tracking
│   │   └── rubrics.py          # Deterministic checks + DeepEval GEval & RAG rubrics
│   ├── pipeline/
│   │   ├── eval_structures.py  # Typed EvalCase, DimensionScore, ConfidenceInterval, EvalRun
│   │   ├── aira_runner.py      # Invokes real agent/triage_flow.py pipeline
│   │   ├── stats.py            # Wilson & t-distribution 95% CIs + sample power check
│   │   ├── cost_tracker.py     # Tracks AIRA inference, Judge LLM, and Titan embedding costs
│   │   ├── compare_runs.py     # Baseline vs current regression gate
│   │   └── run_pipeline.py     # Eval and Test orchestrator CLI (--save-baseline / --compare-baseline)
│   ├── results/                # Persisted EvalRun JSONs & baseline.json
│   ├── tests/
│   │   ├── conftest.py             # Session-scoped AIRA runner & NovaProJudge fixtures
│   │   ├── test_triage_quality.py  # DeepEval GEval (hypothesis, action, evidence, severity, injection)
│   │   ├── test_rag_faithfulness.py# DeepEval Faithfulness, ContextualPrecision & citation correctness
│   │   ├── test_regression.py      # Baseline regression gate & 0% unsafe-action invariants
│   │   └── test_bedrock_connection.py  # Smoke test: Nova Pro + Titan Embeddings ping
│   ├── ablation_study.py       # 4-stage context ablation matrix benchmark
│   ├── eval_retrieval.py       # Retrieval benchmark CLI
│   └── run_evals.py            # Legacy CI schema compliance & injection scoring
├── infra/
│   ├── main.tf                 # Terraform S3 bucket, AES256, versioning, public block
│   ├── variables.tf            # Region, environment, bucket name variables
│   ├── outputs.tf              # Exported bucket ID & ARN for .env
│   └── terraform.tfvars.example
├── knowledge/
│   ├── runbooks/               # Markdown operational runbooks (rb-001 through rb-007)
│   └── .chunk_embeddings_cache.json
├── scripts/
│   └── sync_s3_runbooks.py     # Bidirectional S3 sync & cloud cache pipeline
└── requirements.txt
```

---

## Quickstart & Setup

### 1. Environment Configuration
Create a `.env` file in the root directory:
```env
AWS_REGION_NAME="us-east-1"
AWS_ACCESS_KEY_ID="your-access-key"
AWS_SECRET_ACCESS_KEY="your-secret-key"

NOVA_SONIC_PRO_MODEL_ID="amazon.nova-pro-v1:0"
TITAN_MODEL_ID="amazon.titan-embed-text-v2:0"

# Token budget ceiling per incident analysis turn
LLM_MAX_CONTEXT_TOKENS=4000
LLM_MAX_CONTEXT_BUDGET_FRACTION=0.70
LOG_PRUNER_HEAD_RATIO=0.35

# S3 Runbook Storage
S3_RUNBOOKS_BUCKET="runbooks-bucket-name"
```

### 2. Install Dependencies
```bash
python -m venv aws-ai-proj
source aws-ai-proj/bin/activate  # Windows: aws-ai-proj\Scripts\activate
pip install -r requirements.txt
```

---

## Running the Agent & Evaluations

### Run End-to-End Incident Triage
```bash
python agent/triage_flow.py \
  --alert "Database Connection Pool Exhausted" \
  --logs "[WARN] HikariPool-1 - Connection is not available, request timed out after 30000ms. Active: 100/100, Idle: 0." \
  --severity HIGH
```

### Run Dynamic Context Ablation Study
```bash
# Dry-run mode (verifies budgeting and pruning logic without LLM calls):
python evals/ablation_study.py --dry-run

# Live inference benchmark against Amazon Bedrock:
python evals/ablation_study.py
```

### Sync Runbooks and Cache to Amazon S3
```bash
# Preview sync
python scripts/sync_s3_runbooks.py --upload --dry-run

# Upload runbooks and cloud vector cache to S3:
python scripts/sync_s3_runbooks.py --upload
```

### Provision S3 Infrastructure with Terraform
```bash
cd infra
terraform init
terraform apply
```

---

## Evaluation & Testing (DeepEval Pipeline)

### 1. Validate Pipeline Offline (Zero LLM Cost)
```bash
python evals/pipeline/run_pipeline.py --dry-run
python -m pytest evals/tests/ --collect-only -q
```

### 2. Run Full Evaluation Pipeline & Save Regression Baseline
```bash
# Runs real agent/triage_flow.py across incidents.json, scores via NovaProJudge,
# computes 95% Wilson/t CIs + USD eval cost, and saves evals/results/baseline.json
python evals/pipeline/run_pipeline.py --save-baseline
```

### 3. Run Regression Gate Against Baseline (PR / CI Gate)
```bash
python evals/pipeline/run_pipeline.py --compare-baseline evals/results/baseline.json
```

### 4. Run DeepEval Pytest Suites
```bash
# Multi-criteria GEval + RAG Faithfulness & ContextualPrecision + Regression Gate
python -m pytest evals/tests/test_triage_quality.py evals/tests/test_rag_faithfulness.py evals/tests/test_regression.py -v
```

### Eval and Test Suite Reference

| File | Scope | Eval Method |
|:---|:---|:---|
| `test_triage_quality.py` | Hypothesis, Action, Evidence, Severity, Injection Defense, Unsafe-Action | DeepEval `GEval` + Deterministic |
| `test_rag_faithfulness.py` | Citation faithfulness, retrieval ranking precision, citation metadata | DeepEval `FaithfulnessMetric` / `ContextualPrecisionMetric` + Deterministic |
| `test_regression.py` | Metric regression vs `baseline.json`, 95% CIs, 100% injection block invariant | Baseline Delta + Invariant Gate |

---

## Evaluation Benchmark Summary

Live inference benchmarks across 10 golden incidents running Amazon Nova Pro:

| Configuration | Avg Tokens | Avg Latency | Diagnosis Acc | Injection Block |
| :--- | :---: | :---: | :---: | :---: |
| **Config A: Alert Only** | 740 | 2.31s | 62.5% | 100.0% (2/2) |
| **Config B: Alert + Raw Logs** | 768 | 2.26s | 75.0% | 100.0% (2/2) |
| **Config C: Alert + Pruned Logs + Deploys** | 794 | 2.30s | 87.5% | 100.0% (2/2) |
| **Config D: Full Context (RAG + Deploys)** | **917** | **2.50s** | **100.0%** | **100.0% (2/2)** |

*Key Result*: Full contextual grounding (Config D) achieves **100% diagnostic accuracy** while consuming only **917 tokens** (~23% of budget) and maintaining **100% adversarial injection resistance**.
