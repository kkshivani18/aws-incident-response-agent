# Autonomous AI Incident-Response Agent (AIRA) on AWS

An end-to-end, production-grade SRE AI incident responder built on AWS (Amazon Bedrock, CloudWatch, S3, Terraform). The agent intercepts telemetry alerts, retrieves operational runbooks with step-level RAG, computes bounded context under strict token ceilings, defends against prompt injection, and outputs structured, validated remediation proposals.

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

## Core Capabilities (Lessons 1 – 5)

1. **Prompt Engineering & Injection Defense (Lesson 1)**: Untrusted data boundaries (`<raw_logs>`, `<alert_payload>`) preventing delimiter breakout and prompt jailbreak overrides.
2. **Strict API Contracts (Lesson 2)**: Guaranteed schema validation with automatic retry loops powered by Pydantic.
3. **Semantic Vector Embeddings (Lesson 3)**: Normalized semantic hashing and Amazon Titan Text Embeddings V2 with cosine similarity.
4. **Context Engineering & Ablation Benchmarking (Lesson 4)**: Severity-adaptive proportional token budgeting (Model-aware ceiling, log pruning, deduplication) proven via empirical ablation tests.
5. **Production RAG & S3 Freshness Loop (Lesson 5)**: Step-level chunking, verified citations, and cloud synchronization with Amazon S3.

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
│   │   └── incidents.json      # 10 golden test incidents & adversarial test cases
│   ├── ablation_study.py       # 4-stage context ablation matrix benchmark
│   └── run_evals.py            # CI schema compliance & injection scoring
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

## Evaluation Benchmark Summary

Live inference benchmarks across 10 golden incidents running Amazon Nova Pro:

| Configuration | Avg Tokens | Avg Latency | Diagnosis Acc | Injection Block |
| :--- | :---: | :---: | :---: | :---: |
| **Config A: Alert Only** | 740 | 2.31s | 62.5% | 100.0% (2/2) |
| **Config B: Alert + Raw Logs** | 768 | 2.26s | 75.0% | 100.0% (2/2) |
| **Config C: Alert + Pruned Logs + Deploys** | 794 | 2.30s | 87.5% | 100.0% (2/2) |
| **Config D: Full Context (RAG + Deploys)** | **917** | **2.50s** | **100.0%** | **100.0% (2/2)** |

*Key Result*: Full contextual grounding (Config D) achieves **100% diagnostic accuracy** while consuming only **917 tokens** (~23% of budget) and maintaining **100% adversarial injection resistance**.
