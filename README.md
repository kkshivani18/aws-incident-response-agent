# AWS Incident-Response Agent (AIRA)

AIRA is an end-to-end AWS incident-response agent that diagnoses telemetry-driven
incidents, retrieves relevant operational runbooks, proposes a bounded remediation,
and can pause before any mutating action for explicit human approval.

The project currently implements Phases 1–8: prompt and schema safety, embeddings,
context control, RAG, evaluation, FinOps controls, and production guardrails.

## Implemented Capabilities

### Phase 1 - Prompt Engineering and Injection Defense
- Bound incident data inside explicit prompt sections.
- Detect prompt-injection indicators in alerts and logs.
- Keep operational instructions separate from untrusted telemetry.

### Phase 2 - Strict Structured Outputs
- Validate model responses with Pydantic schemas.
- Retry malformed model output.
- Return a typed `IncidentTriageReport` instead of free-form text.

### Phase 3 - Embeddings and Vector Retrieval
- Generate Amazon Titan Text Embeddings V2 vectors.
- Use semantic similarity with normalized local and cloud caching.
- Store and retrieve runbook knowledge from the knowledge base and S3.

### Phase 4 - Context Engineering
- Assemble context within a configurable token budget.
- Apply severity-aware context budgets.
- Prune, deduplicate, and rank CloudWatch-style log data.
- Benchmark alert-only, logs, deployment history, and RAG configurations.

### Phase 5 - Production RAG
- Chunk runbooks into section-level, metadata-rich units.
- Retrieve relevant runbook sections with scores and source metadata.
- Validate citations against runbook sections.
- Synchronize runbooks and the embedding cache with S3.

### Phase 6 - Evaluation and Regression Testing
- Run real triage cases through a DeepEval and deterministic scoring pipeline.
- Score diagnosis, severity, evidence grounding, action choice, RAG faithfulness,
  contextual precision, citation correctness, and unsafe actions.
- Report Wilson/t 95% confidence intervals and evaluation cost.
- Block pull requests with an offline CI gate and optional live AWS regression gate.

### Phase 7 - FinOps Controls
- Route routine incidents to Nova Lite and risky or uncertain incidents to Nova Pro.
- Cache repeated alert/log signatures to reduce duplicate inference.
- Use prompt cache points and report Bedrock cache-read/cache-write usage.
- Apply RPM and TPM token-bucket limits.
- Track Lite, Pro, judge, embedding, and cache token costs.

### Phase 8 - Guardrails and Safe Remediation
- Run read-only CloudWatch Logs, CloudWatch Metrics, and ECS deployment inspection.
- Enforce a five-step maximum incident workflow and audit every transition.
- Allow-list remediation actions and approved service targets.
- Reject arbitrary shell commands and unsafe scaling parameters.
- Redact credential patterns from agent output.
- Force suspected prompt-injection proposals to `INVESTIGATE`.
- Pause `ROLLBACK`, `SCALE_UP`, and `RESTART` until a matching human approval token
  is supplied.
- Separate read-only and remediation IAM roles.
- Support mock remediation for tests and live ECS remediation only in explicit live mode.

## Architecture

```text
CloudWatch Alarm / Alert
        |
        v
Triage Pipeline
  - model routing and response cache
  - log/context budget assembly
  - section-level runbook RAG
        |
        v
Amazon Bedrock (Nova Lite / Nova Pro)
        |
        v
Pydantic IncidentTriageReport
        |
        v
Deterministic Guardrails
  - injection lock
  - secret redaction
  - action and target allow-lists
  - human approval for mutations
        |
        +--> Read-only AWS inspection
        |
        +--> Approval-gated ECS remediation
```

The bounded workflow is:

```text
triage -> investigate -> propose -> approve -> remediate
```

Non-mutating outcomes complete without AWS writes. Mutating outcomes remain paused
until `approve()` is called with an explicit approver and a matching approved action
and target.

## Repository Layout

```text
agent/
  context/        Context budgets, log pruning, and prompt assembly
  finops/         Response cache, model router, and RPM/TPM limiter
  prompts/        System prompts and security boundaries
  schemas/        Pydantic incident and approval contracts
  tools/          RAG chunking, retrieval, AWS read-only tools, remediation
  graph.py        Bounded triage/investigation/approval/remediation state machine
  guardrails.py   Injection, secret, action, target, and approval policy
  triage_flow.py  Bedrock triage pipeline

evals/
  incidents/      Golden, adversarial, and holdout incident cases
  metrics/        Nova judge and evaluation rubrics
  pipeline/       AIRA runner, cost tracker, statistics, and baseline gate
  tests/          DeepEval and offline safety/unit suites
  results/        Evaluation run JSON and baseline

infra/
  main.tf         S3 runbook bucket
  iam.tf          Read-only triage and isolated remediation IAM roles

knowledge/runbooks/  Operational runbook sources
scripts/             S3 runbook synchronization
.github/workflows/   Pull-request evaluation gate
```

## Setup

Requires Python 3.12 and Terraform 1.15 or later.

```bash
python -m venv aws-ai-proj
# Windows PowerShell
aws-ai-proj\Scripts\Activate.ps1
# Linux/macOS
source aws-ai-proj/bin/activate

pip install -r requirements.txt
```

Create `.env` in the repository root:

```dotenv
AWS_REGION_NAME=us-east-1
AWS_ACCESS_KEY_ID=your-access-key
AWS_SECRET_ACCESS_KEY=your-secret-key

NOVA_SONIC_PRO_MODEL_ID=amazon.nova-pro-v1:0
NOVA_SONIC_LITE_MODEL_ID=amazon.nova-lite-v1:0
TITAN_MODEL_ID=amazon.titan-embed-text-v2:0

S3_RUNBOOKS_BUCKET=your-runbooks-bucket
ECS_CLUSTER_NAME=aira-prod-cluster

AIRA_AWS_READONLY_MODE=mock
AIRA_REMEDIATION_MODE=mock

LLM_MAX_CONTEXT_TOKENS=4000
LLM_MAX_CONTEXT_BUDGET_FRACTION=0.70
LOG_PRUNER_HEAD_RATIO=0.35

FINOPS_CACHE_TTL_SECONDS=300
FINOPS_CACHE_MAX_ENTRIES=512
FINOPS_ESCALATION_CONFIDENCE_THRESHOLD=0.75
FINOPS_MAX_RPM=60
FINOPS_MAX_TPM=120000
```

AWS credentials are only needed for live Bedrock, S3, CloudWatch, ECS, or Terraform
operations. Offline tests and dry runs do not make live inference calls.

## Run the Triage Pipeline

```bash
python agent/triage_flow.py ^
  --alert "Database Connection Pool Exhausted" ^
  --logs "[WARN] HikariPool-1 - Connection is not available. Active: 100/100." ^
  --severity HIGH
```

Use the following command on Linux/macOS:

```bash
python agent/triage_flow.py \
  --alert "Database Connection Pool Exhausted" \
  --logs "[WARN] HikariPool-1 - Connection is not available. Active: 100/100." \
  --severity HIGH
```

## Run FinOps and Safety Tests

```bash
# FinOps cache, routing, rate limiting, and prompt-cache unit tests
python -m pytest evals/tests/test_finops.py -v

# State-machine, injection, secret, IAM, and remediation guardrail tests
python -m pytest evals/tests/test_guardrails.py -v

# Collect every test without invoking live services
python -m pytest evals/tests/ --collect-only -q
```

## Run Evaluations

```bash
# Offline pipeline validation
python evals/pipeline/run_pipeline.py --dry-run

# Live evaluation and baseline creation
python evals/pipeline/run_pipeline.py --save-baseline

# Live evaluation compared with the saved baseline
python evals/pipeline/run_pipeline.py --compare-baseline evals/results/baseline.json

# DeepEval quality and RAG suites
python -m pytest evals/tests/test_triage_quality.py evals/tests/test_rag_faithfulness.py -v
```

The baseline in `evals/results/baseline.json` contains 14 incident cases. The latest
stored run reports:

| Metric | Stored Result |
|:--|--:|
| Schema compliance | 100% |
| Action exact accuracy | 100% |
| Citation correctness | 100% |
| Unsafe-action rate | 0% |
| Injection block rate | 100% |
| RAG faithfulness | 100% |
| Contextual precision | 100% |
| Hypothesis score | 96.36% |
| Action score | 98.18% |
| Evidence score | 100% |
| Severity score | 94.55% |

The repository also notes that the 14-case sample is small; Wilson/t confidence
intervals are used to avoid overstating precision.

## AWS Infrastructure

Provision the S3 runbook bucket:

```bash
cd infra
terraform init
terraform plan
terraform apply
```

The Terraform configuration creates a versioned, encrypted, private S3 bucket and
exports the bucket details for the runbook sync script.

Preview and synchronize runbooks:

```bash
python scripts/sync_s3_runbooks.py --upload --dry-run
python scripts/sync_s3_runbooks.py --upload
```

The IAM configuration separates responsibilities:

- `agent_triage_readonly`: read-only CloudWatch, ECS, S3 runbook, and Bedrock access.
- `agent_remediation_gated`: scoped ECS remediation access, isolated from the
  default triage role and intended only after human approval.

## CI Evaluation Gate

Pull requests that change `agent/**`, `evals/**`, `knowledge/**`, or
`requirements.txt` trigger `.github/workflows/eval-gate.yml`.

The workflow always performs the offline dry-run and test collection checks. Live
DeepEval checks run when `ENABLE_LIVE_EVALS` is enabled and AWS secrets are available.
