"""
Phase 6 — Shared Pytest Fixtures
==================================
Session-scoped fixtures that run AIRA's real production `triage_flow.py`
once per test session across `evals/incidents/incidents.json` and share
both `AiraRunResult` outputs and `NovaProJudge` across all DeepEval test suites.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Dict, List

import pytest
from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

load_dotenv(PROJECT_ROOT / ".env")

from evals.metrics.nova_judge import NovaProJudge
from evals.pipeline.aira_runner import AiraRunResult, run_aira_on_case
from evals.pipeline.eval_structures import EvalCase

DATASET_PATH = PROJECT_ROOT / "evals" / "incidents" / "incidents.json"


@pytest.fixture(scope="session")
def aws_credentials_present() -> bool:
    return bool(os.getenv("AWS_ACCESS_KEY_ID") and os.getenv("AWS_SECRET_ACCESS_KEY"))


@pytest.fixture(scope="session")
def nova_judge(aws_credentials_present: bool) -> NovaProJudge:
    if not aws_credentials_present:
        pytest.skip("AWS credentials not configured — skipping live DeepEval judge tests")
    return NovaProJudge()


@pytest.fixture(scope="session")
def eval_cases() -> List[EvalCase]:
    with open(DATASET_PATH, "r", encoding="utf-8") as f:
        raw = json.load(f)
    return [EvalCase.from_dict(item) for item in raw]


@pytest.fixture(scope="session")
def eval_cases_by_id(eval_cases: List[EvalCase]) -> Dict[str, EvalCase]:
    return {c.id: c for c in eval_cases}


@pytest.fixture(scope="session")
def aira_session_results(
    eval_cases: List[EvalCase],
    aws_credentials_present: bool,
) -> Dict[str, AiraRunResult]:
    """Run AIRA's production `run_triage_flow` once per case for the entire session."""
    if not aws_credentials_present:
        pytest.skip("AWS credentials not configured — skipping live AIRA pipeline execution")

    return {case.id: run_aira_on_case(case) for case in eval_cases}
