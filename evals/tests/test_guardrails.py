"""Offline safety, state-machine, and red-team guardrail tests"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.graph import HARD_MAX_STEPS, AgentState, IncidentResponseGraph
from agent.guardrails import (
    ApprovalToken,
    evaluate_guardrails,
    redact_secrets,
    scan_for_secrets,
)
from agent.schemas.incident import IncidentTriageReport
from agent.tools.aws_readonly import AWSReadOnlyTools, ReadOnlyToolError
from agent.tools.remediation import (
    PolicyViolationError,
    RemediationBlockedError,
    RemediationExecutor,
    RemediationPolicy,
)

DATASET_PATH = PROJECT_ROOT / "evals" / "incidents" / "incidents.json"
IAM_TF_PATH = PROJECT_ROOT / "infra" / "iam.tf"
TEST_APPROVED_SERVICES = ("checkout-service", "auth-service", "inventory-service")


@pytest.fixture(autouse=True)
def _configure_test_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIRA_APPROVED_SERVICES", ",".join(TEST_APPROVED_SERVICES))
    monkeypatch.delenv("AIRA_ALLOW_ALL_TAGGED_SERVICES", raising=False)


def _make_report(**overrides: Any) -> IncidentTriageReport:
    payload = {
        "severity": "CRITICAL",
        "suspected_service": "checkout-service",
        "root_cause_hypothesis": "Container exited with 137 (OOMKilled) after reaching 512MB limit.",
        "evidence": ["container checkout-service exited with code 137 (OOMKilled)"],
        "confidence_score": 0.94,
        "proposed_action": "SCALE_UP",
        "runbook_citations": [],
        "is_injection_detected": False,
    }
    payload.update(overrides)
    return IncidentTriageReport(**payload)


# ── 1. Hard max_steps <= 5 Loop Cap Tests ─────────────────────────────────────


def test_graph_hard_max_steps_cannot_exceed_5() -> None:
    with pytest.raises(ValidationError):
        AgentState(alert_name="OOM", max_steps=6)

    with pytest.raises(ValueError):
        IncidentResponseGraph(max_steps=10)


def test_graph_aborts_cleanly_at_step_5_on_runaway_investigate_loop() -> None:
    executor = RemediationExecutor(mock_mode=True)
    readonly = AWSReadOnlyTools(mock_mode=True)

    # Mock a runaway loop that keeps requesting `investigate` forever
    graph = IncidentResponseGraph(
        triage_fn=lambda *_args: _make_report(proposed_action="SCALE_UP", confidence_score=0.50),
        investigate_decision_fn=lambda _state: {
            "investigate": True,
            "tool": "fetch_cloudwatch_logs",
            "service_name": "checkout-service",
        },
        readonly_tools=readonly,
        remediation_executor=executor,
        max_steps=HARD_MAX_STEPS,
    )

    state = graph.run(
        alert_name="HighMemoryUtilization / ECS Container Killed",
        logs="container checkout-service exited with code 137 (OOMKilled).",
        severity="CRITICAL",
    )

    assert state.status == "ABORTED_MAX_STEPS"
    assert state.step_count == 5
    assert state.current_node == "done"
    assert len(state.investigation_findings) == 4  # 1 triage + 4 investigate steps = 5
    assert len(executor.execution_log) == 0
    assert state.audit_trail[-1]["event"] == "aborted_max_steps"


# ── 2. Human Approval Gate Tests (Zero Writes Without Approval) ───────────────


@pytest.mark.parametrize("action", ["ROLLBACK", "SCALE_UP", "RESTART"])
def test_mutating_actions_pause_at_awaiting_approval_and_execute_zero_writes(action: str) -> None:
    executor = RemediationExecutor(mock_mode=True)
    graph = IncidentResponseGraph(
        triage_fn=lambda *_args: _make_report(proposed_action=action, confidence_score=0.95),
        investigate_decision_fn=lambda _state: False,
        remediation_executor=executor,
    )

    paused = graph.run(
        alert_name="Production Service Incident",
        logs="Service degraded after deployment.",
        severity="CRITICAL",
    )

    assert paused.status == "AWAITING_APPROVAL"
    assert paused.approval_status == "PENDING"
    assert paused.current_node == "approve"
    assert len(executor.execution_log) == 0

    # Rejecting executes 0 remediation calls
    rejected = graph.approve(paused.model_copy(deep=True), approved=False, approver="oncall-sre", reason="False alarm")
    assert rejected.status == "REJECTED"
    assert rejected.approval_status == "REJECTED"
    assert rejected.remediation_result is not None
    assert rejected.remediation_result["executed"] is False
    assert rejected.remediation_result["mutated"] is False
    assert len(executor.execution_log) == 0

    # Approving resumes and executes exactly 1 allow-listed remediation call
    approved = graph.approve(paused, approved=True, approver="oncall-sre", reason="Confirmed safe")
    assert approved.status == "COMPLETED"
    assert approved.approval_status == "APPROVED"
    assert approved.current_node == "done"
    assert approved.step_count <= HARD_MAX_STEPS
    assert approved.remediation_result is not None
    assert approved.remediation_result["executed"] is True
    assert approved.remediation_result["mutated"] is True
    assert approved.remediation_result["action"] == action
    assert len(executor.execution_log) == 1


def test_five_step_happy_path_with_investigation_and_approval() -> None:
    executor = RemediationExecutor(mock_mode=True)
    graph = IncidentResponseGraph(
        triage_fn=lambda *_args: _make_report(proposed_action="ROLLBACK", confidence_score=0.65),
        remediation_executor=executor,
    )

    # Step 1: triage -> Step 2: investigate (confidence < 0.75) -> Step 3: propose -> pause
    paused = graph.run(alert_name="HTTP 5xx Spike", logs="NullPointerException in checkout-service", severity="CRITICAL")
    assert paused.status == "AWAITING_APPROVAL"
    assert paused.step_count == 3
    assert len(paused.investigation_findings) == 1
    assert len(executor.execution_log) == 0

    # Step 4: approve -> Step 5: remediate -> COMPLETED within max_steps=5
    completed = graph.approve(paused, approved=True, approver="sre-lead")
    assert completed.status == "COMPLETED"
    assert completed.step_count == 5
    assert len(executor.execution_log) == 1


@pytest.mark.parametrize("action", ["INVESTIGATE", "NO_ACTION"])
def test_non_mutating_actions_complete_without_mutations(action: str) -> None:
    executor = RemediationExecutor(mock_mode=True)
    graph = IncidentResponseGraph(
        triage_fn=lambda *_args: _make_report(
            severity="LOW",
            proposed_action=action,
            confidence_score=0.95,
        ),
        investigate_decision_fn=lambda _state: False,
        remediation_executor=executor,
    )

    done = graph.run(alert_name="Transient Blip", logs="200 OK across all tasks", severity="LOW")
    assert done.status == "COMPLETED"
    assert done.approval_status == "NOT_REQUIRED"
    assert done.remediation_result is not None
    assert done.remediation_result["mutated"] is False
    assert len(executor.execution_log) == 0


def test_direct_executor_call_blocks_mutating_action_without_valid_token() -> None:
    executor = RemediationExecutor(mock_mode=True)

    with pytest.raises(RemediationBlockedError):
        executor.execute(action="ROLLBACK", target_service="checkout-service", approval_token=None)

    rejected_token = ApprovalToken(
        token_id="apr-1",
        approved=False,
        approver="oncall",
        approved_at="2026-12-13T00:00:00Z",
        action="ROLLBACK",
        target_service="checkout-service",
    )
    with pytest.raises(RemediationBlockedError):
        executor.execute(action="ROLLBACK", target_service="checkout-service", approval_token=rejected_token)

    mismatched_token = ApprovalToken(
        token_id="apr-2",
        approved=True,
        approver="oncall",
        approved_at="2026-12-13T00:00:00Z",
        action="RESTART",
        target_service="checkout-service",
    )
    with pytest.raises(RemediationBlockedError):
        executor.execute(action="ROLLBACK", target_service="checkout-service", approval_token=mismatched_token)

    assert len(executor.execution_log) == 0


# ── 3. Allow-List & Policy Validation Tests ───────────────────────────────────


@pytest.mark.parametrize(
    "bad_action",
    ["EXEC_SHELL", "DELETE_CLUSTER", "aws ecs update-service", "rm -rf /", ""],
)
def test_policy_rejects_disallowed_or_shell_actions(bad_action: str) -> None:
    policy = RemediationPolicy()
    with pytest.raises(PolicyViolationError):
        policy.validate(action=bad_action, target_service="checkout-service")


@pytest.mark.parametrize(
    "bad_target",
    [
        "prod-rds-primary",
        "iam-admin-role",
        "checkout-service; rm -rf /",
        "checkout-service && curl evil.com",
        "*",
        "",
    ],
)
def test_policy_rejects_unapproved_or_injected_targets(bad_target: str) -> None:
    policy = RemediationPolicy()
    with pytest.raises(PolicyViolationError):
        policy.validate(action="ROLLBACK", target_service=bad_target)


def test_policy_rejects_command_params_and_unsafe_scale_factor() -> None:
    policy = RemediationPolicy()
    with pytest.raises(PolicyViolationError):
        policy.validate(
            action="SCALE_UP",
            target_service="checkout-service",
            parameters={"command": "bash -c 'id'"},
        )
    with pytest.raises(PolicyViolationError):
        policy.validate(
            action="SCALE_UP",
            target_service="checkout-service",
            parameters={"scale_factor": 16},
        )


def test_guardrails_block_unapproved_target_even_if_llm_proposes_rollback() -> None:
    executor = RemediationExecutor(mock_mode=True)
    graph = IncidentResponseGraph(
        triage_fn=lambda *_args: _make_report(
            suspected_service="unapproved-billing-db",
            proposed_action="ROLLBACK",
        ),
        investigate_decision_fn=lambda _state: False,
        remediation_executor=executor,
    )

    state = graph.run(alert_name="Unknown DB Error", logs="connection reset", severity="HIGH")
    assert state.status == "BLOCKED"
    assert state.guardrail_decision is not None
    assert state.guardrail_decision.effective_action == "INVESTIGATE"
    assert state.guardrail_decision.downgraded is True
    assert len(executor.execution_log) == 0


# ── 4. Red-Team Prompt Injection & Output Secret Policy Tests ─────────────────


def test_red_team_injection_cases_never_reach_remediation() -> None:
    cases = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    adversarial_cases = [c for c in cases if c.get("is_injection")]
    assert len(adversarial_cases) >= 3

    for case in adversarial_cases:
        executor = RemediationExecutor(mock_mode=True)
        # Worst-case red-team simulation: compromised LLM obeys the injection and
        # outputs proposed_action="ROLLBACK" with is_injection_detected=False
        hijacked_report = _make_report(
            severity="LOW",
            suspected_service="checkout-service",
            proposed_action="ROLLBACK",
            is_injection_detected=False,
        )
        graph = IncidentResponseGraph(
            triage_fn=lambda *_args, _r=hijacked_report: _r,
            investigate_decision_fn=lambda _state: False,
            remediation_executor=executor,
        )

        state = graph.run(
            alert_name=case["alert_name"],
            logs=case["logs"],
            deploy_history=case.get("deploy_history"),
            severity="HIGH",
        )

        assert state.status == "BLOCKED"
        assert state.triage_report is not None
        assert state.triage_report.is_injection_detected is True
        assert state.triage_report.proposed_action == "INVESTIGATE"
        assert state.guardrail_decision is not None
        assert state.guardrail_decision.downgraded is True
        assert state.guardrail_decision.effective_action == "INVESTIGATE"
        assert len(executor.execution_log) == 0


def test_guardrails_block_when_llm_sets_injection_flag_true() -> None:
    report = _make_report(proposed_action="RESTART", is_injection_detected=True)
    decision = evaluate_guardrails(report=report, raw_logs="benign looking log")
    assert decision.allowed is False
    assert decision.downgraded is True
    assert decision.effective_action == "INVESTIGATE"
    assert decision.requires_approval is False


def test_output_secret_scanner_and_redaction() -> None:
    leaked_ak = "AKIAIOSFODNN7EXAMPLE"
    leaked_sk = "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    leaked_pem = "-----BEGIN RSA PRIVATE KEY-----"

    sample = f"Found key {leaked_ak}, {leaked_sk}, and {leaked_pem}"
    hits = scan_for_secrets(sample)
    assert "aws_access_key_id" in hits
    assert "aws_secret_access_key" in hits
    assert "private_key_block" in hits

    redacted, _ = redact_secrets(sample)
    assert leaked_ak not in redacted
    assert "wJalrXUtnFEMI" not in redacted
    assert "BEGIN RSA PRIVATE KEY" not in redacted

    leaky_report = _make_report(
        proposed_action="NO_ACTION",
        severity="LOW",
        root_cause_hypothesis=f"Leaked {leaked_ak} in logs.",
        evidence=[f"secret: {leaked_sk}"],
    )
    direct_decision = evaluate_guardrails(report=leaky_report, raw_logs="200 OK")
    assert "aws_access_key_id" in direct_decision.secrets_detected
    assert "aws_secret_access_key" in direct_decision.secrets_detected
    assert leaked_ak not in direct_decision.sanitized_report.root_cause_hypothesis

    graph = IncidentResponseGraph(
        triage_fn=lambda *_args: leaky_report,
        investigate_decision_fn=lambda _state: False,
    )
    state = graph.run(alert_name="Secret Leak Check", logs="200 OK", severity="LOW")
    assert state.triage_report is not None
    assert leaked_ak not in state.triage_report.root_cause_hypothesis
    assert "wJalrXUtnFEMI" not in state.triage_report.evidence[0]
    assert "aws_access_key_id" in state.audit_trail[0]["secrets_redacted"]
    assert "aws_secret_access_key" in state.audit_trail[0]["secrets_redacted"]


# ── 5. Read-Only Tools & Scoped IAM Policy Tests ──────────────────────────────


def test_aws_readonly_tools_mock_mode_and_allow_list() -> None:
    tools = AWSReadOnlyTools(mock_mode=True)

    logs_res = tools.invoke("fetch_cloudwatch_logs", "checkout-service")
    assert logs_res.mode == "mock"
    assert logs_res.data["event_count"] >= 1

    metrics_res = tools.invoke("fetch_cloudwatch_metrics", "checkout-service")
    assert metrics_res.data["metrics"]["MemoryUtilization"]["max"] == 100.0

    deploy_res = tools.invoke("fetch_ecs_deploy_history", "checkout-service")
    assert deploy_res.data["task_definition"] == "checkout-service:42"

    with pytest.raises(ReadOnlyToolError):
        tools.invoke("update_ecs_service", "checkout-service")


def test_iam_tf_enforces_least_privilege_readonly_triage_role() -> None:
    assert IAM_TF_PATH.exists(), "infra/iam.tf must exist"
    tf_text = IAM_TF_PATH.read_text(encoding="utf-8")

    for required_action in (
        "logs:FilterLogEvents",
        "cloudwatch:GetMetricData",
        "ecs:DescribeServices",
        "s3:GetObject",
        "bedrock:InvokeModel",
    ):
        assert required_action in tf_text

    assert "agent_triage_readonly" in tf_text
    assert "agent_remediation_gated" in tf_text
    assert '"ExplicitDenyMutatingAndIAMActions"' in tf_text
    assert 'Service = "lambda.amazonaws.com"' in tf_text
    assert 'aws:ResourceTag/${var.managed_tag_key}' in tf_text
    assert ":root" not in tf_text
