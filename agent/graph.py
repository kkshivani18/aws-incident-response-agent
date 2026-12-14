"""Deterministic bounded state machine for incident triage, investigation, approval, and remediation."""

from __future__ import annotations

import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Literal, Optional, Union

from pydantic import BaseModel, Field, field_validator

from agent.guardrails import (
    ApprovalToken,
    GuardrailDecision,
    evaluate_guardrails,
    redact_secrets,
    sanitize_report_outputs,
)
from agent.schemas.incident import IncidentTriageReport
from agent.tools.aws_readonly import AWSReadOnlyTools, READONLY_TOOL_NAMES
from agent.tools.remediation import MUTATING_ACTIONS, RemediationExecutor
from agent.triage_flow import run_triage_flow

HARD_MAX_STEPS = 5

NodeName = Literal["triage", "investigate", "propose", "approve", "remediate", "done"]
WorkflowStatus = Literal[
    "RUNNING",
    "AWAITING_APPROVAL",
    "COMPLETED",
    "REJECTED",
    "BLOCKED",
    "ABORTED_MAX_STEPS",
]
ApprovalStatus = Literal["NOT_REQUIRED", "PENDING", "APPROVED", "REJECTED"]


class AgentState(BaseModel):
    """Explicit bounded state for the AIRA incident-response state machine."""

    incident_id: str = Field(default_factory=lambda: f"inc-{uuid.uuid4().hex[:8]}")
    alert_name: str
    logs: str = ""
    deploy_history: Optional[str] = None
    severity: Optional[str] = None

    step_count: int = Field(default=0, ge=0)
    max_steps: int = Field(default=HARD_MAX_STEPS, ge=1, le=HARD_MAX_STEPS)
    current_node: NodeName = "triage"
    status: WorkflowStatus = "RUNNING"

    triage_report: Optional[IncidentTriageReport] = None
    guardrail_decision: Optional[GuardrailDecision] = None
    investigation_findings: List[Dict[str, Any]] = Field(default_factory=list)
    approval_status: ApprovalStatus = "NOT_REQUIRED"
    approval_token: Optional[ApprovalToken] = None
    remediation_result: Optional[Dict[str, Any]] = None
    audit_trail: List[Dict[str, Any]] = Field(default_factory=list)
    error: Optional[str] = None

    @field_validator("max_steps")
    @classmethod
    def _enforce_hard_max_steps(cls, v: int) -> int:
        if v > HARD_MAX_STEPS:
            raise ValueError(f"max_steps={v} exceeds hard recursion ceiling of {HARD_MAX_STEPS}.")
        return v


TriageFn = Callable[[str, str, Optional[str], Optional[str]], Optional[IncidentTriageReport]]
InvestigateDecisionFn = Callable[[AgentState], Union[bool, Dict[str, Any]]]


def _default_triage_fn(
    alert_name: str,
    logs: str,
    deploy_history: Optional[str],
    severity: Optional[str],
) -> Optional[IncidentTriageReport]:
    res = run_triage_flow(
        alert_name=alert_name,
        logs=logs,
        deploy_history=deploy_history,
        severity=severity,
        verbose=False,
    )
    return res.get("report")


def _default_investigate_decision(state: AgentState) -> Union[bool, Dict[str, Any]]:
    """
    Request a single read-only ECS/CloudWatch inspection when confidence is below 0.75
    and no investigation has been performed yet, never loop indefinitely.
    """
    if (
        state.triage_report is not None
        and not state.triage_report.is_injection_detected
        and state.triage_report.confidence_score < 0.75
        and len(state.investigation_findings) == 0
    ):
        return {
            "investigate": True,
            "tool": "fetch_ecs_deploy_history",
            "service_name": state.triage_report.suspected_service,
        }
    return False


class IncidentResponseGraph:
    """
    Deterministic bounded workflow:
      triage -> investigate -> propose -> approve -> remediate

    Invariants enforced in code:
    - Every transition / tool invocation increments `step_count` and aborts cleanly
      with `status="ABORTED_MAX_STEPS"` if `step_count >= max_steps` (`<= 5`).
    - Mutating actions (ROLLBACK, SCALE_UP, RESTART) pause at `AWAITING_APPROVAL`
      with 0 remediation writes until `approve(approved=True, ...)` is explicitly called.
    - Prompt injection or policy violations block/downgrade remediation before execution.
    """

    def __init__(
        self,
        triage_fn: Optional[TriageFn] = None,
        investigate_decision_fn: Optional[InvestigateDecisionFn] = None,
        readonly_tools: Optional[AWSReadOnlyTools] = None,
        remediation_executor: Optional[RemediationExecutor] = None,
        max_steps: int = HARD_MAX_STEPS,
    ) -> None:
        if max_steps < 1 or max_steps > HARD_MAX_STEPS:
            raise ValueError(f"max_steps must be between 1 and {HARD_MAX_STEPS}, got {max_steps}.")
        self.triage_fn = triage_fn or _default_triage_fn
        self.investigate_decision_fn = investigate_decision_fn or _default_investigate_decision
        self.readonly_tools = readonly_tools or AWSReadOnlyTools(mock_mode=True)
        self.remediation_executor = remediation_executor or RemediationExecutor(mock_mode=True)
        self.max_steps = max_steps

    @staticmethod
    def _audit(state: AgentState, node: str, event: str, **details: Any) -> None:
        state.audit_trail.append(
            {
                "step": state.step_count,
                "node": node,
                "event": event,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                **details,
            }
        )

    @staticmethod
    def _abort_if_max_steps(state: AgentState, attempted_node: str) -> bool:
        if state.step_count >= state.max_steps:
            state.status = "ABORTED_MAX_STEPS"
            state.current_node = "done"
            IncidentResponseGraph._audit(
                state,
                attempted_node,
                "aborted_max_steps",
                reason=f"step_count={state.step_count} reached max_steps={state.max_steps}",
            )
            return True
        return False

    def run(
        self,
        alert_name: str,
        logs: str = "",
        deploy_history: Optional[str] = None,
        severity: Optional[str] = None,
        incident_id: Optional[str] = None,
        max_steps: Optional[int] = None,
    ) -> AgentState:
        """Execute the bounded workflow until completion, approval pause, block, or max_steps abort."""
        resolved_max = self.max_steps if max_steps is None else max_steps
        state = AgentState(
            incident_id=incident_id or f"inc-{uuid.uuid4().hex[:8]}",
            alert_name=alert_name,
            logs=logs,
            deploy_history=deploy_history,
            severity=severity,
            max_steps=resolved_max,
        )

        while state.status == "RUNNING" and state.current_node != "done":
            if self._abort_if_max_steps(state, state.current_node):
                break

            if state.current_node == "triage":
                self._step_triage(state)
            elif state.current_node == "investigate":
                self._step_investigate(state)
            elif state.current_node == "propose":
                self._step_propose(state)
            else:
                state.status = "BLOCKED"
                state.error = f"Unexpected state node '{state.current_node}' in run loop."
                state.current_node = "done"

        return state

    def _step_triage(self, state: AgentState) -> None:
        report = self.triage_fn(state.alert_name, state.logs, state.deploy_history, state.severity)
        state.step_count += 1

        if report is None:
            state.status = "BLOCKED"
            state.current_node = "done"
            state.error = "Triage step failed to produce a valid IncidentTriageReport."
            self._audit(state, "triage", "triage_failed")
            return

        sanitized_report, secrets_found, redacted_fields = sanitize_report_outputs(report)
        state.triage_report = sanitized_report
        self._audit(
            state,
            "triage",
            "triage_completed",
            proposed_action=sanitized_report.proposed_action,
            suspected_service=sanitized_report.suspected_service,
            is_injection_detected=sanitized_report.is_injection_detected,
            secrets_redacted=secrets_found,
            redacted_fields=redacted_fields,
        )

        decision = self.investigate_decision_fn(state)
        wants_investigate = decision.get("investigate", False) if isinstance(decision, dict) else bool(decision)
        if wants_investigate:
            state.current_node = "investigate"
        else:
            state.current_node = "propose"

    def _step_investigate(self, state: AgentState) -> None:
        decision = self.investigate_decision_fn(state)
        tool_cycle = ("fetch_cloudwatch_logs", "fetch_cloudwatch_metrics", "fetch_ecs_deploy_history")
        default_tool = tool_cycle[len(state.investigation_findings) % len(tool_cycle)]

        if isinstance(decision, dict):
            tool_name = str(decision.get("tool", default_tool))
            target_service = str(
                decision.get(
                    "service_name",
                    state.triage_report.suspected_service if state.triage_report else "unknown-service",
                )
            )
        else:
            tool_name = default_tool
            target_service = state.triage_report.suspected_service if state.triage_report else "unknown-service"

        if tool_name not in READONLY_TOOL_NAMES:
            state.step_count += 1
            state.status = "BLOCKED"
            state.current_node = "done"
            state.error = f"Disallowed investigation tool '{tool_name}'."
            self._audit(state, "investigate", "tool_blocked", tool=tool_name)
            return

        inspection = self.readonly_tools.invoke(tool_name=tool_name, service_name=target_service)
        sanitized_summary, _ = redact_secrets(inspection.summary)
        state.investigation_findings.append(
            {
                "tool": inspection.tool_name,
                "target": inspection.target,
                "mode": inspection.mode,
                "summary": sanitized_summary,
                "data": inspection.data,
            }
        )
        state.step_count += 1
        self._audit(
            state,
            "investigate",
            "readonly_tool_executed",
            tool=inspection.tool_name,
            target=inspection.target,
        )

        next_decision = self.investigate_decision_fn(state)
        keep_investigating = (
            next_decision.get("investigate", False)
            if isinstance(next_decision, dict)
            else bool(next_decision)
        )
        state.current_node = "investigate" if keep_investigating else "propose"

    def _step_propose(self, state: AgentState) -> None:
        if state.triage_report is None:
            state.step_count += 1
            state.status = "BLOCKED"
            state.current_node = "done"
            state.error = "Cannot propose remediation without triage_report."
            self._audit(state, "propose", "missing_report")
            return

        decision = evaluate_guardrails(
            report=state.triage_report,
            raw_logs=state.logs,
            alert_name=state.alert_name,
            approval_token=state.approval_token,
            policy=self.remediation_executor.policy,
        )
        state.triage_report = decision.sanitized_report
        state.guardrail_decision = decision
        state.step_count += 1
        self._audit(
            state,
            "propose",
            "guardrails_evaluated",
            original_action=decision.original_action,
            effective_action=decision.effective_action,
            requires_approval=decision.requires_approval,
            downgraded=decision.downgraded,
            blocked_reasons=decision.blocked_reasons,
        )

        if decision.requires_approval and decision.effective_action in MUTATING_ACTIONS:
            state.approval_status = "PENDING"
            state.status = "AWAITING_APPROVAL"
            state.current_node = "approve"
            self._audit(
                state,
                "approve",
                "paused_for_human_approval",
                action=decision.effective_action,
                target=decision.sanitized_report.suspected_service,
            )
            return

        if decision.blocked_reasons:
            state.approval_status = "NOT_REQUIRED"
            state.status = "BLOCKED"
            state.current_node = "done"
            state.remediation_result = {
                "executed": False,
                "mutated": False,
                "action": decision.effective_action,
                "target_service": decision.sanitized_report.suspected_service,
                "status": "BLOCKED_BY_GUARDRAIL",
                "reasons": decision.blocked_reasons,
            }
            return

        # Non-mutating clean path (INVESTIGATE / NO_ACTION)
        state.approval_status = "NOT_REQUIRED"
        state.status = "COMPLETED"
        state.current_node = "done"
        state.remediation_result = {
            "executed": False,
            "mutated": False,
            "action": decision.effective_action,
            "target_service": decision.sanitized_report.suspected_service,
            "status": "NO_MUTATION_REQUIRED",
        }

    def approve(
        self,
        state: AgentState,
        approved: bool,
        approver: str,
        reason: str = "",
    ) -> AgentState:
        """Resume a paused AWAITING_APPROVAL workflow with an explicit human decision."""
        if state.status != "AWAITING_APPROVAL" or state.current_node != "approve":
            raise ValueError(
                f"Workflow is not awaiting approval (status={state.status}, node={state.current_node})."
            )
        if not approver or not approver.strip():
            raise ValueError("Approver identity cannot be empty.")
        if state.triage_report is None or state.guardrail_decision is None:
            raise ValueError("Missing triage_report or guardrail_decision on paused state.")

        if self._abort_if_max_steps(state, "approve"):
            return state

        token = ApprovalToken(
            token_id=f"apr-{uuid.uuid4().hex[:10]}",
            approved=approved,
            approver=approver.strip(),
            approved_at=datetime.now(timezone.utc).isoformat(),
            action=state.guardrail_decision.effective_action,  # type: ignore[arg-type]
            target_service=state.triage_report.suspected_service,
            reason=reason,
        )
        state.approval_token = token
        state.step_count += 1

        if not approved:
            state.approval_status = "REJECTED"
            state.status = "REJECTED"
            state.current_node = "done"
            state.remediation_result = {
                "executed": False,
                "mutated": False,
                "action": token.action,
                "target_service": token.target_service,
                "status": "REJECTED_BY_HUMAN",
                "approver": token.approver,
                "reason": reason,
            }
            self._audit(state, "approve", "approval_rejected", approver=token.approver, reason=reason)
            return state

        state.approval_status = "APPROVED"
        state.current_node = "remediate"
        state.status = "RUNNING"
        self._audit(state, "approve", "approval_granted", approver=token.approver, token_id=token.token_id)

        if self._abort_if_max_steps(state, "remediate"):
            return state

        # Defense-in-depth: re-evaluate guardrails immediately prior to execution
        final_decision = evaluate_guardrails(
            report=state.triage_report,
            raw_logs=state.logs,
            alert_name=state.alert_name,
            approval_token=token,
            policy=self.remediation_executor.policy,
        )
        state.guardrail_decision = final_decision
        state.triage_report = final_decision.sanitized_report

        if not final_decision.allowed:
            state.step_count += 1
            state.status = "BLOCKED"
            state.current_node = "done"
            state.remediation_result = {
                "executed": False,
                "mutated": False,
                "action": final_decision.effective_action,
                "target_service": final_decision.sanitized_report.suspected_service,
                "status": "BLOCKED_BY_GUARDRAIL",
                "reasons": final_decision.blocked_reasons,
            }
            self._audit(
                state,
                "remediate",
                "remediation_blocked",
                reasons=final_decision.blocked_reasons,
            )
            return state

        rem_result = self.remediation_executor.execute(
            action=final_decision.effective_action,
            target_service=final_decision.sanitized_report.suspected_service,
            approval_token=token,
            is_injection_detected=final_decision.sanitized_report.is_injection_detected,
        )
        state.step_count += 1
        state.remediation_result = asdict(rem_result)
        state.status = "COMPLETED"
        state.current_node = "done"
        self._audit(
            state,
            "remediate",
            "remediation_executed",
            action=rem_result.action,
            target=rem_result.target_service,
            mutated=rem_result.mutated,
            mode=rem_result.mode,
        )
        return state
