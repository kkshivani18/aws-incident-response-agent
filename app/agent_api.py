"""Production FastAPI runtime for the AWS Incident-Response Agent (AIRA)."""

from __future__ import annotations

import os
from typing import Any, Dict, Optional
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from agent.graph import AgentState, IncidentResponseGraph
from agent.tools.aws_readonly import AWSReadOnlyTools
from agent.tools.remediation import RemediationExecutor

app = FastAPI(
    title="AWS Incident-Response Agent (AIRA)",
    version="1.0",
    description="Bounded, approval-gated SRE incident-response API.",
)

# In-memory incident store (for single-task ECS)
_INCIDENT_STORE: Dict[str, AgentState] = {}


def _build_graph(ecs_cluster: Optional[str] = None) -> IncidentResponseGraph:
    mock_mode = os.getenv("AIRA_MOCK_AWS", "false").lower() == "true"
    resolved_cluster = (ecs_cluster if ecs_cluster is not None else os.getenv("ECS_CLUSTER_NAME", "")).strip()
    return IncidentResponseGraph(
        readonly_tools=AWSReadOnlyTools(
            mock_mode=mock_mode,
            ecs_cluster=resolved_cluster,
        ),
        remediation_executor=RemediationExecutor(
            mock_mode=mock_mode,
            ecs_cluster=resolved_cluster,
            remediation_lambda_arn=os.getenv("REMEDIATION_LAMBDA_ARN", ""),
        ),
    )


class TriageRequest(BaseModel):
    alert_name: str = Field(..., min_length=1)
    logs: str = ""
    deploy_history: Optional[str] = None
    severity: Optional[str] = None
    cluster: Optional[str] = None


class ApprovalRequest(BaseModel):
    approved: bool
    approver: str = Field(..., min_length=1)
    reason: Optional[str] = None
    cluster: Optional[str] = None


def _serialize_state(state: AgentState) -> Dict[str, Any]:
    return {
        "incident_id": state.incident_id,
        "status": state.status,
        "current_node": state.current_node,
        "step_count": state.step_count,
        "max_steps": state.max_steps,
        "approval_status": state.approval_status,
        "triage_report": state.triage_report.model_dump() if state.triage_report else None,
        "remediation_result": state.remediation_result,
        "audit_trail": state.audit_trail,
        "error": state.error,
    }


@app.get("/health")
def health() -> Dict[str, str]:
    """Liveness/readiness health check for ECS Fargate and ALB."""
    return {"status": "ok", "service": "aira-agent"}


@app.post("/triage")
def triage_incident(req: TriageRequest) -> Dict[str, Any]:
    """Run bounded incident triage, pauses at AWAITING_APPROVAL for mutating actions."""
    graph = _build_graph(ecs_cluster=req.cluster)
    state = graph.run(
        alert_name=req.alert_name,
        logs=req.logs,
        deploy_history=req.deploy_history,
        severity=req.severity,
    )
    _INCIDENT_STORE[state.incident_id] = state
    return _serialize_state(state)


@app.get("/incidents/{incident_id}")
def get_incident(incident_id: str) -> Dict[str, Any]:
    """Retrieve the current state and audit trail of an incident."""
    state = _INCIDENT_STORE.get(incident_id)
    if state is None:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")
    return _serialize_state(state)


@app.post("/incidents/{incident_id}/approve")
def approve_incident(incident_id: str, req: ApprovalRequest) -> Dict[str, Any]:
    """Approve or reject a pending mutating remediation."""
    state = _INCIDENT_STORE.get(incident_id)
    if state is None:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")
    if state.status != "AWAITING_APPROVAL":
        raise HTTPException(
            status_code=409,
            detail=f"Incident '{incident_id}' is in status '{state.status}', not AWAITING_APPROVAL",
        )
    graph = _build_graph(ecs_cluster=req.cluster)
    updated = graph.approve(
        state,
        approved=req.approved,
        approver=req.approver,
        reason=req.reason,
    )
    _INCIDENT_STORE[incident_id] = updated
    return _serialize_state(updated)
