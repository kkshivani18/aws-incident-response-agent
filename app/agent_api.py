"""Production FastAPI runtime for the AWS Incident-Response Agent (AIRA)."""

from __future__ import annotations

import hmac
import json
import logging
import os
import time
import uuid
from typing import Any, Dict, Optional, Tuple
from fastapi import Depends, FastAPI, HTTPException, Request, Security
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, Field
from agent.graph import AgentState, IncidentResponseGraph
from agent.tools.aws_readonly import AWSReadOnlyTools
from agent.tools.remediation import RemediationExecutor
from app.incident_store import (
    IncidentConflictError,
    IncidentStore,
    IncidentStoreError,
    build_incident_store,
)

logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger("aira-agent")

app = FastAPI(
    title="AWS Incident-Response Agent (AIRA)",
    version="1.0",
    description="Bounded, approval-gated SRE incident-response API.",
)

_API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)
_STORE_CACHE: Dict[Tuple[str, str], IncidentStore] = {}


def _log_event(event: str, **fields: Any) -> None:
    payload = {"service": "aira-agent", "event": event, **fields}
    logger.info(json.dumps(payload, default=str))


def require_api_key(api_key: Optional[str] = Security(_API_KEY_HEADER)) -> None:
    """Enforce X-API-Key authentication using constant-time comparison."""
    expected = os.getenv("AIRA_API_KEY", "").strip()
    mock_mode = os.getenv("AIRA_MOCK_AWS", "false").strip().lower() == "true"

    if not expected:
        if mock_mode:
            return
        raise HTTPException(
            status_code=503,
            detail="AIRA_API_KEY is not configured; refusing unauthenticated requests in live mode.",
        )
    if not api_key or not hmac.compare_digest(api_key, expected):
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key header.")


@app.middleware("http")
async def structured_request_logging(request: Request, call_next):
    request_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex[:12]
    start = time.perf_counter()
    status_code = 500
    try:
        response = await call_next(request)
        status_code = response.status_code
        response.headers["X-Request-ID"] = request_id
        return response
    finally:
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        _log_event(
            "http_request",
            request_id=request_id,
            method=request.method,
            path=request.url.path,
            status_code=status_code,
            latency_ms=latency_ms,
        )


def get_incident_store() -> IncidentStore:
    key = (
        os.getenv("AIRA_MOCK_AWS", "false").strip().lower(),
        os.getenv("INCIDENTS_TABLE_NAME", "").strip(),
    )
    store = _STORE_CACHE.get(key)
    if store is None:
        store = build_incident_store()
        _STORE_CACHE[key] = store
    return store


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


@app.post("/triage", dependencies=[Depends(require_api_key)])
def triage_incident(req: TriageRequest) -> Dict[str, Any]:
    """Run bounded incident triage, pauses at AWAITING_APPROVAL for mutating actions."""
    store = get_incident_store()
    graph = _build_graph(ecs_cluster=req.cluster)
    state = graph.run(
        alert_name=req.alert_name,
        logs=req.logs,
        deploy_history=req.deploy_history,
        severity=req.severity,
    )
    try:
        store.save(state)
    except IncidentStoreError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    _log_event(
        "triage_completed",
        incident_id=state.incident_id,
        status=state.status,
        approval_status=state.approval_status,
        step_count=state.step_count,
        suspected_service=state.triage_report.suspected_service if state.triage_report else None,
        proposed_action=state.triage_report.proposed_action if state.triage_report else None,
    )
    return _serialize_state(state)


@app.get("/incidents/{incident_id}", dependencies=[Depends(require_api_key)])
def get_incident(incident_id: str) -> Dict[str, Any]:
    """Retrieve the current state and audit trail of an incident."""
    store = get_incident_store()
    try:
        state = store.get(incident_id)
    except IncidentStoreError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    if state is None:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")
    return _serialize_state(state)


@app.post("/incidents/{incident_id}/approve", dependencies=[Depends(require_api_key)])
def approve_incident(incident_id: str, req: ApprovalRequest) -> Dict[str, Any]:
    """Approve or reject a pending mutating remediation."""
    store = get_incident_store()
    try:
        state = store.get(incident_id)
    except IncidentStoreError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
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
    try:
        store.save(updated, expected_status="AWAITING_APPROVAL")
    except IncidentConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except IncidentStoreError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    _log_event(
        "approval_processed",
        incident_id=updated.incident_id,
        status=updated.status,
        approval_status=updated.approval_status,
        approved=req.approved,
        approver=req.approver,
        step_count=updated.step_count,
    )
    return _serialize_state(updated)
