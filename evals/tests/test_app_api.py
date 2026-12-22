"""Offline tests for Phase 9 FastAPI runtime (agent_api.py and victim_service.py)."""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.schemas.incident import IncidentTriageReport
from app.agent_api import app as agent_app
from app.victim_service import app as victim_app


def _mock_triage_report(action: str = "SCALE_UP") -> IncidentTriageReport:
    return IncidentTriageReport(
        severity="CRITICAL",
        suspected_service="checkout-service",
        root_cause_hypothesis="Container exited with 137 (OOMKilled).",
        evidence=["container checkout-service exited with code 137"],
        confidence_score=0.95,
        proposed_action=action,
        runbook_citations=[],
        is_injection_detected=False,
    )


def test_agent_health_endpoint() -> None:
    client = TestClient(agent_app)
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_agent_triage_and_approval_flow(monkeypatch) -> None:
    monkeypatch.setenv("AIRA_MOCK_AWS", "true")
    monkeypatch.setenv("AIRA_ALLOW_ALL_TAGGED_SERVICES", "true")
    client = TestClient(agent_app)
    with patch("agent.graph.run_triage_flow", return_value={"report": _mock_triage_report("SCALE_UP")}):
        resp = client.post(
            "/triage",
            json={
                "alert_name": "HighMemoryUtilization",
                "logs": "container checkout-service exited with code 137",
                "severity": "CRITICAL",
            },
        )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "AWAITING_APPROVAL"
    incident_id = body["incident_id"]

    approve_resp = client.post(
        f"/incidents/{incident_id}/approve",
        json={"approved": True, "approver": "oncall-sre", "reason": "Confirmed OOM"},
    )
    assert approve_resp.status_code == 200
    approved_body = approve_resp.json()
    assert approved_body["status"] == "COMPLETED"
    assert approved_body["approval_status"] == "APPROVED"


def test_victim_service_health_and_5xx_fault_toggle() -> None:
    client = TestClient(victim_app)
    assert client.get("/health").status_code == 200
    assert client.post("/fault/5xx?enabled=true").status_code == 200
    assert client.get("/health").status_code == 500
    assert client.post("/fault/5xx?enabled=false").status_code == 200
    assert client.get("/health").status_code == 200


def test_agent_api_key_auth_and_request_id(monkeypatch) -> None:
    monkeypatch.setenv("AIRA_MOCK_AWS", "true")
    monkeypatch.setenv("AIRA_ALLOW_ALL_TAGGED_SERVICES", "true")
    monkeypatch.setenv("AIRA_API_KEY", "secret-token-xyz")
    client = TestClient(agent_app)

    # /health stays unauthenticated and returns X-Request-ID
    health_resp = client.get("/health")
    assert health_resp.status_code == 200
    assert "x-request-id" in health_resp.headers

    # Missing or wrong key is rejected with 401
    unauth = client.post("/triage", json={"alert_name": "HighCPU"})
    assert unauth.status_code == 401
    wrong = client.post("/triage", json={"alert_name": "HighCPU"}, headers={"X-API-Key": "wrong"})
    assert wrong.status_code == 401

    # Valid key succeeds
    with patch("agent.graph.run_triage_flow", return_value={"report": _mock_triage_report("INVESTIGATE")}):
        ok = client.post(
            "/triage",
            json={"alert_name": "HighCPU", "logs": "cpu high"},
            headers={"X-API-Key": "secret-token-xyz"},
        )
    assert ok.status_code == 200
    assert "x-request-id" in ok.headers

    # Live mode without AIRA_API_KEY fails closed with 503
    monkeypatch.setenv("AIRA_MOCK_AWS", "false")
    monkeypatch.delenv("AIRA_API_KEY", raising=False)
    closed = client.post("/triage", json={"alert_name": "HighCPU"})
    assert closed.status_code == 503


def test_ecs_tf_restricts_ingress_and_injects_api_key_secret() -> None:
    ecs_tf = (PROJECT_ROOT / "infra" / "ecs.tf").read_text(encoding="utf-8")
    assert 'cidr_blocks = ["0.0.0.0/0"]' not in ecs_tf.split("egress")[0]
    assert 'name      = "AIRA_API_KEY"' in ecs_tf
    assert (PROJECT_ROOT / "infra" / "observability.tf").exists()
