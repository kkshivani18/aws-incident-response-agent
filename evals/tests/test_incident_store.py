"""Offline unit tests for DynamoDBIncidentStore and incident store factory."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict

import pytest
from botocore.exceptions import ClientError

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.graph import AgentState
from agent.schemas.incident import ApprovalToken, IncidentTriageReport
from app.incident_store import (
    DynamoDBIncidentStore,
    IncidentConflictError,
    InMemoryIncidentStore,
    build_incident_store,
)


class _FakeDynamoTable:
    def __init__(self) -> None:
        self.rows: Dict[str, Dict[str, Any]] = {}

    def get_item(self, Key: Dict[str, str], ConsistentRead: bool = True) -> Dict[str, Any]:
        assert ConsistentRead is True
        item = self.rows.get(Key["incident_id"])
        return {"Item": item} if item is not None else {}

    def put_item(self, **kwargs: Any) -> Dict[str, Any]:
        item = kwargs["Item"]
        incident_id = item["incident_id"]
        if "ConditionExpression" in kwargs:
            expected = kwargs["ExpressionAttributeValues"][":expected"]
            existing = self.rows.get(incident_id)
            if existing is None or existing.get("status") != expected:
                raise ClientError(
                    {"Error": {"Code": "ConditionalCheckFailedException", "Message": "Condition failed"}},
                    "PutItem",
                )
        self.rows[incident_id] = item
        return {}


def _sample_state(status: str = "AWAITING_APPROVAL") -> AgentState:
    return AgentState(
        incident_id="inc-ddb12345",
        alert_name="High5xxRate",
        logs="500 Internal Server Error",
        status=status,  # type: ignore[arg-type]
        current_node="approve",
        step_count=2,
        approval_status="PENDING",
        triage_report=IncidentTriageReport(
            severity="CRITICAL",
            suspected_service="payments-api",
            root_cause_hypothesis="Bad deployment causing 500s.",
            evidence=["500 Internal Server Error"],
            confidence_score=0.92,
            proposed_action="ROLLBACK",
            runbook_citations=[],
            is_injection_detected=False,
        ),
        audit_trail=[{"step": 1, "node": "triage", "event": "triage_completed"}],
    )


def test_dynamodb_store_roundtrip_and_ttl() -> None:
    fake_table = _FakeDynamoTable()
    store = DynamoDBIncidentStore(table_name="aira-incidents-dev", ttl_days=14, table=fake_table)

    assert store.get("missing-id") is None

    state = _sample_state()
    store.save(state)

    raw_row = fake_table.rows["inc-ddb12345"]
    assert raw_row["status"] == "AWAITING_APPROVAL"
    assert raw_row["suspected_service"] == "payments-api"
    assert isinstance(raw_row["expires_at"], int)
    assert "state_json" in raw_row

    loaded = store.get("inc-ddb12345")
    assert loaded is not None
    assert loaded.incident_id == "inc-ddb12345"
    assert loaded.triage_report is not None
    assert loaded.triage_report.confidence_score == pytest.approx(0.92)


def test_dynamodb_store_conditional_save_prevents_double_approval() -> None:
    fake_table = _FakeDynamoTable()
    store = DynamoDBIncidentStore(table_name="aira-incidents-dev", table=fake_table)

    initial = _sample_state(status="AWAITING_APPROVAL")
    store.save(initial)

    completed = initial.model_copy(
        update={
            "status": "COMPLETED",
            "approval_status": "APPROVED",
            "approval_token": ApprovalToken(
                token_id="apr-1",
                approved=True,
                approver="sre-oncall",
                approved_at="2026-12-22T00:00:00Z",
                action="ROLLBACK",
                target_service="payments-api",
            ),
        }
    )
    store.save(completed, expected_status="AWAITING_APPROVAL")

    with pytest.raises(IncidentConflictError):
        store.save(completed, expected_status="AWAITING_APPROVAL")


def test_build_incident_store_requires_table_in_live_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIRA_MOCK_AWS", "false")
    monkeypatch.delenv("INCIDENTS_TABLE_NAME", raising=False)
    with pytest.raises(RuntimeError, match="INCIDENTS_TABLE_NAME"):
        build_incident_store()

    monkeypatch.setenv("INCIDENTS_TABLE_NAME", "custom-company-incidents")
    live_store = build_incident_store()
    assert isinstance(live_store, DynamoDBIncidentStore)
    assert live_store.table_name == "custom-company-incidents"

    monkeypatch.delenv("INCIDENTS_TABLE_NAME", raising=False)
    monkeypatch.setenv("AIRA_MOCK_AWS", "true")
    mock_store = build_incident_store()
    assert isinstance(mock_store, InMemoryIncidentStore)
