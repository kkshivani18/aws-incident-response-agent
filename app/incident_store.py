"""Persistent incident state store backed by Amazon DynamoDB (with in-memory fallback for mock/offline mode)."""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Dict, Optional, Protocol

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from agent.graph import AgentState


class IncidentConflictError(RuntimeError):
    """Raised when a conditional state transition fails (e.g. concurrent approval race)."""


class IncidentStoreError(RuntimeError):
    """Raised when persisting or reading incident state fails."""


class IncidentStore(Protocol):
    """Minimal storage contract for AIRA incident state."""

    def get(self, incident_id: str) -> Optional[AgentState]:
        ...

    def save(self, state: AgentState, expected_status: Optional[str] = None) -> None:
        ...


def _to_dynamodb_safe(value: Any) -> Any:
    """Convert floats recursively to Decimal for boto3 DynamoDB Table resource."""
    return json.loads(json.dumps(value), parse_float=Decimal)


class InMemoryIncidentStore:
    """Ephemeral in-memory store for `AIRA_MOCK_AWS=true` offline unit tests."""

    def __init__(self) -> None:
        self._items: Dict[str, AgentState] = {}

    def get(self, incident_id: str) -> Optional[AgentState]:
        state = self._items.get(incident_id)
        return state.model_copy(deep=True) if state is not None else None

    def save(self, state: AgentState, expected_status: Optional[str] = None) -> None:
        if expected_status is not None:
            existing = self._items.get(state.incident_id)
            if existing is not None and existing.status != expected_status:
                raise IncidentConflictError(
                    f"Incident '{state.incident_id}' status is '{existing.status}', expected '{expected_status}'."
                )
        self._items[state.incident_id] = state.model_copy(deep=True)


class DynamoDBIncidentStore:
    """
    On-demand DynamoDB store keyed by `incident_id`.

    Stores top-level queryable attributes (`status`, `approval_status`, `triage_report`,
    `approval_token`, `audit_trail`, `updated_at`, `expires_at` TTL) alongside the exact
    `state_json` payload so `AgentState` round-trips losslessly across ECS restarts.
    """

    def __init__(
        self,
        table_name: str,
        region_name: Optional[str] = None,
        ttl_days: Optional[int] = None,
        table: Optional[Any] = None,
    ) -> None:
        cleaned_table = (table_name or "").strip()
        if not cleaned_table:
            raise ValueError("DynamoDB table_name cannot be empty.")
        self.table_name = cleaned_table
        self.region_name = (region_name or os.getenv("AWS_REGION_NAME") or "us-east-1").strip()
        raw_ttl = ttl_days if ttl_days is not None else int(os.getenv("INCIDENT_TTL_DAYS", "30"))
        self.ttl_days = max(1, raw_ttl)
        self._table = table

    def _get_table(self) -> Any:
        if self._table is not None:
            return self._table
        kwargs: Dict[str, Any] = {
            "service_name": "dynamodb",
            "region_name": self.region_name,
            "config": Config(retries={"max_attempts": 3, "mode": "adaptive"}),
        }
        ak = os.getenv("AWS_ACCESS_KEY_ID")
        sk = os.getenv("AWS_SECRET_ACCESS_KEY")
        if ak and sk:
            kwargs["aws_access_key_id"] = ak
            kwargs["aws_secret_access_key"] = sk
        self._table = boto3.resource(**kwargs).Table(self.table_name)
        return self._table

    def get(self, incident_id: str) -> Optional[AgentState]:
        try:
            resp = self._get_table().get_item(
                Key={"incident_id": incident_id},
                ConsistentRead=True,
            )
        except (ClientError, BotoCoreError) as exc:
            raise IncidentStoreError(f"Failed to read incident '{incident_id}' from DynamoDB: {exc}") from exc

        item = resp.get("Item")
        if not item:
            return None

        raw_json = item.get("state_json")
        if not raw_json:
            raise IncidentStoreError(f"DynamoDB item '{incident_id}' is missing state_json.")
        return AgentState.model_validate_json(raw_json)

    def save(self, state: AgentState, expected_status: Optional[str] = None) -> None:
        now = datetime.now(timezone.utc)
        expires_at = int((now + timedelta(days=self.ttl_days)).timestamp())
        state_json = state.model_dump_json()

        item: Dict[str, Any] = {
            "incident_id": state.incident_id,
            "status": state.status,
            "approval_status": state.approval_status,
            "alert_name": state.alert_name,
            "suspected_service": state.triage_report.suspected_service if state.triage_report else None,
            "proposed_action": state.triage_report.proposed_action if state.triage_report else None,
            "triage_report": _to_dynamodb_safe(state.triage_report.model_dump(mode="json"))
            if state.triage_report
            else None,
            "approval_token": _to_dynamodb_safe(state.approval_token.model_dump(mode="json"))
            if state.approval_token
            else None,
            "remediation_result": _to_dynamodb_safe(state.remediation_result)
            if state.remediation_result is not None
            else None,
            "audit_trail": _to_dynamodb_safe(state.audit_trail),
            "updated_at": now.isoformat(),
            "expires_at": expires_at,
            "state_json": state_json,
        }
        # Strip None values so DynamoDB items stay clean
        cleaned_item = {k: v for k, v in item.items() if v is not None}

        put_kwargs: Dict[str, Any] = {"Item": cleaned_item}
        if expected_status is not None:
            put_kwargs["ConditionExpression"] = "#st = :expected"
            put_kwargs["ExpressionAttributeNames"] = {"#st": "status"}
            put_kwargs["ExpressionAttributeValues"] = {":expected": expected_status}

        try:
            self._get_table().put_item(**put_kwargs)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "ConditionalCheckFailedException":
                raise IncidentConflictError(
                    f"Concurrent state update rejected for incident '{state.incident_id}' "
                    f"(expected status '{expected_status}')."
                ) from exc
            raise IncidentStoreError(f"Failed to persist incident '{state.incident_id}' to DynamoDB: {exc}") from exc
        except BotoCoreError as exc:
            raise IncidentStoreError(f"Failed to persist incident '{state.incident_id}' to DynamoDB: {exc}") from exc


def build_incident_store() -> IncidentStore:
    """Resolve DynamoDB store in live mode, or InMemoryIncidentStore in offline mock mode."""
    table_name = os.getenv("INCIDENTS_TABLE_NAME", "").strip()
    mock_mode = os.getenv("AIRA_MOCK_AWS", "false").strip().lower() == "true"

    if table_name:
        return DynamoDBIncidentStore(table_name=table_name)
    if mock_mode:
        return InMemoryIncidentStore()
    raise RuntimeError(
        "INCIDENTS_TABLE_NAME must be configured when AIRA_MOCK_AWS=false so incident state is not lost."
    )
