"""Unit tests for dynamic RemediationPolicy, Lambda execution mode, and remediation_lambda."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path
from typing import Any, Dict

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.schemas.incident import ApprovalToken
from agent.tools.remediation import (
    PolicyViolationError,
    RemediationBlockedError,
    RemediationExecutor,
    RemediationPolicy,
)
from app.remediation_lambda import handle_remediation


class _FakeECSClient:
    def __init__(self, tags: Dict[str, str], desired_count: int = 2) -> None:
        self._tags = tags
        self._desired_count = desired_count
        self.update_calls: list[Dict[str, Any]] = []

    def describe_services(self, cluster: str, services: list[str], include: list[str] | None = None) -> Dict[str, Any]:
        return {
            "services": [
                {
                    "serviceName": services[0],
                    "serviceArn": f"arn:aws:ecs:us-east-1:123456789012:service/{cluster}/{services[0]}",
                    "desiredCount": self._desired_count,
                    "tags": [{"key": k, "value": v} for k, v in self._tags.items()],
                }
            ]
        }

    def update_service(self, **kwargs: Any) -> Dict[str, Any]:
        self.update_calls.append(kwargs)
        return {
            "service": {
                "serviceArn": f"arn:aws:ecs:us-east-1:123456789012:service/{kwargs['cluster']}/{kwargs['service']}",
                "taskDefinition": kwargs.get("taskDefinition", "app:2"),
                "desiredCount": kwargs.get("desiredCount", self._desired_count),
            }
        }


class _FakeLambdaClient:
    def __init__(self, response_body: Dict[str, Any]) -> None:
        self._response_body = response_body
        self.invocations: list[Dict[str, Any]] = []

    def invoke(self, FunctionName: str, InvocationType: str, Payload: bytes) -> Dict[str, Any]:
        self.invocations.append(
            {
                "FunctionName": FunctionName,
                "InvocationType": InvocationType,
                "Payload": json.loads(Payload.decode("utf-8")),
            }
        )
        return {"Payload": io.BytesIO(json.dumps(self._response_body).encode("utf-8"))}


def _token(action: str, service: str, approved: bool = True) -> ApprovalToken:
    return ApprovalToken(
        token_id="apr-test-01",
        approved=approved,
        approver="oncall-eng",
        approved_at="2026-12-21T00:00:00Z",
        action=action,  # type: ignore[arg-type]
        target_service=service,
    )


def test_policy_fails_closed_without_config(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AIRA_APPROVED_SERVICES", raising=False)
    monkeypatch.delenv("AIRA_ALLOW_ALL_TAGGED_SERVICES", raising=False)

    policy = RemediationPolicy()
    with pytest.raises(PolicyViolationError, match="No remediation services configured"):
        policy.validate(action="RESTART", target_service="any-company-service")


def test_policy_accepts_any_safe_service_when_tag_mode_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AIRA_APPROVED_SERVICES", raising=False)
    monkeypatch.setenv("AIRA_ALLOW_ALL_TAGGED_SERVICES", "true")

    policy = RemediationPolicy()
    res = policy.validate(action="RESTART", target_service="acme-payments-api")
    assert res["target_service"] == "acme-payments-api"

    with pytest.raises(PolicyViolationError):
        policy.validate(action="RESTART", target_service="payments-api; rm -rf /")


def test_executor_live_mode_invokes_lambda_and_requires_arn(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIRA_ALLOW_ALL_TAGGED_SERVICES", "true")
    monkeypatch.delenv("REMEDIATION_LAMBDA_ARN", raising=False)

    no_arn_exec = RemediationExecutor(mock_mode=False, ecs_cluster="company-prod")
    with pytest.raises(RemediationBlockedError, match="REMEDIATION_LAMBDA_ARN"):
        no_arn_exec.execute(
            action="RESTART",
            target_service="billing-api",
            approval_token=_token("RESTART", "billing-api"),
        )

    fake_lambda = _FakeLambdaClient(
        {
            "executed": True,
            "mutated": True,
            "action": "RESTART",
            "target_service": "billing-api",
            "status": "REMEDIATION_EXECUTED",
            "details": {"verified_tag": "aira-managed=true"},
        }
    )
    arn = "arn:aws:lambda:us-east-1:123456789012:function:aira-remediation-dev"
    exec_live = RemediationExecutor(
        mock_mode=False,
        ecs_cluster="company-prod",
        remediation_lambda_arn=arn,
        client_factory=lambda svc: fake_lambda if svc == "lambda" else (_ for _ in ()).throw(AssertionError(svc)),
    )
    result = exec_live.execute(
        action="RESTART",
        target_service="billing-api",
        approval_token=_token("RESTART", "billing-api"),
    )
    assert result.mode == "lambda"
    assert result.executed is True
    assert fake_lambda.invocations[0]["FunctionName"] == arn
    assert fake_lambda.invocations[0]["Payload"]["cluster"] == "company-prod"
    assert fake_lambda.invocations[0]["Payload"]["target_service"] == "billing-api"


def test_remediation_lambda_verifies_tag_and_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("APPROVED_SERVICES", raising=False)
    monkeypatch.delenv("ALLOWED_ECS_CLUSTERS", raising=False)
    monkeypatch.setenv("MANAGED_TAG_KEY", "aira-managed")
    monkeypatch.setenv("MANAGED_TAG_VALUE", "true")

    untagged_ecs = _FakeECSClient(tags={"env": "prod"})
    rejected = handle_remediation(
        {
            "action": "RESTART",
            "cluster": "customer-cluster",
            "target_service": "orders-v2",
            "approval_token": _token("RESTART", "orders-v2").model_dump(),
        },
        ecs_client=untagged_ecs,
    )
    assert rejected["executed"] is False
    assert rejected["status"] == "REMEDIATION_REJECTED"
    assert len(untagged_ecs.update_calls) == 0

    tagged_ecs = _FakeECSClient(tags={"aira-managed": "true"}, desired_count=2)
    succeeded = handle_remediation(
        {
            "action": "SCALE_UP",
            "cluster": "customer-cluster",
            "target_service": "orders-v2",
            "approval_token": _token("SCALE_UP", "orders-v2").model_dump(),
            "parameters": {"scale_factor": 2},
        },
        ecs_client=tagged_ecs,
    )
    assert succeeded["executed"] is True
    assert succeeded["mutated"] is True
    assert succeeded["status"] == "REMEDIATION_EXECUTED"
    assert tagged_ecs.update_calls == [
        {"cluster": "customer-cluster", "service": "orders-v2", "desiredCount": 4}
    ]

    bad_token = handle_remediation(
        {
            "action": "RESTART",
            "cluster": "customer-cluster",
            "target_service": "orders-v2",
            "approval_token": _token("RESTART", "orders-v2", approved=False).model_dump(),
        },
        ecs_client=tagged_ecs,
    )
    assert bad_token["executed"] is False
    assert bad_token["status"] == "REMEDIATION_REJECTED"
