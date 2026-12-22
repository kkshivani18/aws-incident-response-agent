"""Offline unit tests for the generic EventBridge CloudWatch Alarm ingest Lambda."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, Tuple

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.alarm_ingest_lambda import handle_alarm_event, parse_alarm_event

EVENTBRIDGE_TF_PATH = PROJECT_ROOT / "infra" / "eventbridge.tf"


def _ecs_alarm_event(
    state_value: str = "ALARM",
    namespace: str = "AWS/ECS",
    alarm_name: str = "prod-orders-api-high-5xx",
    cluster: str = "company-prod",
    service: str = "orders-api",
) -> Dict[str, Any]:
    return {
        "source": "aws.cloudwatch",
        "detail-type": "CloudWatch Alarm State Change",
        "account": "123456789012",
        "region": "us-east-1",
        "time": "2026-12-22T15:00:00Z",
        "detail": {
            "alarmName": alarm_name,
            "state": {
                "value": state_value,
                "reason": "Threshold Crossed: 3 datapoints were greater than the threshold (5.0).",
                "timestamp": "2026-12-22T15:00:00.000+0000",
            },
            "configuration": {
                "metrics": [
                    {
                        "id": "m1",
                        "metricStat": {
                            "metric": {
                                "namespace": namespace,
                                "name": "MemoryUtilization",
                                "dimensions": {
                                    "ClusterName": cluster,
                                    "ServiceName": service,
                                },
                            },
                            "period": 60,
                            "stat": "Average",
                        },
                    }
                ]
            },
        },
    }


def test_parse_ecs_alarm_extracts_dynamic_cluster_and_service() -> None:
    parsed = parse_alarm_event(_ecs_alarm_event())
    assert parsed is not None
    assert parsed["namespace"] == "AWS/ECS"
    assert parsed["cluster"] == "company-prod"
    assert parsed["service_name"] == "orders-api"
    payload = parsed["triage_payload"]
    assert payload["alert_name"] == "prod-orders-api-high-5xx"
    assert payload["cluster"] == "company-prod"
    assert payload["severity"] == "HIGH"
    assert "orders-api" in payload["logs"]
    assert "company-prod" in payload["logs"]


def test_handle_alarm_event_dispatches_to_triage_with_optional_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ALLOWED_NAMESPACES", "AWS/ECS")
    monkeypatch.setenv("AIRA_TRIAGE_URL", "https://aira.example.com")
    monkeypatch.setenv("AIRA_API_KEY", "test-key-123")

    captured: Dict[str, Any] = {}

    def _fake_post(url: str, payload: Dict[str, Any], headers: Dict[str, str], timeout: int) -> Tuple[int, str]:
        captured["url"] = url
        captured["payload"] = payload
        captured["headers"] = headers
        captured["timeout"] = timeout
        return 200, json.dumps({"incident_id": "inc-live01", "status": "AWAITING_APPROVAL"})

    res = handle_alarm_event(_ecs_alarm_event(alarm_name="P1-billing-api-oom"), http_post=_fake_post)
    assert res["dispatched"] is True
    assert res["status"] == "DISPATCHED"
    assert res["incident_id"] == "inc-live01"
    assert captured["url"] == "https://aira.example.com/triage"
    assert captured["headers"]["X-API-Key"] == "test-key-123"
    assert captured["payload"]["severity"] == "CRITICAL"


def test_handle_alarm_event_skips_non_alarm_and_disallowed_namespace(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ALLOWED_NAMESPACES", "AWS/ECS")
    monkeypatch.setenv("AIRA_TRIAGE_URL", "https://aira.example.com")

    ok_res = handle_alarm_event(_ecs_alarm_event(state_value="OK"))
    assert ok_res["dispatched"] is False
    assert ok_res["status"] == "SKIPPED_NON_ALARM"

    rds_res = handle_alarm_event(_ecs_alarm_event(namespace="AWS/RDS"))
    assert rds_res["dispatched"] is False
    assert rds_res["status"] == "SKIPPED_NAMESPACE"


def test_handle_alarm_event_skips_safely_without_triage_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ALLOWED_NAMESPACES", "AWS/ECS")
    monkeypatch.delenv("AIRA_TRIAGE_URL", raising=False)

    res = handle_alarm_event(_ecs_alarm_event())
    assert res["dispatched"] is False
    assert res["status"] == "SKIPPED_NO_TRIAGE_URL"


def test_eventbridge_tf_scopes_lambda_permission_and_rule() -> None:
    assert EVENTBRIDGE_TF_PATH.exists()
    tf_text = EVENTBRIDGE_TF_PATH.read_text(encoding="utf-8")
    assert 'source      = ["aws.cloudwatch"]' in tf_text
    assert 'detail-type = ["CloudWatch Alarm State Change"]' in tf_text
    assert 'principal     = "events.amazonaws.com"' in tf_text
    assert "source_arn    = aws_cloudwatch_event_rule.cloudwatch_alarm.arn" in tf_text
