"""Read-only AWS inspection tools with offline mock mode and live boto3 support."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

READONLY_TOOL_NAMES = frozenset(
    {
        "fetch_cloudwatch_logs",
        "fetch_cloudwatch_metrics",
        "fetch_ecs_deploy_history",
    }
)


class ReadOnlyToolError(ValueError):
    """Raised when an invalid or disallowed read-only tool invocation is requested."""


@dataclass(frozen=True)
class InspectionResult:
    """Structured result returned by read-only AWS inspection tools."""

    tool_name: str
    target: str
    mode: str  # "mock" | "aws"
    data: Dict[str, Any] = field(default_factory=dict)
    summary: str = ""


_DEFAULT_MOCK_LOGS: Dict[str, List[str]] = {
    "checkout-service": [
        "container checkout-service exited with code 137 (OOMKilled). Memory usage reached 512MB / 512MB limit.",
        "[ERROR] OutOfMemoryError: Java heap space exhausted in checkout worker.",
    ],
    "auth-service": [
        "[ERROR] AWS STS AssumeRole failed: ExpiredTokenException.",
        "[WARN] Client call to auth-service timed out after 5000ms.",
    ],
    "inventory-service": [
        "[ERROR] inventory-service returned 504 Gateway Timeout after 5000ms.",
    ],
}

_DEFAULT_MOCK_METRICS: Dict[str, Dict[str, Any]] = {
    "checkout-service": {
        "CPUUtilization": {"latest": 68.4, "max": 82.1, "unit": "Percent"},
        "MemoryUtilization": {"latest": 100.0, "max": 100.0, "unit": "Percent"},
        "HTTPCode_Target_5XX_Count": {"latest": 42, "max": 95, "unit": "Count"},
    },
    "auth-service": {
        "CPUUtilization": {"latest": 41.0, "max": 55.2, "unit": "Percent"},
        "MemoryUtilization": {"latest": 58.3, "max": 64.0, "unit": "Percent"},
        "HTTPCode_Target_5XX_Count": {"latest": 12, "max": 19, "unit": "Count"},
    },
}

_DEFAULT_MOCK_DEPLOYS: Dict[str, Dict[str, Any]] = {
    "checkout-service": {
        "service_name": "checkout-service",
        "cluster": "aira-prod-cluster",
        "task_definition": "checkout-service:42",
        "previous_stable_task_definition": "checkout-service:41",
        "desired_count": 2,
        "running_count": 2,
        "last_deployment_at": "2026-12-10T14:02:00Z",
        "rollout_state": "COMPLETED",
    },
    "auth-service": {
        "service_name": "auth-service",
        "cluster": "aira-prod-cluster",
        "task_definition": "auth-service:19",
        "previous_stable_task_definition": "auth-service:18",
        "desired_count": 2,
        "running_count": 2,
        "last_deployment_at": "2026-12-10T13:30:00Z",
        "rollout_state": "COMPLETED",
    },
}


class AWSReadOnlyTools:
    """
    Strictly read-only telemetry inspection tools for CloudWatch Logs, Metrics, and ECS.

    Supports deterministic offline mock mode (default when `mock_mode=True` or
    `AIRA_AWS_READONLY_MODE=mock`) and live read-only boto3 calls for next phases.
    No mutating AWS APIs exist anywhere in this class.
    """

    def __init__(
        self,
        mock_mode: Optional[bool] = None,
        region_name: Optional[str] = None,
        ecs_cluster: Optional[str] = None,
        mock_logs: Optional[Dict[str, List[str]]] = None,
        mock_metrics: Optional[Dict[str, Dict[str, Any]]] = None,
        mock_deploys: Optional[Dict[str, Dict[str, Any]]] = None,
        client_factory: Optional[Callable[[str], Any]] = None,
    ) -> None:
        if mock_mode is None:
            env_mode = os.getenv("AIRA_AWS_READONLY_MODE", "mock").strip().lower()
            mock_mode = env_mode != "live"

        self.mock_mode = mock_mode
        self.region_name = region_name or os.getenv("AWS_REGION_NAME", "us-east-1")
        self.ecs_cluster = (ecs_cluster if ecs_cluster is not None else os.getenv("ECS_CLUSTER_NAME", "")).strip()
        self._mock_logs = mock_logs if mock_logs is not None else dict(_DEFAULT_MOCK_LOGS)
        self._mock_metrics = mock_metrics if mock_metrics is not None else dict(_DEFAULT_MOCK_METRICS)
        self._mock_deploys = mock_deploys if mock_deploys is not None else dict(_DEFAULT_MOCK_DEPLOYS)
        self._client_factory = client_factory

    def _boto_client(self, service_name: str) -> Any:
        if self._client_factory is not None:
            return self._client_factory(service_name)
        return boto3.client(
            service_name=service_name,
            region_name=self.region_name,
            aws_access_key_id=os.getenv("AWS_ACCESS_KEY_ID"),
            aws_secret_access_key=os.getenv("AWS_SECRET_ACCESS_KEY"),
            config=Config(retries={"max_attempts": 3, "mode": "adaptive"}),
        )

    def fetch_cloudwatch_logs(
        self,
        service_name: str,
        log_group: Optional[str] = None,
        filter_pattern: str = "ERROR",
        limit: int = 25,
    ) -> InspectionResult:
        """Read-only `logs:FilterLogEvents` inspection."""
        bounded_limit = max(1, min(int(limit), 100))
        resolved_group = log_group or f"/ecs/{service_name}"

        if self.mock_mode:
            events = list(self._mock_logs.get(service_name, []))[:bounded_limit]
            return InspectionResult(
                tool_name="fetch_cloudwatch_logs",
                target=service_name,
                mode="mock",
                data={
                    "log_group": resolved_group,
                    "filter_pattern": filter_pattern,
                    "events": events,
                    "event_count": len(events),
                },
                summary=f"Fetched {len(events)} mock log event(s) from {resolved_group}.",
            )

        try:
            client = self._boto_client("logs")
            start_ms = int((datetime.now(timezone.utc) - timedelta(minutes=30)).timestamp() * 1000)
            resp = client.filter_log_events(
                logGroupName=resolved_group,
                startTime=start_ms,
                filterPattern=filter_pattern,
                limit=bounded_limit,
            )
            events = [e.get("message", "").strip() for e in resp.get("events", []) if e.get("message")]
            return InspectionResult(
                tool_name="fetch_cloudwatch_logs",
                target=service_name,
                mode="aws",
                data={
                    "log_group": resolved_group,
                    "filter_pattern": filter_pattern,
                    "events": events,
                    "event_count": len(events),
                },
                summary=f"Fetched {len(events)} live CloudWatch log event(s) from {resolved_group}.",
            )
        except (ClientError, BotoCoreError) as exc:
            return InspectionResult(
                tool_name="fetch_cloudwatch_logs",
                target=service_name,
                mode="aws",
                data={"log_group": resolved_group, "events": [], "error": str(exc)},
                summary=f"CloudWatch Logs read failed safely: {type(exc).__name__}.",
            )

    def fetch_cloudwatch_metrics(
        self,
        service_name: str,
        cluster_name: Optional[str] = None,
        period_minutes: int = 15,
    ) -> InspectionResult:
        """Read-only `cloudwatch:GetMetricData` inspection for ECS service health."""
        cluster = cluster_name or self.ecs_cluster

        if self.mock_mode:
            metrics = dict(
                self._mock_metrics.get(
                    service_name,
                    {
                        "CPUUtilization": {"latest": 20.0, "max": 25.0, "unit": "Percent"},
                        "MemoryUtilization": {"latest": 30.0, "max": 35.0, "unit": "Percent"},
                    },
                )
            )
            return InspectionResult(
                tool_name="fetch_cloudwatch_metrics",
                target=service_name,
                mode="mock",
                data={"cluster": cluster, "metrics": metrics},
                summary=f"Fetched {len(metrics)} mock CloudWatch metric(s) for {service_name}.",
            )

        try:
            client = self._boto_client("cloudwatch")
            end_time = datetime.now(timezone.utc)
            start_time = end_time - timedelta(minutes=max(5, min(period_minutes, 120)))
            queries = [
                {
                    "Id": "cpu",
                    "MetricStat": {
                        "Metric": {
                            "Namespace": "AWS/ECS",
                            "MetricName": "CPUUtilization",
                            "Dimensions": [
                                {"Name": "ClusterName", "Value": cluster},
                                {"Name": "ServiceName", "Value": service_name},
                            ],
                        },
                        "Period": 60,
                        "Stat": "Average",
                    },
                },
                {
                    "Id": "mem",
                    "MetricStat": {
                        "Metric": {
                            "Namespace": "AWS/ECS",
                            "MetricName": "MemoryUtilization",
                            "Dimensions": [
                                {"Name": "ClusterName", "Value": cluster},
                                {"Name": "ServiceName", "Value": service_name},
                            ],
                        },
                        "Period": 60,
                        "Stat": "Average",
                    },
                },
            ]
            resp = client.get_metric_data(
                MetricDataQueries=queries,
                StartTime=start_time,
                EndTime=end_time,
            )
            parsed: Dict[str, Any] = {}
            for item in resp.get("MetricDataResults", []):
                vals = item.get("Values", [])
                parsed[item.get("Label", item.get("Id", "metric"))] = {
                    "latest": vals[0] if vals else None,
                    "max": max(vals) if vals else None,
                    "sample_count": len(vals),
                }
            return InspectionResult(
                tool_name="fetch_cloudwatch_metrics",
                target=service_name,
                mode="aws",
                data={"cluster": cluster, "metrics": parsed},
                summary=f"Fetched {len(parsed)} live CloudWatch metric series for {service_name}.",
            )
        except (ClientError, BotoCoreError) as exc:
            return InspectionResult(
                tool_name="fetch_cloudwatch_metrics",
                target=service_name,
                mode="aws",
                data={"cluster": cluster, "metrics": {}, "error": str(exc)},
                summary=f"CloudWatch Metrics read failed safely: {type(exc).__name__}.",
            )

    def fetch_ecs_deploy_history(
        self,
        service_name: str,
        cluster_name: Optional[str] = None,
    ) -> InspectionResult:
        """Read-only `ecs:DescribeServices` & `ecs:DescribeTaskDefinition` inspection."""
        cluster = cluster_name or self.ecs_cluster

        if self.mock_mode:
            deploy_info = dict(
                self._mock_deploys.get(
                    service_name,
                    {
                        "service_name": service_name,
                        "cluster": cluster,
                        "task_definition": f"{service_name}:1",
                        "previous_stable_task_definition": None,
                        "desired_count": 1,
                        "running_count": 1,
                        "rollout_state": "COMPLETED",
                    },
                )
            )
            return InspectionResult(
                tool_name="fetch_ecs_deploy_history",
                target=service_name,
                mode="mock",
                data=deploy_info,
                summary=f"Fetched mock ECS deploy history for {service_name} ({deploy_info.get('task_definition')}).",
            )

        try:
            ecs = self._boto_client("ecs")
            svc_resp = ecs.describe_services(cluster=cluster, services=[service_name])
            services = svc_resp.get("services", [])
            if not services:
                return InspectionResult(
                    tool_name="fetch_ecs_deploy_history",
                    target=service_name,
                    mode="aws",
                    data={"cluster": cluster, "service_name": service_name, "found": False},
                    summary=f"ECS service '{service_name}' not found in cluster '{cluster}'.",
                )

            svc = services[0]
            task_def_arn = svc.get("taskDefinition", "")
            deployments = [
                {
                    "id": d.get("id"),
                    "status": d.get("status"),
                    "task_definition": d.get("taskDefinition"),
                    "desired_count": d.get("desiredCount"),
                    "running_count": d.get("runningCount"),
                    "rollout_state": d.get("rolloutState"),
                    "created_at": str(d.get("createdAt", "")),
                }
                for d in svc.get("deployments", [])[:5]
            ]
            td_info: Dict[str, Any] = {}
            if task_def_arn:
                td_resp = ecs.describe_task_definition(taskDefinition=task_def_arn)
                td = td_resp.get("taskDefinition", {})
                td_info = {
                    "family": td.get("family"),
                    "revision": td.get("revision"),
                    "cpu": td.get("cpu"),
                    "memory": td.get("memory"),
                }

            return InspectionResult(
                tool_name="fetch_ecs_deploy_history",
                target=service_name,
                mode="aws",
                data={
                    "cluster": cluster,
                    "service_name": service_name,
                    "task_definition": task_def_arn,
                    "desired_count": svc.get("desiredCount"),
                    "running_count": svc.get("runningCount"),
                    "deployments": deployments,
                    "task_definition_spec": td_info,
                },
                summary=f"Fetched live ECS deploy history for {service_name}.",
            )
        except (ClientError, BotoCoreError) as exc:
            return InspectionResult(
                tool_name="fetch_ecs_deploy_history",
                target=service_name,
                mode="aws",
                data={"cluster": cluster, "service_name": service_name, "error": str(exc)},
                summary=f"ECS describe failed safely: {type(exc).__name__}.",
            )

    def invoke(self, tool_name: str, service_name: str, **kwargs: Any) -> InspectionResult:
        """Dispatch strictly allow-listed read-only inspection tools by name."""
        if tool_name not in READONLY_TOOL_NAMES:
            raise ReadOnlyToolError(
                f"Disallowed read-only tool '{tool_name}'. Allowed: {sorted(READONLY_TOOL_NAMES)}"
            )
        if tool_name == "fetch_cloudwatch_logs":
            return self.fetch_cloudwatch_logs(service_name=service_name, **kwargs)
        if tool_name == "fetch_cloudwatch_metrics":
            return self.fetch_cloudwatch_metrics(service_name=service_name, **kwargs)
        return self.fetch_ecs_deploy_history(service_name=service_name, **kwargs)
