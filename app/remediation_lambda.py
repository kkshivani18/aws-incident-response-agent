"""Dedicated, approval-gated AWS Lambda handler for allow-listed ECS remediation.

Runs under the isolated `agent_remediation_gated` IAM role (never inside the triage
agent container). target eligibility is enforced via AWS IAM ABAC tags (`aws:ResourceTag/<tag_key> = <tag_value>`) 
AND verified here via `ecs:DescribeServices(..., include=["TAGS"])` before any mutation.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, FrozenSet, Optional

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

MUTATING_ACTIONS: FrozenSet[str] = frozenset({"ROLLBACK", "SCALE_UP", "RESTART"})
_UNSAFE_RE = re.compile(r"[;|&$`><\n\r*]|(\.\.)|\b(aws|kubectl|bash|sh|rm|curl|wget)\b", re.IGNORECASE)
_SAFE_NAME_RE = re.compile(r"^[a-zA-Z0-9._/\-]+$")


class RemediationRejectedError(ValueError):
    """Raised when a remediation payload fails policy, token, or tag checks."""


def _csv_env(name: str) -> FrozenSet[str]:
    raw = os.getenv(name, "")
    return frozenset(item.strip() for item in raw.split(",") if item.strip())


def _safe_identifier(value: str, field_name: str) -> str:
    cleaned = (value or "").strip()
    if not cleaned:
        raise RemediationRejectedError(f"{field_name} cannot be empty.")
    if _UNSAFE_RE.search(cleaned) or not _SAFE_NAME_RE.match(cleaned):
        raise RemediationRejectedError(f"{field_name} '{value}' contains disallowed characters or tokens.")
    return cleaned


def _validate_approval_token(token: Any, action: str, target_service: str) -> Dict[str, Any]:
    if not isinstance(token, dict):
        raise RemediationRejectedError("Missing approval_token object.")
    if token.get("approved") is not True:
        raise RemediationRejectedError("approval_token.approved must be strictly true.")
    token_id = str(token.get("token_id") or "").strip()
    approver = str(token.get("approver") or "").strip()
    if not token_id or not approver:
        raise RemediationRejectedError("approval_token must include non-empty token_id and approver.")
    if str(token.get("action") or "").strip().upper() != action:
        raise RemediationRejectedError("approval_token.action does not match requested action.")
    if str(token.get("target_service") or "").strip().lower() != target_service.lower():
        raise RemediationRejectedError("approval_token.target_service does not match target_service.")
    return {"token_id": token_id, "approver": approver}


def _verify_managed_tag(
    ecs_client: Any,
    cluster: str,
    service_name: str,
    tag_key: str,
    tag_value: str,
) -> Dict[str, Any]:
    resp = ecs_client.describe_services(
        cluster=cluster,
        services=[service_name],
        include=["TAGS"],
    )
    services = resp.get("services") or []
    if not services:
        raise RemediationRejectedError(f"ECS service '{service_name}' not found in cluster '{cluster}'.")

    svc = services[0]
    tags = {str(t.get("key", "")): str(t.get("value", "")) for t in svc.get("tags") or []}
    if tags.get(tag_key) != tag_value:
        raise RemediationRejectedError(
            f"ECS service '{service_name}' lacks required opt-in tag {tag_key}={tag_value}."
        )
    return svc


def _build_ecs_client() -> Any:
    region = os.getenv("AWS_REGION") or os.getenv("AWS_REGION_NAME") or "us-east-1"
    return boto3.client(
        "ecs",
        region_name=region,
        config=Config(retries={"max_attempts": 3, "mode": "adaptive"}),
    )


def handle_remediation(event: Dict[str, Any], ecs_client: Optional[Any] = None) -> Dict[str, Any]:
    """Validate and execute a single approved, tag-scoped ECS remediation request."""
    timestamp = datetime.now(timezone.utc).isoformat()
    payload = event
    if isinstance(event.get("body"), str):
        payload = json.loads(event["body"])

    action = str(payload.get("action") or "").strip().upper()
    raw_service = str(payload.get("target_service") or "")
    raw_cluster = str(payload.get("cluster") or os.getenv("TARGET_ECS_CLUSTER") or "")
    params = dict(payload.get("parameters") or {})

    def _result(
        executed: bool,
        mutated: bool,
        status: str,
        details: Dict[str, Any],
        target_service: str = raw_service,
        cluster: str = raw_cluster,
    ) -> Dict[str, Any]:
        return {
            "executed": executed,
            "mutated": mutated,
            "action": action,
            "target_service": target_service,
            "cluster": cluster,
            "mode": "aws",
            "status": status,
            "details": details,
            "timestamp": timestamp,
        }

    try:
        if action not in MUTATING_ACTIONS:
            raise RemediationRejectedError(
                f"Action '{action}' is not in allow-list {sorted(MUTATING_ACTIONS)}."
            )

        forbidden_keys = {"command", "shell", "cmd", "script", "cli_args"}
        overlap = forbidden_keys.intersection({str(k).lower() for k in params})
        if overlap:
            raise RemediationRejectedError(f"Arbitrary command parameters are forbidden: {sorted(overlap)}")

        target_service = _safe_identifier(raw_service, "target_service")
        cluster = _safe_identifier(raw_cluster, "cluster")

        allowed_clusters = _csv_env("ALLOWED_ECS_CLUSTERS")
        if allowed_clusters and cluster not in allowed_clusters:
            raise RemediationRejectedError(f"Cluster '{cluster}' is not in ALLOWED_ECS_CLUSTERS.")

        approved_services = {s.lower() for s in _csv_env("APPROVED_SERVICES")}
        if approved_services and target_service.lower() not in approved_services:
            raise RemediationRejectedError(f"Service '{target_service}' is not in APPROVED_SERVICES.")

        token_info = _validate_approval_token(payload.get("approval_token"), action, target_service)

        tag_key = os.getenv("MANAGED_TAG_KEY", "aira-managed").strip()
        tag_value = os.getenv("MANAGED_TAG_VALUE", "true").strip()
        min_scale = max(1, int(os.getenv("MIN_SCALE_COUNT", "1")))
        max_scale = max(min_scale, int(os.getenv("MAX_SCALE_COUNT", "10")))

        client = ecs_client if ecs_client is not None else _build_ecs_client()
        current_svc = _verify_managed_tag(client, cluster, target_service, tag_key, tag_value)

        if action == "RESTART":
            resp = client.update_service(
                cluster=cluster,
                service=target_service,
                forceNewDeployment=True,
            )
        elif action == "ROLLBACK":
            task_def = str(params.get("previous_task_definition") or "").strip()
            if not task_def:
                raise RemediationRejectedError("ROLLBACK requires parameters.previous_task_definition.")
            resp = client.update_service(
                cluster=cluster,
                service=target_service,
                taskDefinition=task_def,
            )
        elif action == "SCALE_UP":
            current_desired = int(current_svc.get("desiredCount", min_scale))
            if "desired_count" in params:
                desired_count = int(params["desired_count"])
            elif "scale_factor" in params:
                desired_count = current_desired * int(params["scale_factor"])
            else:
                desired_count = current_desired + 1
            if desired_count < min_scale or desired_count > max_scale:
                raise RemediationRejectedError(
                    f"desired_count={desired_count} outside safe bounds [{min_scale}, {max_scale}]."
                )
            resp = client.update_service(
                cluster=cluster,
                service=target_service,
                desiredCount=desired_count,
            )
        else:
            raise RemediationRejectedError(f"Unsupported action '{action}'.")

        svc = resp.get("service") or {}
        return _result(
            executed=True,
            mutated=True,
            status="REMEDIATION_EXECUTED",
            target_service=target_service,
            cluster=cluster,
            details={
                "cluster": cluster,
                "approved_by": token_info["approver"],
                "token_id": token_info["token_id"],
                "service_arn": svc.get("serviceArn"),
                "task_definition": svc.get("taskDefinition"),
                "desired_count": svc.get("desiredCount"),
                "verified_tag": f"{tag_key}={tag_value}",
            },
        )
    except RemediationRejectedError as exc:
        return _result(False, False, "REMEDIATION_REJECTED", {"error": str(exc)})
    except (ClientError, BotoCoreError, ValueError, TypeError) as exc:
        return _result(False, False, "AWS_REMEDIATION_FAILED", {"error": str(exc)})


def lambda_handler(event: Dict[str, Any], _context: Any = None) -> Dict[str, Any]:
    """AWS Lambda entrypoint."""
    return handle_remediation(event)
