"""Strictly allow-listed remediation tools and policy validation."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Optional

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from agent.schemas.incident import ApprovalToken

ALLOW_LISTED_ACTIONS: FrozenSet[str] = frozenset(
    {"ROLLBACK", "SCALE_UP", "RESTART", "INVESTIGATE", "NO_ACTION"}
)
MUTATING_ACTIONS: FrozenSet[str] = frozenset({"ROLLBACK", "SCALE_UP", "RESTART"})
NON_MUTATING_ACTIONS: FrozenSet[str] = frozenset({"INVESTIGATE", "NO_ACTION"})

_UNSAFE_TARGET_RE = re.compile(r"[;|&$`><\n\r*]|(\.\.)|\b(aws|kubectl|bash|sh|rm|curl|wget)\b", re.IGNORECASE)
_SAFE_TARGET_CHARS_RE = re.compile(r"^[a-zA-Z0-9._/\- ]+$")


def parse_approved_services_env(raw: Optional[str] = None) -> FrozenSet[str]:
    """Parse comma-separated service allow-list from `AIRA_APPROVED_SERVICES`."""
    value = os.getenv("AIRA_APPROVED_SERVICES", "") if raw is None else raw
    return frozenset(item.strip().lower() for item in value.split(",") if item.strip())


def _is_truthy_env(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in {"1", "true", "yes"}


class PolicyViolationError(ValueError):
    """Raised when an action, target resource, or parameter violates RemediationPolicy."""


class RemediationBlockedError(PermissionError):
    """Raised when a mutating remediation is attempted without valid human approval or fails guardrails."""


@dataclass(frozen=True)
class RemediationResult:
    """Audit-ready result from a remediation attempt or no-op."""

    executed: bool
    mutated: bool
    action: str
    target_service: str
    mode: str  # "mock" | "lambda" | "noop"
    status: str
    details: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class RemediationPolicy:
    """
    Validates proposed remediation actions and targets dynamically without hardcoded services.

    Target allow-list resolution order:
    1. Explicit `approved_services` argument passed by caller.
    2. `AIRA_APPROVED_SERVICES` env var (comma-separated service names).
    3. `AIRA_ALLOW_ALL_TAGGED_SERVICES=true` — accepts any syntactically valid service name;
       real opt-in enforcement happens via AWS IAM tag condition (`aws:ResourceTag/<key>=<value>`)
       and live tag verification inside the isolated remediation Lambda.
    4. Otherwise fail-closed (empty allow-list; mutating actions blocked until configured).
    """

    def __init__(
        self,
        approved_services: Optional[Iterable[str]] = None,
        max_scale_factor: int = 2,
        allow_all_tagged_services: Optional[bool] = None,
    ) -> None:
        if approved_services is not None:
            self.approved_services: FrozenSet[str] = frozenset(
                s.strip().lower() for s in approved_services if s and s.strip()
            )
            self.allow_all_tagged_services = False
        else:
            env_services = parse_approved_services_env()
            if env_services:
                self.approved_services = env_services
                self.allow_all_tagged_services = False
            elif allow_all_tagged_services is not None:
                self.approved_services = frozenset()
                self.allow_all_tagged_services = allow_all_tagged_services
            else:
                self.approved_services = frozenset()
                self.allow_all_tagged_services = _is_truthy_env("AIRA_ALLOW_ALL_TAGGED_SERVICES")
        self.max_scale_factor = max(2, int(max_scale_factor))

    def validate_action(self, action: str) -> str:
        normalized = (action or "").strip().upper()
        if normalized not in ALLOW_LISTED_ACTIONS:
            raise PolicyViolationError(
                f"Action '{action}' is not in allow-list {sorted(ALLOW_LISTED_ACTIONS)}."
            )
        return normalized

    def validate_target(self, target_service: str, require_approved_for_mutation: bool = True) -> str:
        cleaned = (target_service or "").strip()
        if not cleaned:
            raise PolicyViolationError("Target service cannot be empty.")
        if _UNSAFE_TARGET_RE.search(cleaned) or not _SAFE_TARGET_CHARS_RE.match(cleaned):
            raise PolicyViolationError(
                f"Target service '{target_service}' contains disallowed characters or command tokens."
            )
        if require_approved_for_mutation and not self.allow_all_tagged_services:
            if not self.approved_services:
                raise PolicyViolationError(
                    "No remediation services configured. Set AIRA_APPROVED_SERVICES or "
                    "AIRA_ALLOW_ALL_TAGGED_SERVICES=true (with tag-scoped IAM enforcement)."
                )
            if cleaned.lower() not in self.approved_services:
                raise PolicyViolationError(
                    f"Target service '{target_service}' is not in the approved remediation target allow-list."
                )
        return cleaned

    def validate(
        self,
        action: str,
        target_service: str,
        parameters: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        norm_action = self.validate_action(action)
        is_mutating = norm_action in MUTATING_ACTIONS
        norm_target = self.validate_target(
            target_service,
            require_approved_for_mutation=is_mutating,
        )

        params = dict(parameters or {})
        forbidden_param_keys = {"command", "shell", "cmd", "script", "cli_args"}
        overlap = forbidden_param_keys.intersection({str(k).lower() for k in params.keys()})
        if overlap:
            raise PolicyViolationError(f"Arbitrary command parameters are forbidden: {sorted(overlap)}")

        if norm_action == "SCALE_UP" and "scale_factor" in params:
            try:
                factor = int(params["scale_factor"])
            except (TypeError, ValueError) as exc:
                raise PolicyViolationError("scale_factor must be an integer.") from exc
            if factor < 2 or factor > self.max_scale_factor:
                raise PolicyViolationError(
                    f"scale_factor={factor} outside safe bounds [2, {self.max_scale_factor}]."
                )

        return {
            "action": norm_action,
            "target_service": norm_target,
            "is_mutating": is_mutating,
            "parameters": params,
        }


class RemediationExecutor:
    """
    Executes strictly allow-listed remediation actions. In live mode, this class NEVER calls `ecs:UpdateService` directly from the triage agent container. 
    Instead, it invokes the dedicated, tag-scoped remediation Lambda running under `agent_remediation_gated`.
    Pre-execution invariants enforced in code:
    - Action and target must pass RemediationPolicy.
    - Mutating actions (ROLLBACK, SCALE_UP, RESTART) NEVER execute without an explicit
      ApprovalToken with `approved=True` matching action and target_service.
    - Prompt injection flag (`is_injection_detected=True`) unconditionally blocks mutation.
    """

    def __init__(
        self,
        policy: Optional[RemediationPolicy] = None,
        mock_mode: Optional[bool] = None,
        ecs_cluster: Optional[str] = None,
        region_name: Optional[str] = None,
        remediation_lambda_arn: Optional[str] = None,
        client_factory: Optional[Callable[[str], Any]] = None,
    ) -> None:
        self.policy = policy or RemediationPolicy()
        if mock_mode is None:
            env_mode = os.getenv("AIRA_REMEDIATION_MODE", "mock").strip().lower()
            mock_mode = env_mode != "live"
        self.mock_mode = mock_mode
        self.ecs_cluster = (ecs_cluster if ecs_cluster is not None else os.getenv("ECS_CLUSTER_NAME", "")).strip()
        self.region_name = (region_name or os.getenv("AWS_REGION_NAME") or "us-east-1").strip()
        self.remediation_lambda_arn = (
            remediation_lambda_arn
            if remediation_lambda_arn is not None
            else os.getenv("REMEDIATION_LAMBDA_ARN", "")
        ).strip()
        self._client_factory = client_factory
        self.execution_log: List[RemediationResult] = []

    def _lambda_client(self) -> Any:
        if self._client_factory is not None:
            return self._client_factory("lambda")
        kwargs: Dict[str, Any] = {
            "service_name": "lambda",
            "region_name": self.region_name,
            "config": Config(retries={"max_attempts": 3, "mode": "adaptive"}),
        }
        ak = os.getenv("AWS_ACCESS_KEY_ID")
        sk = os.getenv("AWS_SECRET_ACCESS_KEY")
        if ak and sk:
            kwargs["aws_access_key_id"] = ak
            kwargs["aws_secret_access_key"] = sk
        return boto3.client(**kwargs)

    def execute(
        self,
        action: str,
        target_service: str,
        approval_token: Optional[ApprovalToken] = None,
        is_injection_detected: bool = False,
        parameters: Optional[Dict[str, Any]] = None,
    ) -> RemediationResult:
        validated = self.policy.validate(action=action, target_service=target_service, parameters=parameters)
        norm_action = validated["action"]
        norm_target = validated["target_service"]
        is_mutating = validated["is_mutating"]
        params = validated["parameters"]

        if is_injection_detected and is_mutating:
            raise RemediationBlockedError(
                "Blocked mutating remediation: prompt injection was detected in incident telemetry."
            )

        if not is_mutating:
            result = RemediationResult(
                executed=False,
                mutated=False,
                action=norm_action,
                target_service=norm_target,
                mode="noop",
                status="NO_MUTATION_REQUIRED",
                details={"reason": f"Action '{norm_action}' is non-mutating."},
            )
            self.execution_log.append(result)
            return result

        # Hard human-approval invariant for ROLLBACK / SCALE_UP / RESTART
        if approval_token is None:
            raise RemediationBlockedError(
                f"Human approval token required before executing mutating action '{norm_action}'."
            )
        if not approval_token.approved:
            raise RemediationBlockedError(
                f"Mutating action '{norm_action}' was explicitly rejected by '{approval_token.approver}'."
            )
        if approval_token.action != norm_action:
            raise RemediationBlockedError(
                f"ApprovalToken action '{approval_token.action}' does not match '{norm_action}'."
            )
        if approval_token.target_service.strip().lower() != norm_target.lower():
            raise RemediationBlockedError(
                f"ApprovalToken target '{approval_token.target_service}' does not match '{norm_target}'."
            )

        if self.mock_mode:
            result = self._execute_mock(norm_action, norm_target, approval_token, params)
            self.execution_log.append(result)
            return result

        result = self._execute_lambda(norm_action, norm_target, approval_token, params)
        self.execution_log.append(result)
        return result

    def _execute_mock(
        self,
        action: str,
        target_service: str,
        token: ApprovalToken,
        params: Dict[str, Any],
    ) -> RemediationResult:
        action_summary = {
            "ROLLBACK": f"Rolled back ECS service '{target_service}' to previous stable task definition.",
            "SCALE_UP": f"Scaled up ECS service '{target_service}' memory/capacity safely.",
            "RESTART": f"Triggered force-new-deployment restart for ECS service '{target_service}'.",
        }[action]
        return RemediationResult(
            executed=True,
            mutated=True,
            action=action,
            target_service=target_service,
            mode="mock",
            status="REMEDIATION_EXECUTED",
            details={
                "cluster": self.ecs_cluster or "mock-cluster",
                "approved_by": token.approver,
                "token_id": token.token_id,
                "summary": action_summary,
                "parameters": params,
            },
        )

    def _execute_lambda(
        self,
        action: str,
        target_service: str,
        token: ApprovalToken,
        params: Dict[str, Any],
    ) -> RemediationResult:
        if not self.remediation_lambda_arn:
            raise RemediationBlockedError(
                "REMEDIATION_LAMBDA_ARN is required for live remediation; direct ECS mutation is disabled."
            )

        resolved_cluster = str(params.get("cluster") or self.ecs_cluster).strip()
        if not resolved_cluster:
            raise RemediationBlockedError(
                "ECS cluster must be provided via ECS_CLUSTER_NAME or parameters['cluster'] for live remediation."
            )

        payload = {
            "action": action,
            "cluster": resolved_cluster,
            "target_service": target_service,
            "approval_token": token.model_dump(),
            "parameters": params,
        }

        lam = self._lambda_client()
        try:
            resp = lam.invoke(
                FunctionName=self.remediation_lambda_arn,
                InvocationType="RequestResponse",
                Payload=json.dumps(payload).encode("utf-8"),
            )
            raw_payload = resp.get("Payload")
            body_bytes = raw_payload.read() if hasattr(raw_payload, "read") else (raw_payload or b"{}")
            body = json.loads(body_bytes.decode("utf-8") if isinstance(body_bytes, (bytes, bytearray)) else str(body_bytes))

            if resp.get("FunctionError"):
                return RemediationResult(
                    executed=False,
                    mutated=False,
                    action=action,
                    target_service=target_service,
                    mode="lambda",
                    status="LAMBDA_EXECUTION_ERROR",
                    details={"error": body.get("errorMessage", str(body))},
                )

            return RemediationResult(
                executed=bool(body.get("executed", False)),
                mutated=bool(body.get("mutated", False)),
                action=str(body.get("action", action)),
                target_service=str(body.get("target_service", target_service)),
                mode="lambda",
                status=str(body.get("status", "UNKNOWN")),
                details=dict(body.get("details") or {}),
                timestamp=str(body.get("timestamp") or datetime.now(timezone.utc).isoformat()),
            )
        except (ClientError, BotoCoreError, json.JSONDecodeError) as exc:
            return RemediationResult(
                executed=False,
                mutated=False,
                action=action,
                target_service=target_service,
                mode="lambda",
                status="LAMBDA_INVOKE_FAILED",
                details={"error": str(exc)},
            )
