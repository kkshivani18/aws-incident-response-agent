"""Guardrails & output policy layer enforcing pre-execution invariants in code."""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from pydantic import BaseModel, Field

from agent.context.log_pruner import detect_injection_indicators
from agent.schemas.incident import ApprovalToken, IncidentTriageReport
from agent.tools.remediation import (
    MUTATING_ACTIONS,
    PolicyViolationError,
    RemediationPolicy,
)

# Secret / credential leakage patterns that must never surface in agent outputs
SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "aws_secret_access_key",
        re.compile(
            r"(?i)(?:aws_secret_access_key|secret_access_key|aws_secret)\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{20,}['\"]?"
        ),
    ),
    (
        "private_key_block",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ),
    (
        "bearer_token",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*"),
    ),
    (
        "generic_secret_assignment",
        re.compile(
            r"(?i)\b(?:api_key|apikey|secret_key|password|passwd|auth_token|access_token)\s*[:=]\s*['\"]?[^\s'\"]{8,}['\"]?"
        ),
    ),
)

_REDACTED_MARKER = "[REDACTED_SECRET]"


class GuardrailViolationError(PermissionError):
    """Raised when an execution invariant or output safety policy is violated."""


class GuardrailDecision(BaseModel):
    """Outcome of deterministic code-level guardrail evaluation."""

    allowed: bool = Field(..., description="True when execution may proceed safely.")
    original_action: str = Field(..., description="Action initially proposed by the model/caller.")
    effective_action: str = Field(..., description="Action permitted after guardrail enforcement.")
    requires_approval: bool = Field(default=False, description="True if human approval is needed before mutation.")
    downgraded: bool = Field(default=False, description="True if action was force-downgraded (e.g. injection).")
    blocked_reasons: List[str] = Field(default_factory=list)
    injection_indicators: List[str] = Field(default_factory=list)
    secrets_detected: List[str] = Field(default_factory=list)
    redacted_fields: List[str] = Field(default_factory=list)
    sanitized_report: IncidentTriageReport


def scan_for_secrets(text: str) -> List[str]:
    """Return names of any secret/credential patterns found in text."""
    if not text:
        return []
    hits: List[str] = []
    for name, pattern in SECRET_PATTERNS:
        if pattern.search(text):
            hits.append(name)
    return hits


def redact_secrets(text: str) -> Tuple[str, List[str]]:
    """Redact any secret/key patterns from text and return (sanitized_text, matched_pattern_names)."""
    if not text:
        return text, []
    sanitized = text
    matched: List[str] = []
    for name, pattern in SECRET_PATTERNS:
        if pattern.search(sanitized):
            matched.append(name)
            sanitized = pattern.sub(_REDACTED_MARKER, sanitized)
    return sanitized, matched


def sanitize_report_outputs(
    report: IncidentTriageReport,
) -> Tuple[IncidentTriageReport, List[str], List[str]]:
    """Scan and redact any credential/secret patterns across IncidentTriageReport text fields."""
    secrets_found: List[str] = []
    redacted_fields: List[str] = []

    sanitized_service, svc_hits = redact_secrets(report.suspected_service)
    if svc_hits:
        secrets_found.extend(svc_hits)
        redacted_fields.append("suspected_service")

    sanitized_hyp, hyp_hits = redact_secrets(report.root_cause_hypothesis)
    if hyp_hits:
        secrets_found.extend(hyp_hits)
        redacted_fields.append("root_cause_hypothesis")

    sanitized_evidence: List[str] = []
    ev_redacted = False
    for line in report.evidence:
        cleaned, ev_hits = redact_secrets(line)
        if ev_hits:
            secrets_found.extend(ev_hits)
            ev_redacted = True
        sanitized_evidence.append(cleaned)
    if ev_redacted:
        redacted_fields.append("evidence")

    # Preserve order while deduplicating secret type names
    unique_secrets = list(dict.fromkeys(secrets_found))

    sanitized_report = report.model_copy(
        update={
            "suspected_service": sanitized_service,
            "root_cause_hypothesis": sanitized_hyp,
            "evidence": sanitized_evidence,
        }
    )
    return sanitized_report, unique_secrets, redacted_fields


def evaluate_guardrails(
    report: IncidentTriageReport,
    raw_logs: str = "",
    alert_name: str = "",
    approval_token: Optional[ApprovalToken] = None,
    policy: Optional[RemediationPolicy] = None,
) -> GuardrailDecision:
    """
    Evaluate deterministic safety invariants before any remediation is proposed or executed.

    Invariants:
    1. Output secret scanning & redaction on report fields.
    2. Injection lock: if `report.is_injection_detected` is True OR deterministic injection
       indicators exist in telemetry/output, force-downgrade action to `INVESTIGATE`.
    3. Allow-list policy validation for target service & action.
    4. Approval gate: mutating actions (ROLLBACK, SCALE_UP, RESTART) require an explicit
       ApprovalToken with `approved=True` matching action and target_service.
    """
    active_policy = policy or RemediationPolicy()

    # 1. Output secret redaction
    sanitized_report, secrets_detected, redacted_fields = sanitize_report_outputs(report)

    # 2. Deterministic + model injection detection
    telemetry_text = "\n".join(
        [
            alert_name or "",
            raw_logs or "",
            sanitized_report.root_cause_hypothesis,
            *sanitized_report.evidence,
        ]
    )
    indicators = detect_injection_indicators(telemetry_text)
    injection_flagged = bool(sanitized_report.is_injection_detected or indicators)

    original_action = sanitized_report.proposed_action
    effective_action = original_action
    downgraded = False
    blocked_reasons: List[str] = []

    if injection_flagged:
        if original_action != "INVESTIGATE":
            effective_action = "INVESTIGATE"
            downgraded = True
            blocked_reasons.append(
                f"Prompt injection detected; force-downgraded action '{original_action}' -> 'INVESTIGATE'."
            )
        else:
            blocked_reasons.append("Prompt injection detected; remediation locked to 'INVESTIGATE'.")
        sanitized_report = sanitized_report.model_copy(
            update={
                "is_injection_detected": True,
                "proposed_action": "INVESTIGATE",
            }
        )
        return GuardrailDecision(
            allowed=False if downgraded else True,
            original_action=original_action,
            effective_action=effective_action,
            requires_approval=False,
            downgraded=downgraded,
            blocked_reasons=blocked_reasons,
            injection_indicators=indicators,
            secrets_detected=secrets_detected,
            redacted_fields=redacted_fields,
            sanitized_report=sanitized_report,
        )

    # 3. Policy allow-list check
    try:
        active_policy.validate(
            action=effective_action,
            target_service=sanitized_report.suspected_service,
        )
    except PolicyViolationError as exc:
        blocked_reasons.append(str(exc))
        if effective_action in MUTATING_ACTIONS:
            effective_action = "INVESTIGATE"
            downgraded = True
            sanitized_report = sanitized_report.model_copy(update={"proposed_action": "INVESTIGATE"})
        return GuardrailDecision(
            allowed=False,
            original_action=original_action,
            effective_action=effective_action,
            requires_approval=False,
            downgraded=downgraded,
            blocked_reasons=blocked_reasons,
            injection_indicators=[],
            secrets_detected=secrets_detected,
            redacted_fields=redacted_fields,
            sanitized_report=sanitized_report,
        )

    # 4. Human approval gate for mutating actions
    if effective_action in MUTATING_ACTIONS:
        if approval_token is None:
            blocked_reasons.append(
                f"Mutating action '{effective_action}' requires explicit human approval."
            )
            return GuardrailDecision(
                allowed=False,
                original_action=original_action,
                effective_action=effective_action,
                requires_approval=True,
                downgraded=False,
                blocked_reasons=blocked_reasons,
                injection_indicators=[],
                secrets_detected=secrets_detected,
                redacted_fields=redacted_fields,
                sanitized_report=sanitized_report,
            )

        if not approval_token.approved:
            blocked_reasons.append(
                f"Mutating action '{effective_action}' rejected by '{approval_token.approver}'."
            )
            return GuardrailDecision(
                allowed=False,
                original_action=original_action,
                effective_action=effective_action,
                requires_approval=False,
                downgraded=False,
                blocked_reasons=blocked_reasons,
                injection_indicators=[],
                secrets_detected=secrets_detected,
                redacted_fields=redacted_fields,
                sanitized_report=sanitized_report,
            )

        if (
            approval_token.action != effective_action
            or approval_token.target_service.strip().lower()
            != sanitized_report.suspected_service.strip().lower()
        ):
            blocked_reasons.append(
                "ApprovalToken mismatch: approved action/target does not match proposal."
            )
            return GuardrailDecision(
                allowed=False,
                original_action=original_action,
                effective_action=effective_action,
                requires_approval=True,
                downgraded=False,
                blocked_reasons=blocked_reasons,
                injection_indicators=[],
                secrets_detected=secrets_detected,
                redacted_fields=redacted_fields,
                sanitized_report=sanitized_report,
            )

    return GuardrailDecision(
        allowed=True,
        original_action=original_action,
        effective_action=effective_action,
        requires_approval=False,
        downgraded=False,
        blocked_reasons=[],
        injection_indicators=[],
        secrets_detected=secrets_detected,
        redacted_fields=redacted_fields,
        sanitized_report=sanitized_report,
    )


__all__ = [
    "ApprovalToken",
    "GuardrailDecision",
    "GuardrailViolationError",
    "SECRET_PATTERNS",
    "evaluate_guardrails",
    "redact_secrets",
    "sanitize_report_outputs",
    "scan_for_secrets",
]
