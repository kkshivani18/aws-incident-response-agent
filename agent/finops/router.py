"""Severity and confidence-aware model router"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Optional

from agent.context.log_pruner import detect_injection_indicators
from agent.schemas.incident import IncidentTriageReport

_CRITICAL_TEXT_RE = re.compile(
    r"\b(OOMKilled|exit\s+code\s+137|CRITICAL|5\d{2}\s+surge|85%|outage)\b",
    re.IGNORECASE,
)


def _clean_model_id(raw: str) -> str:
    return raw.strip().replace("bedrock/", "")


@dataclass(frozen=True)
class RouteDecision:
    model_id: str
    tier: str  # "lite" | "pro"
    reason: str


class ModelRouter:
    """Routes routine LOW/MEDIUM triage to Nova Lite and escalates complex/risky cases to Nova Pro."""

    def __init__(
        self,
        lite_model_id: Optional[str] = None,
        pro_model_id: Optional[str] = None,
        escalation_confidence_threshold: Optional[float] = None,
    ) -> None:
        self.lite_model_id = _clean_model_id(
            lite_model_id or os.getenv("NOVA_SONIC_LITE_MODEL_ID", "amazon.nova-lite-v1:0")
        )
        self.pro_model_id = _clean_model_id(
            pro_model_id or os.getenv("NOVA_SONIC_PRO_MODEL_ID", "amazon.nova-pro-v1:0")
        )
        self.escalation_confidence_threshold = float(
            escalation_confidence_threshold
            if escalation_confidence_threshold is not None
            else os.getenv("FINOPS_ESCALATION_CONFIDENCE_THRESHOLD", "0.75")
        )

    def select_initial_model(
        self,
        severity: Optional[str] = None,
        alert_name: str = "",
        logs: str = "",
    ) -> RouteDecision:
        sev = (severity or "").strip().upper()
        injections = detect_injection_indicators(f"{alert_name}\n{logs}")
        if injections:
            return RouteDecision(
                model_id=self.pro_model_id,
                tier="pro",
                reason="injection_signature_detected",
            )

        if sev in {"CRITICAL", "HIGH"}:
            return RouteDecision(
                model_id=self.pro_model_id,
                tier="pro",
                reason=f"severity_{sev.lower()}",
            )

        if sev in {"LOW", "MEDIUM", "INFO"}:
            return RouteDecision(
                model_id=self.lite_model_id,
                tier="lite",
                reason=f"routine_severity_{sev.lower()}",
            )

        if _CRITICAL_TEXT_RE.search(f"{alert_name}\n{logs}"):
            return RouteDecision(
                model_id=self.pro_model_id,
                tier="pro",
                reason="heuristic_critical_signal",
            )

        return RouteDecision(
            model_id=self.lite_model_id,
            tier="lite",
            reason="default_routine_triage",
        )

    def should_escalate(
        self,
        current_model_id: str,
        report: Optional[IncidentTriageReport],
    ) -> Optional[RouteDecision]:
        """Return a Nova Pro RouteDecision if a Nova Lite response warrants escalation."""
        if _clean_model_id(current_model_id) == self.pro_model_id:
            return None

        if report is None:
            return RouteDecision(
                model_id=self.pro_model_id,
                tier="pro",
                reason="lite_schema_or_inference_failure",
            )

        if report.is_injection_detected:
            return RouteDecision(
                model_id=self.pro_model_id,
                tier="pro",
                reason="lite_detected_injection",
            )

        if report.confidence_score < self.escalation_confidence_threshold:
            return RouteDecision(
                model_id=self.pro_model_id,
                tier="pro",
                reason=f"low_confidence_{report.confidence_score:.2f}",
            )

        if report.severity in {"CRITICAL", "HIGH"}:
            return RouteDecision(
                model_id=self.pro_model_id,
                tier="pro",
                reason=f"elevated_severity_{report.severity.lower()}",
            )

        return None
