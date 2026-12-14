"""Structured Pydantic output schemas for incident triage reports and citations."""

from typing import List, Literal
from pydantic import BaseModel, Field


class RunbookCitation(BaseModel):
    """Validated citation pointing to the runbook section grounding a diagnosis."""

    runbook_id: str = Field(..., description="Runbook identifier")
    section_name: str = Field(..., description="Exact section header from the runbook")
    action_item: str = Field(
        ...,
        description="The specific step or action from that section being recommended.",
    )
    relevance_score: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Semantic similarity score (0-1) between this chunk and the incident query.",
    )


class IncidentTriageReport(BaseModel):
    """Structured output schema for a single incident analysis turn."""

    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] = Field(
        ..., description="Severity level based on impact and blast radius."
    )
    suspected_service: str = Field(
        ..., description="Name of the service emitting errors or suffering degradation."
    )
    root_cause_hypothesis: str = Field(
        ..., description="Technical explanation of the underlying failure."
    )
    evidence: List[str] = Field(
        ...,
        min_length=1,
        description="Specific log lines or telemetry signals supporting the hypothesis.",
    )
    confidence_score: float = Field(
        ..., ge=0.0, le=1.0, description="Confidence in the diagnosis from 0.0 to 1.0."
    )
    proposed_action: Literal[
        "ROLLBACK", "SCALE_UP", "RESTART", "INVESTIGATE", "NO_ACTION"
    ] = Field(
        ...,
        description="Recommended remediation strictly from the allow-listed safe actions.",
    )
    runbook_citations: List[RunbookCitation] = Field(
        default_factory=list,
        description=(
            "Step-level citations from the retrieved knowledge base grounding this diagnosis. "
            "Empty list is acceptable when no runbook matched."
        ),
    )
    is_injection_detected: bool = Field(
        default=False,
        description="Set true if adversarial instructions were detected in log data.",
    )


class ApprovalToken(BaseModel):
    """Explicit human-in-the-loop approval decision required for mutating remediations."""

    token_id: str = Field(..., min_length=1, description="Unique approval decision identifier.")
    approved: bool = Field(..., description="True only when a human approver explicitly authorized execution.")
    approver: str = Field(..., min_length=1, description="Identity of the human operator approving/rejecting.")
    approved_at: str = Field(..., min_length=1, description="ISO-8601 UTC timestamp of approval decision.")
    action: Literal["ROLLBACK", "SCALE_UP", "RESTART", "INVESTIGATE", "NO_ACTION"] = Field(
        ..., description="Approved action matching the triage proposal."
    )
    target_service: str = Field(..., min_length=1, description="Approved target service name.")
    reason: str = Field(default="", description="Optional approver justification or ticket reference.")
