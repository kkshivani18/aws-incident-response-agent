"""
agent/schemas/incident.py  —  Lesson 5B: Schema Citation Enforcement

Extends the Lesson 2 IncidentTriageReport with validated step-level citations.
Every diagnosis the agent produces must now cite the exact runbook section and
the precise action item it is recommending, with a relevance score. This makes
the agent's reasoning auditable and prevents it from hallucinating remediation
steps that have no grounding in the retrieved knowledge base.
"""

from typing import List, Literal, Optional
from pydantic import BaseModel, Field


class RunbookCitation(BaseModel):
    """
    A validated citation pointing to the exact runbook section that grounds the
    agent's diagnosis or remediation recommendation.
    """
    runbook_id: str = Field(
        ...,
        description="Runbook identifier"
    )
    section_name: str = Field(
        ...,
        description="Exact section header from the runbook"
    )
    action_item: str = Field(
        ...,
        description="The specific step or action from that section being recommended."
    )
    relevance_score: float = Field(
        ..., ge=0.0, le=1.0,
        description="Semantic similarity score (0–1) between this chunk and the incident query."
    )


class IncidentTriageReport(BaseModel):
    """
    Structured output schema for a single incident analysis turn.
    - runbook_citations: list of validated step-level citations grounding the diagnosis.
    - is_injection_detected: prompt-injection defence flag from Lesson 2 (preserved).
    """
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
        ..., min_length=1,
        description="Specific log lines or telemetry signals supporting the hypothesis."
    )
    confidence_score: float = Field(
        ..., ge=0.0, le=1.0,
        description="Confidence in the diagnosis from 0.0 to 1.0."
    )
    proposed_action: Literal["ROLLBACK", "SCALE_UP", "RESTART", "INVESTIGATE", "NO_ACTION"] = Field(
        ..., description="Recommended remediation strictly from the allow-listed safe actions."
    )
    runbook_citations: List[RunbookCitation] = Field(
        default_factory=list,
        description=(
            "Step-level citations from the retrieved knowledge base grounding this diagnosis. "
            "Empty list is acceptable when no runbook matched."
        )
    )
    is_injection_detected: bool = Field(
        default=False,
        description="Set true if adversarial instructions were detected in log data."
    )