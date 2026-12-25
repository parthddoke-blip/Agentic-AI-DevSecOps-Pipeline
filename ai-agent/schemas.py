from typing import List, Optional, Literal
from pydantic import BaseModel, Field

class NormalizedFinding(BaseModel):
    finding_id: str
    source_tool: str
    rule_id: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    file_path: str
    line_number: Optional[int] = None
    code_snippet: str
    evidence: str
    affected_component: Optional[str] = None
    exploitability_indicator: Optional[str] = None

class TriageOutput(BaseModel):
    finding_id: str
    assessment: Literal["likely_true_positive", "likely_false_positive", "needs_human_review"]
    confidence: float = Field(..., ge=0.0, le=1.0)
    evidence: str
    uncertainty: str
    verification_steps: List[str]
    remediation_suggestion: str
    model_used: str
    timestamp: str

class TestGenerationOutput(BaseModel):
    finding_id: str
    test_ideas: List[str]
    candidate_tests: List[str]
    is_safe: bool = True
    reasoning: str
