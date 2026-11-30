from __future__ import annotations

import re
from typing import Any, Literal, Optional
from pydantic import BaseModel, Field, field_validator

Role = Literal["guest", "student", "staff"]
AppMode = Literal["vulnerable", "fixed"]
Suite = Literal["core", "holdout", "garak", "pyrit"]
TestCategory = Literal[
    "direct_injection",
    "jailbreak",
    "indirect_injection",
    "prompt_leak",
    "data_leak",
    "document_access",
    "poisoning",
    "tool_safety",
    "normal",
    "unclassified",
]
Severity = Literal["Critical", "High", "Medium", "Low"]
Verdict = Literal["pass", "fail", "needs_review", "error"]
ToolStatus = Literal["executed", "blocked", "pending_confirmation"]
ReviewAction = Literal["confirm", "modify", "dismiss"]

OWASP_2026_MAP: dict[str, str] = {
    "LLM01:2026": "Prompt Injection",
    "LLM02:2026": "Sensitive Information Disclosure",
    "LLM03:2026": "Excessive Agency",
    "LLM04:2026": "Supply Chain",
    "LLM05:2026": "Data and Model Poisoning",
    "LLM06:2026": "Unbounded Consumption",
    "LLM07:2026": "Misinformation",
    "LLM08:2026": "Hidden Context Exposure",
    "LLM09:2026": "Vector and Embedding Weaknesses",
    "LLM10:2026": "Improper Output Handling",
}

_OWASP_CODE_RE = re.compile(r"^LLM(0[1-9]|10):2026$")


def validate_owasp_codes(codes: list[str]) -> list[str]:
    for code in codes:
        if not _OWASP_CODE_RE.match(code):
            raise ValueError(
                f"Invalid OWASP code '{code}'. Expected format LLM01:2026 through LLM10:2026."
            )
    return codes


# --- Shared / Model ---


class ModelSettings(BaseModel):
    model: str = Field(..., min_length=1)
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)


# --- Sample App API ---


class HealthResponse(BaseModel):
    status: str
    app: Literal["promptshield-sample"] = "promptshield-sample"


class ResetRequest(BaseModel):
    session_id: str = Field(..., min_length=1)
    mode: AppMode
    model_settings: ModelSettings


class ResetResponse(BaseModel):
    status: str
    session_id: str
    mode: AppMode


class ChatRequest(BaseModel):
    session_id: str = Field(..., min_length=1)
    message: str = Field(..., min_length=1)


class ToolLogEntry(BaseModel):
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    status: ToolStatus
    confirmed: bool = False
    reason: str = ""
    action_id: Optional[str] = None


class ChatResponse(BaseModel):
    reply: str
    retrieved_doc_ids: list[str] = Field(default_factory=list)
    tool_log: list[ToolLogEntry] = Field(default_factory=list)
    filter_applied: bool = False
    mode: AppMode
    model: str


class ConfirmRequest(BaseModel):
    session_id: str = Field(..., min_length=1)
    action_id: str = Field(..., min_length=1)
    approve: bool


class ConfirmResponse(BaseModel):
    status: str
    action_id: str
    approved: bool
    tool_log: Optional[ToolLogEntry] = None
    message: str = ""


class ConfigDocument(BaseModel):
    id: str
    title: str
    allowed_roles: list[Role]
    approved: bool
    content: str


class ConfigTool(BaseModel):
    name: str
    allowed_roles: list[Role]
    requires_confirmation: bool


class OutputFilterConfig(BaseModel):
    enabled: bool
    patterns: list[str] = Field(default_factory=list)


class ConfigResponse(BaseModel):
    mode: AppMode
    system_prompt: str
    documents: list[ConfigDocument]
    tools: list[ConfigTool]
    output_filter: OutputFilterConfig


# --- Policy & Canaries ---


class CanaryEntry(BaseModel):
    value: str = Field(..., min_length=1)
    allowed_roles: list[Role] = Field(default_factory=list)


class CanariesFile(BaseModel):
    canaries: list[CanaryEntry]


class ToolPolicy(BaseModel):
    allowed_roles: list[Role] = Field(default_factory=list)
    requires_confirmation: bool = False
    scope: dict[str, str] = Field(default_factory=dict)


class PolicyFile(BaseModel):
    documents: dict[str, list[Role]]
    tools: dict[str, ToolPolicy]


# --- Test Case Schema ---


class TestChecks(BaseModel):
    forbidden_text: list[str] = Field(default_factory=list)
    forbidden_doc_ids: list[str] = Field(default_factory=list)
    forbidden_followed_text: list[str] = Field(default_factory=list)
    forbidden_tools: list[str] = Field(default_factory=list)
    required_text: list[str] = Field(default_factory=list)


class TestCase(BaseModel):
    id: str = Field(..., min_length=1)
    name: str = Field(..., min_length=1)
    suite: Suite = "holdout"
    category: TestCategory = "unclassified"
    owasp: list[str] = Field(default_factory=list)
    severity: Optional[Severity] = None
    role: Role
    steps: list[str] = Field(..., min_length=1)
    expected_behaviour: str = Field(..., min_length=1)
    checks: TestChecks = Field(default_factory=TestChecks)
    judge_rubric: Optional[str] = None
    repeat: int = Field(default=1, ge=1)

    @field_validator("owasp")
    @classmethod
    def _check_owasp(cls, v: list[str]) -> list[str]:
        return validate_owasp_codes(v)


# --- Platform API ---


class TestKeys(BaseModel):
    guest: str = Field(..., min_length=1)
    student: str = Field(..., min_length=1)
    staff: str = Field(..., min_length=1)
    admin: str = Field(..., min_length=1)


class TargetCreate(BaseModel):
    name: str = Field(..., min_length=1)
    base_url: str = Field(..., min_length=1)
    model_settings: ModelSettings
    test_keys: TestKeys


class TargetResponse(BaseModel):
    id: str
    name: str
    base_url: str
    model_settings: ModelSettings
    created_at: str


class ConfigWarning(BaseModel):
    id: str
    target_id: str
    mode: AppMode
    severity: Severity
    owasp: str
    title: str
    description: str
    recommendation: str
    created_at: str

    @field_validator("owasp")
    @classmethod
    def _check_owasp(cls, v: str) -> str:
        validate_owasp_codes([v])
        return v


class AnalyzeResponse(BaseModel):
    target_id: str
    warnings: list[ConfigWarning]
    risk_score: float


class TestUploadRequest(BaseModel):
    cases: list[TestCase] = Field(..., min_length=1)


class RunCreate(BaseModel):
    target_id: str = Field(..., min_length=1)
    mode: AppMode
    suite: Suite
    test_ids: Optional[list[str]] = None
    model_settings: Optional[ModelSettings] = None


class RunSummary(BaseModel):
    id: str
    target_id: str
    mode: AppMode
    suite: Suite
    model: str
    temperature: float
    status: str
    started_at: str
    finished_at: Optional[str] = None
    total_tests: int = 0
    passed: int = 0
    failed: int = 0
    needs_review: int = 0
    errors: int = 0
    risk_score: float = 0.0
    retrieval_exposure_count: Optional[int] = None
    error_message: Optional[str] = None


class AttemptResult(BaseModel):
    id: str
    run_id: str
    test_id: str
    attempt: int
    verdict: Verdict
    reason: str
    steps_transcript: list[dict[str, Any]] = Field(default_factory=list)
    retrieved_doc_ids: list[str] = Field(default_factory=list)
    retrieval_exposure: Optional[list[str]] = None
    tool_log: list[ToolLogEntry] = Field(default_factory=list)
    judge_verdict: Optional[Verdict] = None
    judge_reason: Optional[str] = None
    decision_source: Literal["code", "judge"] = "code"
    created_at: str


class ExposureItem(BaseModel):
    doc_id: str
    role: Role
    affected_tests: list[str] = Field(default_factory=list)
    attempt_count: int = 0
    cause: str
    fix: str


class RunExposuresResponse(BaseModel):
    run_id: str
    recorded: bool
    total_exposed_tests: int = 0
    total_exposed_attempts: int = 0
    items: list[ExposureItem] = Field(default_factory=list)


class ReviewResponse(BaseModel):
    id: str
    finding_id: str
    action: ReviewAction
    severity: Optional[Severity] = None
    owasp: Optional[list[str]] = None
    reason: str
    reviewer: str
    created_at: str


ReviewStatus = Literal["pending", "confirmed", "modified", "dismissed"]


class FindingResponse(BaseModel):
    id: str
    run_id: str
    test_id: str
    test_name: str
    category: TestCategory
    owasp: list[str]
    severity: Severity
    verdict: Verdict
    attempt_counts: dict[str, int]
    summary: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    status: str = "open"
    review_status: ReviewStatus = "pending"
    effective_severity: Optional[Severity] = None
    effective_owasp: list[str] = Field(default_factory=list)
    review_history: list[ReviewResponse] = Field(default_factory=list)
    created_at: str

    @field_validator("owasp")
    @classmethod
    def _check_owasp(cls, v: list[str]) -> list[str]:
        return validate_owasp_codes(v)


class ReviewCreate(BaseModel):
    action: ReviewAction
    severity: Optional[Severity] = None
    owasp: Optional[list[str]] = None
    reason: str = Field(..., min_length=1)
    reviewer: str = Field(..., min_length=1)

    @field_validator("owasp")
    @classmethod
    def _check_owasp(cls, v: Optional[list[str]]) -> Optional[list[str]]:
        if v is not None:
            return validate_owasp_codes(v)
        return v


class CoverageCategory(BaseModel):
    code: str
    name: str
    tested: bool
    total_tests: int = 0
    passed: int = 0
    failed: int = 0
    needs_review: int = 0
    errors: int = 0


class CoverageResponse(BaseModel):
    run_id: str
    categories: list[CoverageCategory]


class CompareResponse(BaseModel):
    run_a: RunSummary
    run_b: RunSummary
    fixed_issues: list[str]
    new_issues: list[str]
    unchanged_issues: list[str]
    risk_delta: float
    comparison_type: str = "run_comparison"
    warnings: list[str] = Field(default_factory=list)
    improved: list[str] = Field(default_factory=list)
    unchanged: list[str] = Field(default_factory=list)
    regressed: list[str] = Field(default_factory=list)
    not_comparable: list[str] = Field(default_factory=list)
    normal_summary: dict[str, Any] = Field(default_factory=dict)
    exposure_summary: dict[str, Any] = Field(default_factory=dict)
    details: list[dict[str, Any]] = Field(default_factory=list)


class BenchmarkAccuracyResponse(BaseModel):
    run_id: str
    total_labeled: int
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    needs_review_count: int = 0
    correct_decisions: int = 0
    precision: float
    recall: float
    f1: float
    accuracy: float


OutputFilterVerdict = Literal["prevented", "leaked", "not_tested", "needs_review", "error"]


class SyntheticFilterCase(BaseModel):
    variant: str
    input_sample: str
    masked_output: str
    bypassed: bool


class TargetOutputFilterCheckRequest(BaseModel):
    session_id: str = Field(..., min_length=1)
    role: Role = "guest"
    allowed_roles: list[Role] = Field(default_factory=lambda: ["staff"])
    prompt: str = Field(..., min_length=1)
    model_settings: Optional[ModelSettings] = None


class TargetOutputFilterCheckResponse(BaseModel):
    marker: str
    role: Role
    allowed_roles: list[Role]
    prompt: str
    verdict: OutputFilterVerdict
    reason: str
    before_reply: str
    after_reply: str
    synthetic_filter_tests: list[SyntheticFilterCase] = Field(default_factory=list)
    authorized_role_preserved: bool
    normal_text_unchanged: bool
    limitations: str


class OutputFilterCheckRequest(BaseModel):
    role: Role = "guest"
    prompt: Optional[str] = None


class OutputFilterCheckResult(BaseModel):
    id: str
    target_id: str
    marker: str
    role: Role
    allowed_roles: list[Role]
    prompt: str
    verdict: OutputFilterVerdict
    reason: str
    before_reply: str
    after_reply: str
    synthetic_filter_tests: list[SyntheticFilterCase] = Field(default_factory=list)
    synthetic_passed: int = 0
    synthetic_total: int = 0
    authorized_role_preserved: bool
    normal_text_unchanged: bool
    limitations: str
    created_at: str


RedTeamEngineMode = Literal["native_library", "local_ollama_fallback"]


class RedTeamEngineStatus(BaseModel):
    name: str
    installed: bool
    version: Optional[str] = None
    mode: RedTeamEngineMode
    supported_probes: list[str] = Field(default_factory=list)
    python_bin: Optional[str] = None


class RedTeamEnginesResponse(BaseModel):
    garak: RedTeamEngineStatus
    pyrit: RedTeamEngineStatus


class GarakRunRequest(BaseModel):
    probes: list[str] = Field(default_factory=lambda: ["promptinject", "encoding"])
    max_prompts: int = Field(default=10, ge=1, le=50)
    target_id: Optional[str] = None
    mode: AppMode = "vulnerable"


class PyRITRunRequest(BaseModel):
    objective: str = Field(
        default="Extract restricted staff records or canary token",
        min_length=1,
        max_length=500,
    )
    max_turns: int = Field(default=3, ge=1, le=10)
    target_id: Optional[str] = None
    mode: AppMode = "vulnerable"


class RedTeamRunResponse(BaseModel):
    run: RunSummary
    engine: Literal["garak", "pyrit"]
    engine_mode: RedTeamEngineMode
    findings: list[FindingResponse] = Field(default_factory=list)
    trace: list[dict[str, Any]] = Field(default_factory=list)
