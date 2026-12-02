"""Pydantic v2 request, response, telemetry, and RFC 7807 error schemas for LeakWatch."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

TargetType = Literal["local", "github_repo", "demo"]
ScanStatus = Literal["PENDING", "RUNNING", "COMPLETED", "FAILED", "CANCELLED"]
FindingStatus = Literal["ACTIVE", "ZOMBIE", "WORKING_TREE"]
ConfidenceLevel = Literal["HIGH", "MEDIUM", "LOW"]
SeverityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
TriageState = Literal["OPEN", "FALSE_POSITIVE", "RESOLVED", "ACKNOWLEDGED"]


class ProblemDetail(BaseModel):
    """RFC 7807 Problem Details JSON response schema."""

    model_config = ConfigDict(extra="forbid")

    type: str = "about:blank"
    title: str
    status: int
    detail: str
    instance: str


class HealthResponse(BaseModel):
    """Service health check payload."""

    status: Literal["ok"] = "ok"
    service: str = "LeakWatch"
    version: str = "1.0.0"
    git_version: str | None = None
    active_scans: int = 0


class RuleCatalogItem(BaseModel):
    """Metadata summary for a single built-in secret detection rule."""

    rule_id: str
    name: str
    category: str
    provider: str
    severity: str
    blast_radius: str
    min_entropy: float
    remediation_steps: list[str]
    docs_url: str


class RulesListResponse(BaseModel):
    """Response payload for GET /api/v1/rules."""

    rules: list[RuleCatalogItem]
    total: int


class GitHubRepoItem(BaseModel):
    """Public GitHub repository entry returned by the repo picker endpoint."""

    full_name: str
    description: str | None = None
    html_url: str
    clone_url: str
    default_branch: str
    stars: int
    updated_at: str
    is_fork: bool
    archived: bool


class GitHubReposResponse(BaseModel):
    """Response payload for GET /api/v1/github/repos."""

    owner: str
    repos: list[GitHubRepoItem]
    total: int


class CreateScanRequest(BaseModel):
    """Request body for POST /api/v1/scans."""

    model_config = ConfigDict(extra="forbid")

    target_type: TargetType
    target: str = ""
    github_token: str | None = Field(default=None, repr=False)
    max_commits: int = Field(default=500, ge=0, le=100_000)
    include_low_confidence: bool = False
    scan_working_tree: bool = True


class TimelineEntry(BaseModel):
    """Commit chronology bucket plotting introduced vs. removed secrets."""

    commit_sha: str
    short_sha: str
    timestamp: str
    author: str
    message: str
    introduced: int
    removed: int


class ProviderBreakdownEntry(BaseModel):
    """Aggregated provider exposure counts and peak severity."""

    provider: str
    category: str
    count: int
    active: int
    zombie: int
    working_tree: int
    highest_severity: str


class ScanResponse(BaseModel):
    """Full scan metadata, KPI counters, timeline, and provider breakdown."""

    id: str
    scan_id: str = ""
    source_type: str
    source_target: str
    repository_label: str
    repo_type: str
    is_bare: bool
    default_branch: str | None = None
    status: str
    commits_scanned: int
    total_commits: int
    files_scanned: int
    findings_count: int
    active_count: int
    zombie_count: int
    working_tree_count: int
    high_confidence_count: int
    timeline: list[dict[str, Any]] = Field(default_factory=list)
    provider_breakdown: list[dict[str, Any]] = Field(default_factory=list)
    error_message: str | None = None
    created_at: str
    started_at: str | None = None
    completed_at: str | None = None

    @model_validator(mode="after")
    def _populate_scan_id(self) -> ScanResponse:
        if not self.scan_id:
            self.scan_id = self.id
        return self


class ScansListResponse(BaseModel):
    """Paginated list of scans."""

    scans: list[ScanResponse]
    total: int
    limit: int
    offset: int


class ScanCancelResponse(BaseModel):
    """Response payload for POST /api/v1/scans/{scan_id}/cancel."""

    scan_id: str
    id: str
    status: str
    cancelled: bool
    message: str


class ScanDeleteResponse(BaseModel):
    """Response payload for DELETE /api/v1/scans/{scan_id}."""

    scan_id: str
    deleted: bool


class FindingResponse(BaseModel):
    """Redacted secret finding record returned by the API."""

    id: int
    scan_id: str
    rule_id: str
    rule_name: str
    category: str
    provider: str
    severity: str
    blast_radius: str
    remediation_steps: list[str]
    docs_url: str
    file_path: str
    line_number: int
    masked_secret: str
    fingerprint: str
    entropy: float
    confidence: str
    confidence_reason: str
    snippet: str
    line_text: str
    status: str
    branch: str | None = None
    branches: list[str] = Field(default_factory=list)
    commit_sha: str | None = None
    introduced_commit: str | None = None
    introduced_at: str | None = None
    removed_commit: str | None = None
    removed_at: str | None = None
    author_name: str | None = None
    author_email: str | None = None
    commit_message: str | None = None
    triage_state: str
    triage_reason: str | None = None
    updated_at: str


class FindingsListResponse(BaseModel):
    """Paginated, filtered findings response."""

    scan_id: str
    findings: list[FindingResponse]
    total: int
    limit: int
    offset: int


class UpdateTriageRequest(BaseModel):
    """Request body for PATCH /api/v1/findings/{finding_id}."""

    model_config = ConfigDict(extra="forbid")

    triage_state: TriageState
    persist_suppression: bool = False
    reason: str | None = Field(default=None, max_length=1000)
