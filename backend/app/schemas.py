from typing import List, Optional, Literal
from pydantic import BaseModel, Field

Severity = Literal["critical", "high", "medium", "low", "info"]


class Finding(BaseModel):
    id: str
    title: str
    severity: Severity
    category: str
    detail: str
    fix: str
    evidence: Optional[str] = None
    phase: Optional[str] = None
    phase_key: Optional[str] = None
    owasp: Optional[str] = None
    url: Optional[str] = None
    parameter: Optional[str] = None
    risk: Optional[str] = None
    confidence: Optional[float] = None
    error: Optional[bool] = None


class ScanOptions(BaseModel):
    deep_port_scan: bool = False
    phases: List[str] = Field(default_factory=lambda: ["recon", "tls", "webconfig", "active", "deep", "takeover", "github"])
    github_user: Optional[str] = None
    auth_cookie: Optional[str] = None
    auth_header: Optional[str] = None


class ScanRequest(BaseModel):
    domain: str
    confirmed: bool = False
    github_user: Optional[str] = None
    options: Optional[ScanOptions] = None


class ScanSummary(BaseModel):
    id: int
    domain: str
    created_at: str
    status: str
    phase: Optional[str] = None
    finding_count: int
    critical: int
    high: int
    medium: int
    low: int


class ScanResult(BaseModel):
    id: Optional[int] = None
    domain: str
    created_at: str
    status: str = "done"
    phase: Optional[str] = None
    findings: List[Finding] = Field(default_factory=list)
    dns: dict = Field(default_factory=dict)
    subdomains: List[str] = Field(default_factory=list)
    tls: dict = Field(default_factory=dict)
    headers: dict = Field(default_factory=dict)
    ports: List[dict] = Field(default_factory=list)
    github: dict = Field(default_factory=dict)
    recon: dict = Field(default_factory=dict)
    webconfig: dict = Field(default_factory=dict)
    active: dict = Field(default_factory=dict)
    crawled: dict = Field(default_factory=dict)
    report: dict = Field(default_factory=dict)
    options: Optional[dict] = None
    duration_seconds: Optional[float] = None
    phase_timings: dict = Field(default_factory=dict)
    skipped_phases: list = Field(default_factory=list)


class ScanStatus(BaseModel):
    id: int
    domain: str
    status: str
    phase: Optional[str] = None
    created_at: str
