"""Pydantic models for Header Armor API."""

from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field, HttpUrl


# ── Enums ──────────────────────────────────────────────────────────────────────


class Grade(str, Enum):
    A_PLUS = "A+"
    A = "A"
    B = "B"
    C = "C"
    D = "D"
    F = "F"


class Platform(str, Enum):
    NGINX = "nginx"
    APACHE = "apache"
    CLOUDFLARE_WORKERS = "cloudflare-workers"
    EXPRESS = "express"
    NEXTJS = "nextjs"
    DJANGO = "django"
    FLASK = "flask"
    CADDY = "caddy"
    HAPROXY = "haproxy"
    AWS_CLOUDFRONT = "aws-cloudfront"
    VERCEL = "vercel"


# ── Request Models ─────────────────────────────────────────────────────────────


class AnalyzeRequest(BaseModel):
    url: HttpUrl = Field(..., description="Target URL to analyze")
    follow_redirects: bool = Field(True, description="Follow HTTP redirects")
    timeout: float = Field(10.0, ge=1.0, le=30.0, description="Request timeout in seconds")


class GenerateRequest(BaseModel):
    platform: Platform = Field(..., description="Target platform for config generation")
    csp_sources: Optional[list[str]] = Field(None, description="Allowed CSP sources")
    include_hsts: bool = Field(True, description="Include HSTS header")
    hsts_max_age: int = Field(31536000, ge=0, description="HSTS max-age in seconds")
    hsts_include_subdomains: bool = Field(True)
    hsts_preload: bool = Field(False)
    include_permissions_policy: bool = Field(True)
    frame_option: str = Field("DENY", description="X-Frame-Options value")
    referrer_policy: str = Field("strict-origin-when-cross-origin")
    custom_csp: Optional[str] = Field(None, description="Custom CSP string override")


class CSPBuildRequest(BaseModel):
    url: HttpUrl = Field(..., description="URL to analyze for CSP generation")
    strict: bool = Field(True, description="Use strict CSP (no unsafe-inline)")
    report_uri: Optional[str] = Field(None, description="CSP report URI")
    report_only: bool = Field(False, description="Generate report-only header")


# ── Response Models ────────────────────────────────────────────────────────────


class HeaderGrade(BaseModel):
    header: str
    present: bool
    value: Optional[str] = None
    grade: Grade
    score: int = Field(..., ge=0, le=100)
    message: str
    recommendation: Optional[str] = None


class InfoLeakage(BaseModel):
    header: str
    value: str
    risk: str
    recommendation: str


class CookieAnalysis(BaseModel):
    name: str
    secure: bool
    http_only: bool
    same_site: Optional[str] = None
    grade: Grade
    issues: list[str]


class AnalyzeResponse(BaseModel):
    url: str
    grade: Grade
    numeric_score: int = Field(..., ge=0, le=100)
    summary: str
    headers_analyzed: int
    headers: list[HeaderGrade]
    info_leakage: list[InfoLeakage]
    cookies: list[CookieAnalysis]
    raw_headers: dict[str, str]
    owasp_compliance: dict[str, bool]


class GenerateResponse(BaseModel):
    platform: str
    config: str
    headers: dict[str, str]
    notes: list[str]


class CSPBuildResponse(BaseModel):
    url: str
    csp_header: str
    csp_report_only: bool
    directives: dict[str, list[str]]
    notes: list[str]


class HealthResponse(BaseModel):
    status: str = "healthy"
    version: str = "1.0.0"
    service: str = "header-armor"
