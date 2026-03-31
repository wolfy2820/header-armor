"""
Header Armor — HTTP Security Headers Analyzer & Generator

Production-grade FastAPI service that scans any website's security headers,
grades them A+ to F, and generates correct header configurations for
your stack.
"""

from __future__ import annotations

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from analyzer import analyze_url, build_csp
from generator import generate_config
from models import (
    AnalyzeRequest,
    AnalyzeResponse,
    CSPBuildRequest,
    CSPBuildResponse,
    GenerateRequest,
    GenerateResponse,
    HealthResponse,
)

app = FastAPI(
    title="Header Armor",
    description=(
        "HTTP Security Headers Analyzer & Generator. "
        "Scan any website's headers, get a security grade, "
        "and generate production-ready configurations for your stack."
    ),
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Health ─────────────────────────────────────────────────────────────────────


@app.get("/v1/health", response_model=HealthResponse, tags=["Health"])
async def health():
    """Service health check."""
    return HealthResponse()


# ── Analyze ────────────────────────────────────────────────────────────────────


@app.post("/v1/analyze", response_model=AnalyzeResponse, tags=["Analysis"])
async def analyze(req: AnalyzeRequest):
    """
    Analyze a URL's HTTP security headers.

    Returns per-header grades (A+ to F), an overall security score,
    information leakage findings, cookie analysis, and actionable
    fix recommendations.
    """
    try:
        result = await analyze_url(
            url=str(req.url),
            follow_redirects=req.follow_redirects,
            timeout=req.timeout,
        )
        return result
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Failed to fetch target URL: {exc}",
        )


# ── Generate ───────────────────────────────────────────────────────────────────


@app.post("/v1/generate", response_model=GenerateResponse, tags=["Generator"])
async def generate(req: GenerateRequest):
    """
    Generate security header configurations for your platform.

    Supports: Nginx, Apache, Cloudflare Workers, Express.js, Next.js,
    Django, Flask, Caddy, HAProxy, AWS CloudFront, Vercel.
    """
    try:
        return generate_config(req)
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Config generation failed: {exc}",
        )


# ── CSP Builder ────────────────────────────────────────────────────────────────


@app.post("/v1/csp/build", response_model=CSPBuildResponse, tags=["CSP Builder"])
async def csp_build(req: CSPBuildRequest):
    """
    Analyze a URL's page resources and generate a minimal viable
    Content-Security-Policy.

    Discovers inline scripts, external resources, fonts, iframes,
    and builds a CSP that allows them while restricting everything else.
    """
    try:
        result = await build_csp(
            url=str(req.url),
            strict=req.strict,
            report_uri=req.report_uri,
            report_only=req.report_only,
        )
        return result
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Failed to analyze URL for CSP: {exc}",
        )


# ── Error Handlers ─────────────────────────────────────────────────────────────


@app.exception_handler(422)
async def validation_error_handler(request, exc):
    return JSONResponse(
        status_code=422,
        content={
            "error": "Validation Error",
            "detail": str(exc),
            "hint": "Check your request body matches the expected schema.",
        },
    )
