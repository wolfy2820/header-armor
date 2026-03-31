"""
Core security header analysis engine for Header Armor.

Fetches, parses, and grades every relevant HTTP security header against
OWASP recommendations.  Produces per-header grades (A-F), an overall
numeric score, information-leakage findings, cookie analysis, and
actionable fix recommendations.
"""

from __future__ import annotations

import re
from typing import Optional
from urllib.parse import urlparse

import httpx
from bs4 import BeautifulSoup

from models import (
    AnalyzeResponse,
    CookieAnalysis,
    CSPBuildResponse,
    Grade,
    HeaderGrade,
    InfoLeakage,
)

# ── Constants ──────────────────────────────────────────────────────────────────

OWASP_RECOMMENDED = {
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
    "Cross-Origin-Embedder-Policy",
}

INFO_LEAK_HEADERS = {
    "Server": "Web server software and version exposed",
    "X-Powered-By": "Backend framework/language exposed",
    "X-AspNet-Version": "ASP.NET version exposed",
    "X-AspNetMvc-Version": "ASP.NET MVC version exposed",
    "X-Generator": "Site generator software exposed",
    "X-Drupal-Cache": "Drupal CMS detected",
    "X-Drupal-Dynamic-Cache": "Drupal CMS detected",
    "X-Varnish": "Varnish cache layer detected",
    "Via": "Proxy/gateway chain exposed",
    "X-Backend-Server": "Internal backend hostname exposed",
    "X-Debug-Token": "Debug token exposed — likely a staging/dev environment",
    "X-Debug-Token-Link": "Debug profiler link exposed",
}

REFERRER_POLICIES_RANKED: dict[str, tuple[Grade, int, str]] = {
    "no-referrer": (
        Grade.A_PLUS,
        100,
        "Maximum privacy — no referrer sent.",
    ),
    "strict-origin-when-cross-origin": (
        Grade.A,
        90,
        "Good default. Origin sent cross-origin, full URL same-origin.",
    ),
    "same-origin": (
        Grade.A,
        90,
        "Referrer sent only to same origin.",
    ),
    "strict-origin": (
        Grade.A,
        85,
        "Origin only, stripped on downgrade.",
    ),
    "origin-when-cross-origin": (
        Grade.B,
        75,
        "Full URL leaks to same-origin pages.",
    ),
    "origin": (
        Grade.B,
        70,
        "Origin always sent, but no path leakage.",
    ),
    "no-referrer-when-downgrade": (
        Grade.C,
        55,
        "Referrer sent on HTTPS→HTTPS, including full URL.",
    ),
    "unsafe-url": (
        Grade.F,
        10,
        "Full URL always sent — leaks paths, query params, fragments.",
    ),
    "": (
        Grade.D,
        40,
        "Empty policy falls back to browser default (usually no-referrer-when-downgrade).",
    ),
}

# ── Utility Helpers ────────────────────────────────────────────────────────────


def _hdr(headers: dict[str, str], name: str) -> Optional[str]:
    """Case-insensitive header lookup."""
    lower_map = {k.lower(): v for k, v in headers.items()}
    return lower_map.get(name.lower())


def _score_to_grade(score: int) -> Grade:
    if score >= 95:
        return Grade.A_PLUS
    if score >= 80:
        return Grade.A
    if score >= 65:
        return Grade.B
    if score >= 50:
        return Grade.C
    if score >= 30:
        return Grade.D
    return Grade.F


# ── Individual Header Graders ──────────────────────────────────────────────────


def _grade_hsts(headers: dict[str, str]) -> HeaderGrade:
    val = _hdr(headers, "Strict-Transport-Security")
    if val is None:
        return HeaderGrade(
            header="Strict-Transport-Security",
            present=False,
            grade=Grade.F,
            score=0,
            message="HSTS header missing. Site vulnerable to protocol downgrade attacks.",
            recommendation=(
                "Add: Strict-Transport-Security: max-age=31536000; "
                "includeSubDomains; preload"
            ),
        )

    score = 40  # present but we check quality
    messages: list[str] = []
    issues: list[str] = []

    # max-age
    ma_match = re.search(r"max-age=(\d+)", val, re.IGNORECASE)
    if ma_match:
        max_age = int(ma_match.group(1))
        if max_age >= 31536000:
            score += 25
            messages.append(f"max-age={max_age} (≥1 year).")
        elif max_age >= 15768000:
            score += 15
            messages.append(f"max-age={max_age} (≥6 months, ideally ≥1 year).")
            issues.append("Increase max-age to at least 31536000 (1 year).")
        else:
            score += 5
            messages.append(f"max-age={max_age} is too short.")
            issues.append("Increase max-age to at least 31536000.")
    else:
        issues.append("max-age directive missing.")

    # includeSubDomains
    if "includesubdomains" in val.lower():
        score += 20
        messages.append("includeSubDomains present.")
    else:
        issues.append("Add includeSubDomains to protect all subdomains.")

    # preload
    if "preload" in val.lower():
        score += 15
        messages.append("preload present.")
    else:
        issues.append("Add preload and submit to hstspreload.org.")

    grade = _score_to_grade(score)
    recommendation = " ".join(issues) if issues else None

    return HeaderGrade(
        header="Strict-Transport-Security",
        present=True,
        value=val,
        grade=grade,
        score=score,
        message=" ".join(messages),
        recommendation=recommendation,
    )


def _grade_csp(headers: dict[str, str]) -> HeaderGrade:
    val = _hdr(headers, "Content-Security-Policy")
    if val is None:
        return HeaderGrade(
            header="Content-Security-Policy",
            present=False,
            grade=Grade.F,
            score=0,
            message="CSP header missing. No protection against XSS or data injection.",
            recommendation=(
                "Add a Content-Security-Policy header. Start with: "
                "default-src 'self'; script-src 'self'; style-src 'self'; "
                "img-src 'self'; font-src 'self'; connect-src 'self'; "
                "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
            ),
        )

    score = 30
    issues: list[str] = []
    messages: list[str] = ["CSP header present."]
    directives = _parse_csp_directives(val)

    # default-src
    if "default-src" in directives:
        score += 10
        messages.append("default-src defined.")
    else:
        issues.append("Add default-src as a fallback for undefined directives.")

    # unsafe-inline
    all_values = " ".join(v for vs in directives.values() for v in vs)
    if "'unsafe-inline'" in all_values:
        score -= 15
        issues.append("Remove 'unsafe-inline' — use nonces or hashes instead.")
    else:
        score += 15

    # unsafe-eval
    if "'unsafe-eval'" in all_values:
        score -= 15
        issues.append("Remove 'unsafe-eval' — refactor JS to avoid eval().")
    else:
        score += 10

    # wildcard sources
    wildcard_directives = [
        d for d, vals in directives.items() if "*" in vals or "data:" in vals
    ]
    if wildcard_directives:
        score -= 10
        issues.append(
            f"Wildcard or data: sources in: {', '.join(wildcard_directives)}. "
            "Restrict to specific origins."
        )
    else:
        score += 10

    # frame-ancestors
    if "frame-ancestors" in directives:
        score += 10
        messages.append("frame-ancestors defined (replaces X-Frame-Options).")
    else:
        issues.append("Add frame-ancestors 'none' or 'self'.")

    # base-uri
    if "base-uri" in directives:
        score += 5
    else:
        issues.append("Add base-uri 'self' to prevent base tag hijacking.")

    # form-action
    if "form-action" in directives:
        score += 5
    else:
        issues.append("Add form-action 'self' to restrict form submissions.")

    score = max(0, min(100, score))
    grade = _score_to_grade(score)
    recommendation = " ".join(issues) if issues else None

    return HeaderGrade(
        header="Content-Security-Policy",
        present=True,
        value=val,
        grade=grade,
        score=score,
        message=" ".join(messages),
        recommendation=recommendation,
    )


def _parse_csp_directives(csp: str) -> dict[str, list[str]]:
    """Split a CSP string into {directive: [values]}."""
    result: dict[str, list[str]] = {}
    for part in csp.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        directive = tokens[0].lower()
        result[directive] = tokens[1:]
    return result


def _grade_x_frame_options(headers: dict[str, str]) -> HeaderGrade:
    val = _hdr(headers, "X-Frame-Options")
    if val is None:
        return HeaderGrade(
            header="X-Frame-Options",
            present=False,
            grade=Grade.D,
            score=30,
            message="X-Frame-Options missing. Use CSP frame-ancestors instead if possible.",
            recommendation="Add X-Frame-Options: DENY or SAMEORIGIN.",
        )

    upper = val.strip().upper()
    if upper == "DENY":
        return HeaderGrade(
            header="X-Frame-Options",
            present=True,
            value=val,
            grade=Grade.A_PLUS,
            score=100,
            message="DENY — page cannot be framed anywhere.",
        )
    if upper == "SAMEORIGIN":
        return HeaderGrade(
            header="X-Frame-Options",
            present=True,
            value=val,
            grade=Grade.A,
            score=85,
            message="SAMEORIGIN — page can be framed only by same origin.",
        )
    if upper.startswith("ALLOW-FROM"):
        return HeaderGrade(
            header="X-Frame-Options",
            present=True,
            value=val,
            grade=Grade.C,
            score=50,
            message="ALLOW-FROM is deprecated and ignored by modern browsers.",
            recommendation="Switch to CSP frame-ancestors with specific origins.",
        )

    return HeaderGrade(
        header="X-Frame-Options",
        present=True,
        value=val,
        grade=Grade.F,
        score=10,
        message=f"Invalid value: {val}",
        recommendation="Set to DENY or SAMEORIGIN.",
    )


def _grade_xcto(headers: dict[str, str]) -> HeaderGrade:
    val = _hdr(headers, "X-Content-Type-Options")
    if val is None:
        return HeaderGrade(
            header="X-Content-Type-Options",
            present=False,
            grade=Grade.F,
            score=0,
            message="Missing. Browsers may MIME-sniff responses and execute unexpected content.",
            recommendation="Add: X-Content-Type-Options: nosniff",
        )
    if val.strip().lower() == "nosniff":
        return HeaderGrade(
            header="X-Content-Type-Options",
            present=True,
            value=val,
            grade=Grade.A_PLUS,
            score=100,
            message="nosniff — MIME type sniffing disabled.",
        )
    return HeaderGrade(
        header="X-Content-Type-Options",
        present=True,
        value=val,
        grade=Grade.F,
        score=10,
        message=f"Invalid value: {val}. Only 'nosniff' is valid.",
        recommendation="Set value to 'nosniff'.",
    )


def _grade_referrer_policy(headers: dict[str, str]) -> HeaderGrade:
    val = _hdr(headers, "Referrer-Policy")
    if val is None:
        return HeaderGrade(
            header="Referrer-Policy",
            present=False,
            grade=Grade.D,
            score=35,
            message="Missing. Browser default (no-referrer-when-downgrade) leaks full URLs.",
            recommendation=(
                "Add: Referrer-Policy: strict-origin-when-cross-origin "
                "(or no-referrer for maximum privacy)."
            ),
        )

    policy = val.strip().lower()
    # May contain multiple comma-separated values; browser uses last supported
    policies = [p.strip() for p in policy.split(",")]
    effective = policies[-1] if policies else ""

    if effective in REFERRER_POLICIES_RANKED:
        grade, score, msg = REFERRER_POLICIES_RANKED[effective]
        rec = None
        if grade not in (Grade.A_PLUS, Grade.A):
            rec = "Consider strict-origin-when-cross-origin or no-referrer."
        return HeaderGrade(
            header="Referrer-Policy",
            present=True,
            value=val,
            grade=grade,
            score=score,
            message=msg,
            recommendation=rec,
        )

    return HeaderGrade(
        header="Referrer-Policy",
        present=True,
        value=val,
        grade=Grade.F,
        score=10,
        message=f"Unrecognized policy: {val}",
        recommendation="Use a standard value like strict-origin-when-cross-origin.",
    )


def _grade_permissions_policy(headers: dict[str, str]) -> HeaderGrade:
    val = _hdr(headers, "Permissions-Policy")
    if val is None:
        return HeaderGrade(
            header="Permissions-Policy",
            present=False,
            grade=Grade.D,
            score=30,
            message="Missing. Browser features (camera, microphone, geolocation) unrestricted.",
            recommendation=(
                "Add: Permissions-Policy: camera=(), microphone=(), "
                "geolocation=(), payment=(), usb=(), interest-cohort=()"
            ),
        )

    score = 40
    issues: list[str] = []
    messages: list[str] = ["Permissions-Policy present."]

    critical_features = ["camera", "microphone", "geolocation"]
    val_lower = val.lower()

    for feat in critical_features:
        if feat in val_lower:
            # Check if restricted (empty allowlist)
            pattern = rf"{feat}=\(\)"
            if re.search(pattern, val_lower):
                score += 15
                messages.append(f"{feat} restricted.")
            else:
                score += 5
                issues.append(f"Restrict {feat} further: {feat}=()")
        else:
            issues.append(f"Add {feat}=() to deny access.")

    # payment, usb
    for feat in ["payment", "usb"]:
        if f"{feat}=()" in val_lower:
            score += 5

    score = min(100, score)
    grade = _score_to_grade(score)
    recommendation = " ".join(issues) if issues else None

    return HeaderGrade(
        header="Permissions-Policy",
        present=True,
        value=val,
        grade=grade,
        score=score,
        message=" ".join(messages),
        recommendation=recommendation,
    )


def _grade_coop(headers: dict[str, str]) -> HeaderGrade:
    val = _hdr(headers, "Cross-Origin-Opener-Policy")
    if val is None:
        return HeaderGrade(
            header="Cross-Origin-Opener-Policy",
            present=False,
            grade=Grade.D,
            score=30,
            message="Missing. Page may share browsing context with cross-origin popups.",
            recommendation="Add: Cross-Origin-Opener-Policy: same-origin",
        )

    v = val.strip().lower()
    if v == "same-origin":
        return HeaderGrade(
            header="Cross-Origin-Opener-Policy",
            present=True,
            value=val,
            grade=Grade.A_PLUS,
            score=100,
            message="same-origin — window isolated from cross-origin openers.",
        )
    if v == "same-origin-allow-popups":
        return HeaderGrade(
            header="Cross-Origin-Opener-Policy",
            present=True,
            value=val,
            grade=Grade.B,
            score=70,
            message="same-origin-allow-popups — allows interaction with opened windows.",
            recommendation="Use same-origin for stricter isolation unless popups are required.",
        )
    if v == "unsafe-none":
        return HeaderGrade(
            header="Cross-Origin-Opener-Policy",
            present=True,
            value=val,
            grade=Grade.D,
            score=35,
            message="unsafe-none — no isolation. Equivalent to not setting the header.",
            recommendation="Set to same-origin.",
        )

    return HeaderGrade(
        header="Cross-Origin-Opener-Policy",
        present=True,
        value=val,
        grade=Grade.C,
        score=50,
        message=f"Non-standard value: {val}",
        recommendation="Use same-origin or same-origin-allow-popups.",
    )


def _grade_corp(headers: dict[str, str]) -> HeaderGrade:
    val = _hdr(headers, "Cross-Origin-Resource-Policy")
    if val is None:
        return HeaderGrade(
            header="Cross-Origin-Resource-Policy",
            present=False,
            grade=Grade.D,
            score=30,
            message="Missing. Resources can be loaded by any origin.",
            recommendation="Add: Cross-Origin-Resource-Policy: same-origin",
        )

    v = val.strip().lower()
    if v == "same-origin":
        return HeaderGrade(
            header="Cross-Origin-Resource-Policy",
            present=True, value=val,
            grade=Grade.A_PLUS, score=100,
            message="same-origin — resources only loadable by same origin.",
        )
    if v == "same-site":
        return HeaderGrade(
            header="Cross-Origin-Resource-Policy",
            present=True, value=val,
            grade=Grade.A, score=85,
            message="same-site — resources loadable by same site.",
        )
    if v == "cross-origin":
        return HeaderGrade(
            header="Cross-Origin-Resource-Policy",
            present=True, value=val,
            grade=Grade.C, score=50,
            message="cross-origin — resources loadable by any origin (least restrictive).",
            recommendation="Use same-origin or same-site unless cross-origin loading is required.",
        )

    return HeaderGrade(
        header="Cross-Origin-Resource-Policy",
        present=True, value=val,
        grade=Grade.D, score=35,
        message=f"Non-standard value: {val}",
        recommendation="Use same-origin, same-site, or cross-origin.",
    )


def _grade_coep(headers: dict[str, str]) -> HeaderGrade:
    val = _hdr(headers, "Cross-Origin-Embedder-Policy")
    if val is None:
        return HeaderGrade(
            header="Cross-Origin-Embedder-Policy",
            present=False,
            grade=Grade.D,
            score=30,
            message="Missing. Page cannot use SharedArrayBuffer or high-resolution timers.",
            recommendation="Add: Cross-Origin-Embedder-Policy: require-corp",
        )

    v = val.strip().lower()
    if v == "require-corp":
        return HeaderGrade(
            header="Cross-Origin-Embedder-Policy",
            present=True, value=val,
            grade=Grade.A_PLUS, score=100,
            message="require-corp — all loaded resources must grant permission via CORP/CORS.",
        )
    if v == "credentialless":
        return HeaderGrade(
            header="Cross-Origin-Embedder-Policy",
            present=True, value=val,
            grade=Grade.A, score=85,
            message="credentialless — cross-origin requests sent without credentials.",
        )
    if v == "unsafe-none":
        return HeaderGrade(
            header="Cross-Origin-Embedder-Policy",
            present=True, value=val,
            grade=Grade.D, score=35,
            message="unsafe-none — equivalent to not setting the header.",
            recommendation="Set to require-corp.",
        )

    return HeaderGrade(
        header="Cross-Origin-Embedder-Policy",
        present=True, value=val,
        grade=Grade.C, score=50,
        message=f"Non-standard value: {val}",
        recommendation="Use require-corp or credentialless.",
    )


def _grade_xxss(headers: dict[str, str]) -> HeaderGrade:
    val = _hdr(headers, "X-XSS-Protection")
    if val is None:
        return HeaderGrade(
            header="X-XSS-Protection",
            present=False,
            grade=Grade.B,
            score=70,
            message=(
                "Not set. This header is deprecated — modern browsers removed their "
                "XSS auditor. Use CSP instead."
            ),
            recommendation=(
                "Optionally set X-XSS-Protection: 0 to explicitly disable the "
                "legacy XSS auditor. Rely on CSP for XSS protection."
            ),
        )

    v = val.strip()
    if v == "0":
        return HeaderGrade(
            header="X-XSS-Protection",
            present=True, value=val,
            grade=Grade.A, score=85,
            message="Explicitly disabled. Correct for modern browsers with CSP.",
        )
    if v.startswith("1"):
        return HeaderGrade(
            header="X-XSS-Protection",
            present=True, value=val,
            grade=Grade.C, score=50,
            message=(
                "Legacy XSS auditor enabled. Can introduce vulnerabilities "
                "in some browsers."
            ),
            recommendation="Set to 0 and use Content-Security-Policy instead.",
        )

    return HeaderGrade(
        header="X-XSS-Protection",
        present=True, value=val,
        grade=Grade.D, score=40,
        message=f"Non-standard value: {val}",
        recommendation="Set to 0 and rely on CSP.",
    )


def _grade_cache_control(headers: dict[str, str]) -> HeaderGrade:
    val = _hdr(headers, "Cache-Control")
    if val is None:
        return HeaderGrade(
            header="Cache-Control",
            present=False,
            grade=Grade.D,
            score=35,
            message="Missing. Sensitive responses may be cached by intermediaries.",
            recommendation=(
                "Add: Cache-Control: no-store, no-cache, must-revalidate, private "
                "for pages with sensitive data."
            ),
        )

    score = 40
    issues: list[str] = []
    messages: list[str] = ["Cache-Control present."]
    v = val.lower()

    if "no-store" in v:
        score += 25
        messages.append("no-store set.")
    else:
        issues.append("Add no-store for pages with sensitive data.")

    if "private" in v:
        score += 15
        messages.append("private set.")
    elif "public" in v:
        issues.append("'public' allows shared caches to store the response.")

    if "no-cache" in v:
        score += 10
        messages.append("no-cache set.")

    if "must-revalidate" in v:
        score += 10

    score = min(100, score)
    grade = _score_to_grade(score)
    recommendation = " ".join(issues) if issues else None

    return HeaderGrade(
        header="Cache-Control",
        present=True,
        value=val,
        grade=grade,
        score=score,
        message=" ".join(messages),
        recommendation=recommendation,
    )


# ── Cookie Analysis ────────────────────────────────────────────────────────────


def _analyze_cookies(response: httpx.Response) -> list[CookieAnalysis]:
    results: list[CookieAnalysis] = []
    raw_cookies = response.headers.get_list("set-cookie") if hasattr(
        response.headers, "get_list"
    ) else []

    # Fallback: httpx stores multi-value headers
    if not raw_cookies:
        raw_cookies = [
            v for k, v in response.headers.multi_items()
            if k.lower() == "set-cookie"
        ]

    for raw in raw_cookies:
        parts = raw.split(";")
        if not parts:
            continue

        name_val = parts[0].strip()
        name = name_val.split("=", 1)[0].strip()
        flags_lower = raw.lower()

        secure = "secure" in flags_lower
        http_only = "httponly" in flags_lower

        same_site = None
        ss_match = re.search(r"samesite=(strict|lax|none)", flags_lower)
        if ss_match:
            same_site = ss_match.group(1).capitalize()

        issues: list[str] = []
        if not secure:
            issues.append("Missing Secure flag — cookie sent over HTTP.")
        if not http_only:
            issues.append("Missing HttpOnly flag — accessible via JavaScript.")
        if same_site is None:
            issues.append("Missing SameSite attribute — defaults vary by browser.")
        elif same_site == "None" and not secure:
            issues.append("SameSite=None requires the Secure flag.")

        score = 100
        if not secure:
            score -= 30
        if not http_only:
            score -= 25
        if same_site is None:
            score -= 20
        elif same_site == "None":
            score -= 15

        results.append(
            CookieAnalysis(
                name=name,
                secure=secure,
                http_only=http_only,
                same_site=same_site,
                grade=_score_to_grade(max(0, score)),
                issues=issues,
            )
        )

    return results


# ── Information Leakage ────────────────────────────────────────────────────────


def _detect_info_leakage(headers: dict[str, str]) -> list[InfoLeakage]:
    findings: list[InfoLeakage] = []
    for hdr, risk in INFO_LEAK_HEADERS.items():
        val = _hdr(headers, hdr)
        if val is not None:
            findings.append(
                InfoLeakage(
                    header=hdr,
                    value=val,
                    risk=risk,
                    recommendation=f"Remove or suppress the {hdr} header in production.",
                )
            )
    return findings


# ── Overall Scoring ────────────────────────────────────────────────────────────

# Weight multipliers for each header's contribution to overall score
HEADER_WEIGHTS: dict[str, float] = {
    "Strict-Transport-Security": 1.5,
    "Content-Security-Policy": 2.0,
    "X-Content-Type-Options": 1.0,
    "X-Frame-Options": 0.8,
    "Referrer-Policy": 0.8,
    "Permissions-Policy": 0.9,
    "Cross-Origin-Opener-Policy": 0.7,
    "Cross-Origin-Resource-Policy": 0.6,
    "Cross-Origin-Embedder-Policy": 0.6,
    "X-XSS-Protection": 0.3,
    "Cache-Control": 0.8,
}


def _compute_overall(header_grades: list[HeaderGrade]) -> tuple[Grade, int, str]:
    """Weighted average → overall grade and summary."""
    total_weight = 0.0
    weighted_sum = 0.0

    for hg in header_grades:
        w = HEADER_WEIGHTS.get(hg.header, 0.5)
        weighted_sum += hg.score * w
        total_weight += w

    numeric = int(weighted_sum / total_weight) if total_weight else 0
    grade = _score_to_grade(numeric)

    failing = [hg.header for hg in header_grades if hg.grade in (Grade.D, Grade.F)]
    if not failing:
        summary = "Excellent security header configuration."
    elif len(failing) <= 2:
        summary = f"Good baseline with gaps: {', '.join(failing)}."
    elif len(failing) <= 5:
        summary = f"Multiple headers missing or misconfigured: {', '.join(failing)}."
    else:
        summary = "Significant security header deficiencies across the board."

    return grade, numeric, summary


# ── OWASP Compliance Check ─────────────────────────────────────────────────────


def _owasp_compliance(header_grades: list[HeaderGrade]) -> dict[str, bool]:
    graded = {hg.header: hg for hg in header_grades}
    compliance: dict[str, bool] = {}
    for required in OWASP_RECOMMENDED:
        hg = graded.get(required)
        if hg is None:
            compliance[required] = False
        else:
            compliance[required] = hg.present and hg.score >= 50
    return compliance


# ── Public API ─────────────────────────────────────────────────────────────────


async def analyze_url(
    url: str,
    follow_redirects: bool = True,
    timeout: float = 10.0,
) -> AnalyzeResponse:
    """Fetch *url*, analyse every security header, return full graded report."""
    async with httpx.AsyncClient(
        follow_redirects=follow_redirects,
        timeout=timeout,
        verify=False,  # allow self-signed for analysis
    ) as client:
        response = await client.get(url)

    raw_headers = dict(response.headers)

    header_grades: list[HeaderGrade] = [
        _grade_hsts(raw_headers),
        _grade_csp(raw_headers),
        _grade_x_frame_options(raw_headers),
        _grade_xcto(raw_headers),
        _grade_referrer_policy(raw_headers),
        _grade_permissions_policy(raw_headers),
        _grade_coop(raw_headers),
        _grade_corp(raw_headers),
        _grade_coep(raw_headers),
        _grade_xxss(raw_headers),
        _grade_cache_control(raw_headers),
    ]

    cookies = _analyze_cookies(response)
    info_leakage = _detect_info_leakage(raw_headers)
    overall_grade, numeric_score, summary = _compute_overall(header_grades)
    owasp = _owasp_compliance(header_grades)

    return AnalyzeResponse(
        url=str(url),
        grade=overall_grade,
        numeric_score=numeric_score,
        summary=summary,
        headers_analyzed=len(header_grades),
        headers=header_grades,
        info_leakage=info_leakage,
        cookies=cookies,
        raw_headers=raw_headers,
        owasp_compliance=owasp,
    )


# ── CSP Builder ────────────────────────────────────────────────────────────────


async def build_csp(
    url: str,
    strict: bool = True,
    report_uri: Optional[str] = None,
    report_only: bool = False,
) -> CSPBuildResponse:
    """Fetch *url*, discover inline/external resources, generate minimal CSP."""
    async with httpx.AsyncClient(
        follow_redirects=True, timeout=15, verify=False
    ) as client:
        resp = await client.get(url)

    parsed = urlparse(str(url))
    origin = f"{parsed.scheme}://{parsed.netloc}"
    soup = BeautifulSoup(resp.text, "html.parser")

    sources: dict[str, set[str]] = {
        "default-src": {"'self'"},
        "script-src": {"'self'"},
        "style-src": {"'self'"},
        "img-src": {"'self'"},
        "font-src": {"'self'"},
        "connect-src": {"'self'"},
        "media-src": set(),
        "object-src": {"'none'"},
        "frame-src": set(),
        "frame-ancestors": {"'none'"},
        "base-uri": {"'self'"},
        "form-action": {"'self'"},
    }

    has_inline_script = False
    has_inline_style = False

    # Discover script sources
    for tag in soup.find_all("script"):
        src = tag.get("src")
        if src:
            abs_src = _absolutify(src, origin)
            host = _extract_origin(abs_src)
            if host and host != origin:
                sources["script-src"].add(host)
        elif tag.string and tag.string.strip():
            has_inline_script = True

    # Discover style sources
    for tag in soup.find_all("link", rel="stylesheet"):
        href = tag.get("href")
        if href:
            abs_href = _absolutify(href, origin)
            host = _extract_origin(abs_href)
            if host and host != origin:
                sources["style-src"].add(host)

    for tag in soup.find_all("style"):
        if tag.string and tag.string.strip():
            has_inline_style = True

    # Inline style attributes
    if soup.find(attrs={"style": True}):
        has_inline_style = True

    # Discover image sources
    for tag in soup.find_all("img"):
        src = tag.get("src")
        if src:
            if src.startswith("data:"):
                sources["img-src"].add("data:")
            else:
                abs_src = _absolutify(src, origin)
                host = _extract_origin(abs_src)
                if host and host != origin:
                    sources["img-src"].add(host)

    # Discover font sources (from preload links)
    for tag in soup.find_all("link", rel="preload"):
        if tag.get("as") == "font":
            href = tag.get("href")
            if href:
                host = _extract_origin(_absolutify(href, origin))
                if host:
                    sources["font-src"].add(host)

    # Discover iframes
    for tag in soup.find_all("iframe"):
        src = tag.get("src")
        if src:
            host = _extract_origin(_absolutify(src, origin))
            if host:
                sources["frame-src"].add(host)

    # Discover connect/fetch sources from meta or data attributes
    for tag in soup.find_all("a", href=True):
        href = tag["href"]
        if href.startswith("http") and _extract_origin(href) != origin:
            sources["connect-src"].add(_extract_origin(href))

    # Handle inline code
    notes: list[str] = []
    if has_inline_script:
        if strict:
            notes.append(
                "Inline scripts detected. Use nonces or hashes in production. "
                "Adding 'unsafe-inline' as fallback in generated CSP."
            )
            sources["script-src"].add("'unsafe-inline'")
        else:
            sources["script-src"].add("'unsafe-inline'")

    if has_inline_style:
        if strict:
            notes.append(
                "Inline styles detected. Consider extracting to external stylesheets."
            )
            sources["style-src"].add("'unsafe-inline'")
        else:
            sources["style-src"].add("'unsafe-inline'")

    # Clean up empty directives
    directives: dict[str, list[str]] = {}
    for directive, vals in sources.items():
        if vals:
            directives[directive] = sorted(vals)

    # Build CSP string
    parts: list[str] = []
    for directive, vals in directives.items():
        parts.append(f"{directive} {' '.join(vals)}")

    if report_uri:
        parts.append(f"report-uri {report_uri}")

    csp_string = "; ".join(parts)

    return CSPBuildResponse(
        url=str(url),
        csp_header=csp_string,
        csp_report_only=report_only,
        directives=directives,
        notes=notes,
    )


def _absolutify(url: str, origin: str) -> str:
    if url.startswith("//"):
        return f"https:{url}"
    if url.startswith("/"):
        return f"{origin}{url}"
    if url.startswith("http"):
        return url
    return f"{origin}/{url}"


def _extract_origin(url: str) -> Optional[str]:
    try:
        p = urlparse(url)
        if p.scheme and p.netloc:
            return f"{p.scheme}://{p.netloc}"
    except Exception:
        pass
    return None
