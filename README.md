# :shield: Header Armor — HTTP Security Headers Analyzer & Generator

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688.svg)](https://fastapi.tiangolo.com)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED.svg)](Dockerfile)

Scan any website's HTTP security headers, get an instant **A+ to F grade**, and generate production-ready header configurations for your stack. Built for DevOps teams, security engineers, and developers who take headers seriously.

---

## Features

- **Deep Header Analysis** — Grades 11 security headers against OWASP recommendations
- **Overall Security Score** — Weighted numeric score (0–100) with letter grade
- **Information Leakage Detection** — Flags exposed Server versions, X-Powered-By, debug tokens
- **Cookie Security Audit** — Checks Secure, HttpOnly, SameSite on every Set-Cookie
- **CSP Builder** — Crawls your page, discovers resources, generates minimal viable CSP
- **Multi-Platform Config Generator** — Nginx, Apache, Cloudflare Workers, Express, Next.js, Django, Flask, Caddy, HAProxy, AWS CloudFront, Vercel
- **OWASP Compliance Map** — Boolean pass/fail for each OWASP-recommended header

## Headers Analyzed

| Header | What We Check |
|--------|---------------|
| Strict-Transport-Security | max-age value, includeSubDomains, preload |
| Content-Security-Policy | Directives, unsafe-inline, unsafe-eval, wildcards, frame-ancestors, base-uri |
| X-Frame-Options | DENY vs SAMEORIGIN vs deprecated ALLOW-FROM |
| X-Content-Type-Options | Must be `nosniff` |
| Referrer-Policy | Grades each policy value from no-referrer (A+) to unsafe-url (F) |
| Permissions-Policy | Camera, microphone, geolocation restrictions |
| Cross-Origin-Opener-Policy | same-origin isolation |
| Cross-Origin-Resource-Policy | Resource loading restrictions |
| Cross-Origin-Embedder-Policy | require-corp / credentialless |
| X-XSS-Protection | Deprecated — checks for correct `0` value |
| Cache-Control | no-store, private, no-cache for sensitive pages |

---

## Quick Start

### Local

```bash
pip install -r requirements.txt
uvicorn app:app --reload
```

### Docker

```bash
docker compose up --build
```

The API is available at `http://localhost:8000`. Interactive docs at `/docs`.

---

## API Reference

### `GET /v1/health`

```bash
curl http://localhost:8000/v1/health
```

```json
{"status": "healthy", "version": "1.0.0", "service": "header-armor"}
```

---

### `POST /v1/analyze` — Analyze a URL

```bash
curl -X POST http://localhost:8000/v1/analyze \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com"}'
```

**Response (abbreviated):**

```json
{
  "url": "https://example.com",
  "grade": "D",
  "numeric_score": 38,
  "summary": "Multiple headers missing or misconfigured: Content-Security-Policy, Permissions-Policy, Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy, Cross-Origin-Embedder-Policy.",
  "headers_analyzed": 11,
  "headers": [
    {
      "header": "Strict-Transport-Security",
      "present": true,
      "value": "max-age=31536000; includeSubDomains; preload",
      "grade": "A+",
      "score": 100,
      "message": "max-age=31536000 (>=1 year). includeSubDomains present. preload present.",
      "recommendation": null
    },
    {
      "header": "Content-Security-Policy",
      "present": false,
      "grade": "F",
      "score": 0,
      "message": "CSP header missing. No protection against XSS or data injection.",
      "recommendation": "Add a Content-Security-Policy header. Start with: default-src 'self'; ..."
    }
  ],
  "info_leakage": [
    {
      "header": "Server",
      "value": "nginx/1.24.0",
      "risk": "Web server software and version exposed",
      "recommendation": "Remove or suppress the Server header in production."
    }
  ],
  "cookies": [
    {
      "name": "session_id",
      "secure": true,
      "http_only": true,
      "same_site": "Lax",
      "grade": "A",
      "issues": []
    }
  ],
  "owasp_compliance": {
    "Strict-Transport-Security": true,
    "Content-Security-Policy": false,
    "X-Content-Type-Options": true,
    "Permissions-Policy": false
  }
}
```

---

### `POST /v1/generate` — Generate Header Config

#### Nginx

```bash
curl -X POST http://localhost:8000/v1/generate \
  -H "Content-Type: application/json" \
  -d '{"platform": "nginx"}'
```

```json
{
  "platform": "nginx",
  "config": "# Header Armor — Nginx security headers\n# Add to server {} block\n\nadd_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\nadd_header Content-Security-Policy \"default-src 'self'; ...\" always;\n...",
  "headers": { "...": "..." },
  "notes": [
    "Place inside your server {} or location {} block.",
    "The 'always' flag ensures headers are sent on error responses too.",
    "Test with: nginx -t && nginx -s reload"
  ]
}
```

#### Apache

```bash
curl -X POST http://localhost:8000/v1/generate \
  -H "Content-Type: application/json" \
  -d '{"platform": "apache"}'
```

#### Express.js

```bash
curl -X POST http://localhost:8000/v1/generate \
  -H "Content-Type: application/json" \
  -d '{"platform": "express"}'
```

#### Django

```bash
curl -X POST http://localhost:8000/v1/generate \
  -H "Content-Type: application/json" \
  -d '{"platform": "django"}'
```

#### Cloudflare Workers

```bash
curl -X POST http://localhost:8000/v1/generate \
  -H "Content-Type: application/json" \
  -d '{"platform": "cloudflare-workers"}'
```

#### All Supported Platforms

`nginx`, `apache`, `cloudflare-workers`, `express`, `nextjs`, `django`, `flask`, `caddy`, `haproxy`, `aws-cloudfront`, `vercel`

#### Custom Options

```bash
curl -X POST http://localhost:8000/v1/generate \
  -H "Content-Type: application/json" \
  -d '{
    "platform": "nginx",
    "hsts_max_age": 63072000,
    "hsts_preload": true,
    "frame_option": "SAMEORIGIN",
    "referrer_policy": "no-referrer",
    "csp_sources": ["https://cdn.example.com", "https://fonts.googleapis.com"],
    "custom_csp": null
  }'
```

---

### `POST /v1/csp/build` — Auto-Generate CSP from URL

```bash
curl -X POST http://localhost:8000/v1/csp/build \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com", "strict": true}'
```

```json
{
  "url": "https://example.com",
  "csp_header": "base-uri 'self'; connect-src 'self'; default-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; img-src 'self'; object-src 'none'; script-src 'self'; style-src 'self'",
  "csp_report_only": false,
  "directives": {
    "default-src": ["'self'"],
    "script-src": ["'self'"],
    "style-src": ["'self'"],
    "img-src": ["'self'"]
  },
  "notes": []
}
```

---

## Pricing

| Plan | Price | Rate Limit | Features |
|------|-------|------------|----------|
| **Free** | $0 | 20 requests/day | Full analysis, all platforms, CSP builder |
| **Pro** | $12/mo | 1,000 requests/day | Priority support, webhook notifications, batch analysis, PDF reports |

---

## Project Structure

```
header-armor/
  app.py              # FastAPI routes
  analyzer.py         # Core analysis engine (header grading, cookie audit, info leak detection)
  generator.py        # Multi-platform config generator
  models.py           # Pydantic request/response models
  requirements.txt
  Dockerfile
  docker-compose.yml
  .env.example
  .gitignore
  LICENSE
  README.md
```

---

## Development

```bash
python -m venv .venv
source .venv/bin/activate   # or .venv\Scripts\activate on Windows
pip install -r requirements.txt
uvicorn app:app --reload --port 8000
```

Run tests:

```bash
pip install pytest httpx
pytest
```

---

## License

MIT License — Copyright (c) 2024 Gavin Lamb. See [LICENSE](LICENSE).
