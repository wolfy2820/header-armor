"""
Security header configuration generator for multiple platforms.

Generates production-ready header configurations for Nginx, Apache,
Cloudflare Workers, Express.js, Next.js, Django, Flask, Caddy,
HAProxy, AWS CloudFront, and Vercel.
"""

from __future__ import annotations

from models import GenerateRequest, GenerateResponse, Platform


def _build_headers(req: GenerateRequest) -> dict[str, str]:
    """Build the canonical header dict from the request parameters."""
    headers: dict[str, str] = {}

    # HSTS
    if req.include_hsts:
        hsts_parts = [f"max-age={req.hsts_max_age}"]
        if req.hsts_include_subdomains:
            hsts_parts.append("includeSubDomains")
        if req.hsts_preload:
            hsts_parts.append("preload")
        headers["Strict-Transport-Security"] = "; ".join(hsts_parts)

    # CSP
    if req.custom_csp:
        headers["Content-Security-Policy"] = req.custom_csp
    elif req.csp_sources:
        sources = " ".join(req.csp_sources)
        headers["Content-Security-Policy"] = (
            f"default-src 'self'; script-src 'self' {sources}; "
            f"style-src 'self' {sources}; img-src 'self' {sources} data:; "
            f"font-src 'self' {sources}; connect-src 'self' {sources}; "
            f"frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        )
    else:
        headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
            "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        )

    # Standard headers
    headers["X-Content-Type-Options"] = "nosniff"
    headers["X-Frame-Options"] = req.frame_option
    headers["Referrer-Policy"] = req.referrer_policy
    headers["X-XSS-Protection"] = "0"
    headers["Cross-Origin-Opener-Policy"] = "same-origin"
    headers["Cross-Origin-Resource-Policy"] = "same-origin"
    headers["Cross-Origin-Embedder-Policy"] = "require-corp"

    # Permissions-Policy
    if req.include_permissions_policy:
        headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=(), payment=(), "
            "usb=(), interest-cohort=()"
        )

    return headers


# ── Platform Generators ────────────────────────────────────────────────────────


def _gen_nginx(headers: dict[str, str]) -> tuple[str, list[str]]:
    lines = ["# Header Armor — Nginx security headers", "# Add to server {} block", ""]
    for name, value in headers.items():
        lines.append(f'add_header {name} "{value}" always;')
    lines.append("")
    lines.append("# Remove information leakage headers")
    lines.append("server_tokens off;")
    lines.append("proxy_hide_header X-Powered-By;")
    lines.append("proxy_hide_header Server;")
    notes = [
        "Place inside your server {} or location {} block.",
        "The 'always' flag ensures headers are sent on error responses too.",
        "Test with: nginx -t && nginx -s reload",
    ]
    return "\n".join(lines), notes


def _gen_apache(headers: dict[str, str]) -> tuple[str, list[str]]:
    lines = [
        "# Header Armor — Apache security headers",
        "# Place in .htaccess or <VirtualHost> block",
        "",
        "<IfModule mod_headers.c>",
    ]
    for name, value in headers.items():
        lines.append(f'    Header always set {name} "{value}"')
    lines.append("")
    lines.append("    # Remove information leakage headers")
    lines.append("    Header unset X-Powered-By")
    lines.append("    Header unset Server")
    lines.append("    Header unset X-AspNet-Version")
    lines.append("</IfModule>")
    lines.append("")
    lines.append("ServerTokens Prod")
    lines.append("ServerSignature Off")
    notes = [
        "Requires mod_headers: a2enmod headers && systemctl restart apache2",
        "Place in .htaccess for per-directory or httpd.conf for global.",
    ]
    return "\n".join(lines), notes


def _gen_cloudflare_workers(headers: dict[str, str]) -> tuple[str, list[str]]:
    header_entries = ",\n      ".join(
        f'["{name}", "{value}"]' for name, value in headers.items()
    )
    code = f"""// Header Armor — Cloudflare Workers security headers
addEventListener('fetch', event => {{
  event.respondWith(handleRequest(event.request));
}});

async function handleRequest(request) {{
  const response = await fetch(request);
  const newResponse = new Response(response.body, response);

  const securityHeaders = [
      {header_entries}
  ];

  securityHeaders.forEach(([name, value]) => {{
    newResponse.headers.set(name, value);
  }});

  // Remove information leakage headers
  newResponse.headers.delete('X-Powered-By');
  newResponse.headers.delete('Server');

  return newResponse;
}}"""
    notes = [
        "Deploy via Cloudflare Dashboard → Workers → Create a Worker.",
        "Add a route pattern to match your domain.",
    ]
    return code, notes


def _gen_express(headers: dict[str, str]) -> tuple[str, list[str]]:
    header_lines = "\n    ".join(
        f"res.setHeader('{name}', '{value}');" for name, value in headers.items()
    )
    remove_lines = "\n    ".join([
        "res.removeHeader('X-Powered-By');",
    ])
    code = f"""// Header Armor — Express.js security headers middleware
const securityHeaders = (req, res, next) => {{
    {header_lines}

    // Remove information leakage headers
    {remove_lines}

    next();
}};

// Usage: app.use(securityHeaders);
module.exports = securityHeaders;"""
    notes = [
        "Add to your Express app: app.use(require('./security-headers'));",
        "Place before route handlers.",
        "Consider also using the 'helmet' npm package for additional protection.",
    ]
    return code, notes


def _gen_nextjs(headers: dict[str, str]) -> tuple[str, list[str]]:
    header_entries = ",\n          ".join(
        f"{{ key: '{name}', value: '{value}' }}" for name, value in headers.items()
    )
    code = f"""// Header Armor — Next.js security headers
// Add to next.config.js

/** @type {{import('next').NextConfig}} */
const nextConfig = {{
  async headers() {{
    return [
      {{
        source: '/(.*)',
        headers: [
          {header_entries}
        ],
      }},
    ];
  }},
  poweredByHeader: false,
}};

module.exports = nextConfig;"""
    notes = [
        "Merge into your existing next.config.js.",
        "poweredByHeader: false removes the X-Powered-By header.",
    ]
    return code, notes


def _gen_django(headers: dict[str, str]) -> tuple[str, list[str]]:
    header_lines = "\n        ".join(
        f"response['{name}'] = '{value}'" for name, value in headers.items()
    )
    code = f"""# Header Armor — Django security headers middleware

class SecurityHeadersMiddleware:
    \"\"\"Add security headers to every response.\"\"\"

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        {header_lines}

        # Remove information leakage headers
        if 'X-Powered-By' in response:
            del response['X-Powered-By']

        return response


# Add to settings.py MIDDLEWARE:
# MIDDLEWARE = [
#     'yourapp.middleware.SecurityHeadersMiddleware',
#     ...
# ]
#
# Also set in settings.py:
# SECURE_BROWSER_XSS_FILTER = False  # X-XSS-Protection: 0
# SECURE_CONTENT_TYPE_NOSNIFF = True
# X_FRAME_OPTIONS = 'DENY'
# SECURE_HSTS_SECONDS = 31536000
# SECURE_HSTS_INCLUDE_SUBDOMAINS = True
# SECURE_HSTS_PRELOAD = True"""
    notes = [
        "Add SecurityHeadersMiddleware to your MIDDLEWARE list in settings.py.",
        "Django has built-in support for some headers via settings — see comments.",
    ]
    return code, notes


def _gen_flask(headers: dict[str, str]) -> tuple[str, list[str]]:
    header_lines = "\n        ".join(
        f"response.headers['{name}'] = '{value}'" for name, value in headers.items()
    )
    code = f"""# Header Armor — Flask security headers

from flask import Flask

app = Flask(__name__)


@app.after_request
def add_security_headers(response):
    \"\"\"Attach security headers to every response.\"\"\"
    {header_lines}

    # Remove information leakage headers
    response.headers.pop('X-Powered-By', None)
    response.headers.pop('Server', None)

    return response"""
    notes = [
        "Add the @app.after_request decorator to your Flask app.",
        "Consider also using Flask-Talisman for HTTPS enforcement.",
    ]
    return code, notes


def _gen_caddy(headers: dict[str, str]) -> tuple[str, list[str]]:
    header_lines = "\n    ".join(
        f'{name} "{value}"' for name, value in headers.items()
    )
    code = f"""# Header Armor — Caddy security headers
# Add to your Caddyfile

your-domain.com {{
  header {{
    {header_lines}

    # Remove information leakage headers
    -Server
    -X-Powered-By
  }}

  # Your reverse proxy or file server config
  # reverse_proxy localhost:8080
}}"""
    notes = [
        "Caddy adds HSTS automatically for HTTPS sites.",
        "Merge the header block into your existing Caddyfile.",
    ]
    return code, notes


def _gen_haproxy(headers: dict[str, str]) -> tuple[str, list[str]]:
    header_lines = "\n    ".join(
        f'http-response set-header {name} "{value}"' for name, value in headers.items()
    )
    code = f"""# Header Armor — HAProxy security headers
# Add to your frontend or backend section

frontend https_frontend
    bind *:443 ssl crt /etc/ssl/certs/your-cert.pem

    {header_lines}

    # Remove information leakage headers
    http-response del-header X-Powered-By
    http-response del-header Server

    default_backend your_backend"""
    notes = [
        "Place http-response directives in frontend or backend sections.",
        "Test config: haproxy -c -f /etc/haproxy/haproxy.cfg",
    ]
    return code, notes


def _gen_aws_cloudfront(headers: dict[str, str]) -> tuple[str, list[str]]:
    header_entries = ",\n            ".join(
        f'{{\n'
        f'                "header": "{name}",\n'
        f'                "value": "{value}",\n'
        f'                "override": true\n'
        f'            }}'
        for name, value in headers.items()
    )
    code = f"""{{
    "ResponseHeadersPolicyConfig": {{
        "Name": "header-armor-security-policy",
        "Comment": "Generated by Header Armor",
        "SecurityHeadersConfig": {{
            "StrictTransportSecurity": {{
                "Override": true,
                "AccessControlMaxAgeSec": 31536000,
                "IncludeSubdomains": true,
                "Preload": true
            }},
            "ContentTypeOptions": {{
                "Override": true
            }},
            "FrameOptions": {{
                "Override": true,
                "FrameOption": "DENY"
            }},
            "XSSProtection": {{
                "Override": true,
                "Protection": false
            }},
            "ReferrerPolicy": {{
                "Override": true,
                "ReferrerPolicy": "strict-origin-when-cross-origin"
            }}
        }},
        "CustomHeadersConfig": {{
            "Items": [
            {header_entries}
            ]
        }},
        "RemoveHeadersConfig": {{
            "Items": [
                {{"Header": "X-Powered-By"}},
                {{"Header": "Server"}}
            ]
        }}
    }}
}}"""
    notes = [
        "Create via AWS CLI: aws cloudfront create-response-headers-policy --cli-input-json file://policy.json",
        "Attach the policy to your CloudFront distribution behavior.",
        "The SecurityHeadersConfig section handles standard headers natively.",
    ]
    return code, notes


def _gen_vercel(headers: dict[str, str]) -> tuple[str, list[str]]:
    header_entries = ",\n        ".join(
        f'{{ "key": "{name}", "value": "{value}" }}' for name, value in headers.items()
    )
    code = f"""{{
  "headers": [
    {{
      "source": "/(.*)",
      "headers": [
        {header_entries}
      ]
    }}
  ]
}}"""
    notes = [
        "Add to your vercel.json file.",
        "Merge with existing configuration if present.",
        "Vercel also supports headers in next.config.js for Next.js projects.",
    ]
    return code, notes


# ── Dispatcher ─────────────────────────────────────────────────────────────────

_GENERATORS = {
    Platform.NGINX: _gen_nginx,
    Platform.APACHE: _gen_apache,
    Platform.CLOUDFLARE_WORKERS: _gen_cloudflare_workers,
    Platform.EXPRESS: _gen_express,
    Platform.NEXTJS: _gen_nextjs,
    Platform.DJANGO: _gen_django,
    Platform.FLASK: _gen_flask,
    Platform.CADDY: _gen_caddy,
    Platform.HAPROXY: _gen_haproxy,
    Platform.AWS_CLOUDFRONT: _gen_aws_cloudfront,
    Platform.VERCEL: _gen_vercel,
}


def generate_config(req: GenerateRequest) -> GenerateResponse:
    """Generate platform-specific security header configuration."""
    headers = _build_headers(req)
    gen_fn = _GENERATORS[req.platform]
    config, notes = gen_fn(headers)

    return GenerateResponse(
        platform=req.platform.value,
        config=config,
        headers=headers,
        notes=notes,
    )
