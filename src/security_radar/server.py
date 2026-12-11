"""FastMCP server supporting both local stdio mode and remote HTTP mode."""

from __future__ import annotations

import argparse
import datetime as dt
import os
from pathlib import Path

import uvicorn
from mcp.server.mcpserver import MCPServer
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from security_radar.auditor import (
    Dependency,
    audit_dependencies,
    audit_directory_path,
    format_audit_report_ko,
    load_watchlist,
    parse_manifest,
)

mcp = MCPServer(
    name="security-radar",
    instructions=(
        "AI-era security patch radar for Python/AI (PyTorch, Triton, CUDA, HF Transformers, SGLang, etc.) "
        "and Web/JS-TS (Node.js, React, Next.js, Svelte) stacks. "
        "Use audit_manifest when calling from a remote session (pass file content directly), "
        "or audit_directory when running locally on the same machine."
    ),
)


@mcp.tool()
def audit_manifest(filename: str, content: str) -> str:
    """Audit a dependency manifest by passing its filename and raw text content.

    Ideal for remote sessions calling this MCP server over HTTP.
    Supported filenames: package.json, requirements.txt, pyproject.toml.
    Returns a plain-Korean report with concrete impact examples and safe upgrade versions.
    """
    deps = parse_manifest(filename, content)
    if not deps:
        return f"`{filename}`에서 검사할 패키지를 찾지 못했습니다."
    result = audit_dependencies(deps, check_latest_for_core=True)
    return format_audit_report_ko(result, label=filename)


@mcp.tool()
def audit_directory(directory_path: str) -> str:
    """Audit a local project directory by automatically reading package.json / requirements.txt / pyproject.toml.

    Use this when the MCP server is running on the same machine as the target project.
    """
    return audit_directory_path(Path(directory_path))


@mcp.tool()
def check_package(ecosystem: str, name: str, version: str) -> str:
    """Check a single package before installing or upgrading.

    Args:
        ecosystem: Package ecosystem ('npm' or 'PyPI').
        name: Package name (e.g., 'next', 'react-server-dom-webpack', 'torch', 'django', 'litellm').
        version: Version string (e.g., '15.5.27', '6.1.3').
    """
    eco = "PyPI" if ecosystem.lower() in {"pypi", "python", "pip"} else "npm"
    dep = Dependency(ecosystem=eco, name=name, version=version)
    result = audit_dependencies([dep], check_latest_for_core=True)
    return format_audit_report_ko(result, label=f"{name}@{version}")


@mcp.tool()
def get_recent_alerts(days: int = 14, severity: str = "ALL") -> str:
    """Get recently recorded P0 (global urgent) and P1 (core-stack high) security alerts.

    Args:
        days: Number of days to look back (default: 14).
        severity: Filter by 'P0', 'P1', or 'ALL'.
    """
    watchlist = load_watchlist()
    cutoff = (dt.date.today() - dt.timedelta(days=days)).isoformat()
    sev_filter = severity.upper().strip()

    matched = []
    for item in watchlist.get("items", []):
        if item.get("recorded_at", "") < cutoff:
            continue
        if sev_filter in {"P0", "P1"} and item.get("severity") != sev_filter:
            continue
        matched.append(item)

    if not matched:
        return f"최근 {days}일간 기록된 ({sev_filter}) 보안 경보가 없습니다."

    lines = [f"🛡️ **최근 {days}일 보안 경보 ({len(matched)}건)**", ""]
    for item in matched:
        badge = "🔴 [당장 패치]" if item.get("severity") == "P0" else "🟠 [주요 스택 위험]"
        lines.append(f"{badge} **{item['title']}** (`{item['id']}`, {item['recorded_at']})")
        lines.append(f"- **안전 버전**: `{item.get('fixed_version', '-')}`")
        lines.append(f"- **방치하면?**: {item.get('plain_impact_ko', '')}")
        lines.append(f"- **할 일**: {item.get('action_ko', '')} ({item.get('source_url', '')})")
        lines.append("")
    return "\n".join(lines).strip()


class BearerAuthMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, api_key: str):
        super().__init__(app)
        self.api_key = api_key

    async def dispatch(self, request: Request, call_next):
        auth = request.headers.get("authorization", "")
        if auth != f"Bearer {self.api_key}":
            return JSONResponse({"error": "Unauthorized"}, status_code=401)
        return await call_next(request)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run security-radar FastMCP server (stdio or HTTP).")
    parser.add_argument("--http", action="store_true", help="Run as Streamable HTTP server for remote calls")
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind host (default: 127.0.0.1; use 0.0.0.0 for remote)")
    parser.add_argument("--port", type=int, default=8000, help="HTTP bind port (default: 8000)")
    args = parser.parse_args()

    if args.http:
        app = mcp.streamable_http_app(host=args.host)
        api_key = os.environ.get("MCP_API_KEY", "").strip()
        if api_key:
            app.add_middleware(BearerAuthMiddleware, api_key=api_key)
        uvicorn.run(app, host=args.host, port=args.port)
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
