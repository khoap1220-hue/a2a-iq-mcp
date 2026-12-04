"""Spec-Compliant Zero-Dependency `stdio` MCP Server (`a2a-iq-mcp-server`).

Supports both newline-delimited JSON-RPC 2.0 (`2025-03-26` / `2026-07-28`) and
`Content-Length` framed streams out of the box with `0` required environment variables.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, BinaryIO

os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.dont_write_bytecode = True

from . import __version__  # noqa: E402
from .dimensions import get_reference_tiers_doc  # noqa: E402
from .prober import audit_mcp_toolset_quality, probe_live_a2a_agent  # noqa: E402
from .session import IQSessionEngine, get_default_engine  # noqa: E402
from .svg_scorecard import render_scorecard_svg  # noqa: E402

SUPPORTED_PROTOCOLS = {"2024-11-05", "2025-03-26", "2025-06-18", "2026-07-28"}
DEFAULT_PROTOCOL = "2025-03-26"

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "iq_start_session",
        "description": (
            "Start an anti-cheat deterministic A2A v1.0.1 & MCP IQ benchmark session. "
            "Returns an HMAC-signed `session_token` and 8 (`quick`) or 24 (`full`) parameterized "
            "engineering scenarios across 8 dimensions without exposing the answer key."
        ),
        "annotations": {
            "title": "Start A2A & MCP IQ Benchmark Session",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["quick", "full"],
                    "default": "quick",
                    "description": "Benchmark depth: 'quick' (8 items, 1/dim) or 'full' (24 items, 3/dim).",
                },
                "seed_tag": {
                    "type": "string",
                    "description": "Optional deterministic seed tag for reproducible regression comparisons.",
                },
            },
        },
    },
    {
        "name": "iq_submit_answers",
        "description": (
            "Grade answers for an `iq_start_session` challenge token onto the calibrated 60-160 "
            "A2A IQ scale (Mean=100, SD=15), returning S+/S/A/B/C tier, 8-dimension radar scores, "
            "failure diagnostics, SHA-256 Scorecard Receipt, and copy-paste Shields.io Markdown."
        ),
        "annotations": {
            "title": "Submit & Grade A2A IQ Benchmark Answers",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["session_token", "model_name", "answers"],
            "properties": {
                "session_token": {
                    "type": "string",
                    "description": "HMAC-signed challenge token returned by `iq_start_session`.",
                },
                "model_name": {
                    "type": "string",
                    "description": "Display name of the evaluated LLM or Agent (e.g. 'Claude 4.5 Sonnet').",
                },
                "answers": {
                    "type": "object",
                    "description": "Map of `{item_id: <structured_answer_object>}` matching each item's `answer_schema`.",
                },
            },
        },
    },
    {
        "name": "iq_probe_live_a2a_agent",
        "description": (
            "Actively fetch and grade any public HTTPS A2A agent's `/.well-known/agent-card.json` "
            "and `/.well-known/jwks.json` (protected by an SSRF DNS-pinning guard refusing "
            "private/loopback IPs) to compute its Live Endpoint Readiness Score (0-100)."
        ),
        "annotations": {
            "title": "Probe Live HTTPS A2A Agent Readiness",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["target_url"],
            "properties": {
                "target_url": {
                    "type": "string",
                    "description": "Public HTTPS origin or `/.well-known/agent-card.json` URL to audit.",
                },
                "strict_v1": {
                    "type": "boolean",
                    "default": True,
                    "description": "Require A2A v1.0.1 `supportedInterfaces` binding array.",
                },
            },
        },
    },
    {
        "name": "iq_audit_mcp_toolset_quality",
        "description": (
            "Audit and score any MCP server's `tools/list` JSON (0-100) across JSON Schema "
            "completeness, `readOnlyHint`/`destructiveHint` truthfulness, token efficiency, and "
            "5-layer prompt-injection / invisible-Unicode hygiene."
        ),
        "annotations": {
            "title": "Audit MCP Toolset Quality & Safety",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["tools_json"],
            "properties": {
                "tools_json": {
                    "description": "MCP `tools/list` array, `{'tools': [...]}` object, or raw JSON string.",
                    "oneOf": [{"type": "array"}, {"type": "object"}, {"type": "string"}],
                },
            },
        },
    },
    {
        "name": "iq_render_scorecard_svg",
        "description": (
            "Render a crisp, self-contained 840x320 dark-mode SVG 8-Dimension Radar & A2A IQ "
            "Certificate suitable for embedding in GitHub READMEs, PRs, and agent release notes."
        ),
        "annotations": {
            "title": "Render Dark-Mode SVG IQ Scorecard",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["model_name", "iq_score"],
            "properties": {
                "model_name": {
                    "type": "string",
                    "description": "Evaluated model or agent identifier.",
                },
                "iq_score": {
                    "type": "integer",
                    "minimum": 60,
                    "maximum": 160,
                    "description": "Calibrated A2A IQ score between 60 and 160.",
                },
                "tier": {
                    "type": "string",
                    "description": "Optional tier badge label (auto-derived from `iq_score` if omitted).",
                },
                "dimension_scores": {
                    "type": "object",
                    "description": "Optional map of dimension IDs (`D1_PROTOCOL_DISCOVERY`..`D8_BYZANTINE_CONSENSUS`) to 0-100 scores.",
                },
            },
        },
    },
    {
        "name": "iq_reference_tiers",
        "description": (
            "Return the complete 8-Dimension A2A v1.0.1 & MCP 2026-07-28 benchmark specification, "
            "weights, IQ calibration curve (60-160, Mean=100, SD=15), and S+/S/A/B/C tier ladder."
        ),
        "annotations": {
            "title": "Get Reference IQ Tiers & 8-Dimension Spec",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {},
        },
    },
]


def dispatch_tool_call(
    name: str,
    arguments: dict[str, Any] | None,
    *,
    engine: IQSessionEngine | None = None,
) -> dict[str, Any]:
    """Execute one MCP tool call and format an MCP `CallToolResult` dictionary."""
    args = arguments if isinstance(arguments, dict) else {}
    eff_engine = engine if engine is not None else get_default_engine()

    try:
        if name == "iq_start_session":
            res = eff_engine.start_session(
                mode=str(args.get("mode", "quick")),
                seed_tag=args.get("seed_tag"),
            )
        elif name == "iq_submit_answers":
            res = eff_engine.submit_answers(
                session_token=str(args.get("session_token", "")),
                model_name=str(args.get("model_name", "unknown-agent")),
                answers=args.get("answers", {}),
            )
        elif name == "iq_probe_live_a2a_agent":
            res = probe_live_a2a_agent(
                target_url=str(args.get("target_url", "")),
                strict_v1=bool(args.get("strict_v1", True)),
            )
        elif name == "iq_audit_mcp_toolset_quality":
            res = audit_mcp_toolset_quality(args.get("tools_json"))
        elif name == "iq_render_scorecard_svg":
            svg_xml = render_scorecard_svg(
                model_name=str(args.get("model_name", "Evaluated Agent")),
                iq_score=int(args.get("iq_score", 100)),
                tier=args.get("tier"),
                dimension_scores=args.get("dimension_scores"),
            )
            res = {
                "width": 840,
                "height": 320,
                "mime_type": "image/svg+xml",
                "svg": svg_xml,
            }
        elif name == "iq_reference_tiers":
            res = get_reference_tiers_doc()
        else:
            return {
                "isError": True,
                "content": [{"type": "text", "text": f"Unknown tool: {name!r}"}],
            }
    except Exception as exc:
        return {
            "isError": True,
            "content": [{"type": "text", "text": f"Tool execution error ({name}): {exc}"}],
        }

    return {
        "isError": False,
        "content": [{"type": "text", "text": json.dumps(res, indent=2, ensure_ascii=False)}],
        "structuredContent": res,
    }


def handle_jsonrpc_message(
    msg: dict[str, Any],
    *,
    engine: IQSessionEngine | None = None,
) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 message; returns None for notifications."""
    method = msg.get("method")
    msg_id = msg.get("id")
    has_id = "id" in msg

    if not isinstance(method, str):
        if has_id:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32600, "message": "Invalid Request: missing method"},
            }
        return None

    # Notifications produce no response
    if not has_id or method.startswith("notifications/"):
        return None

    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    if method == "initialize":
        req_proto = str(params.get("protocolVersion", DEFAULT_PROTOCOL))
        negotiated = req_proto if req_proto in SUPPORTED_PROTOCOLS else DEFAULT_PROTOCOL
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                    "prompts": {"listChanged": False},
                },
                "serverInfo": {
                    "name": "a2a-iq-mcp",
                    "version": __version__,
                },
                "instructions": (
                    "Use `iq_start_session` followed by `iq_submit_answers` to benchmark any LLM "
                    "or agent's A2A v1.0.1 & MCP IQ (60-160), or `iq_probe_live_a2a_agent` / "
                    "`iq_audit_mcp_toolset_quality` to audit live endpoints and tool schemas."
                ),
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        tool_name = str(params.get("name", ""))
        tool_args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        result = dispatch_tool_call(tool_name, tool_args, engine=engine)
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"resources": []}}

    if method == "resources/templates/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"resourceTemplates": []}}

    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"prompts": []}}

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _read_framed_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, str]:
    """Read next JSON-RPC message supporting both JSONL and Content-Length framing."""
    while True:
        line = stream.readline()
        if not line:
            return None, "eof"
        stripped = line.strip()
        if not stripped:
            continue

        low = stripped.lower()
        if low.startswith(b"content-length:"):
            length = int(stripped.split(b":", 1)[1].strip())
            # Consume remaining header lines until empty line
            while True:
                hdr = stream.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stream.read(length)
            if not body:
                return None, "eof"
            return json.loads(body.decode("utf-8")), "content-length"

        return json.loads(stripped.decode("utf-8")), "jsonl"


def _write_framed_message(stream: BinaryIO, payload: dict[str, Any], framing: str) -> None:
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if framing == "content-length":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header)
        stream.write(encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def serve_stdio(
    stdin: BinaryIO | None = None,
    stdout: BinaryIO | None = None,
    *,
    engine: IQSessionEngine | None = None,
) -> int:
    """Run main MCP stdio event loop."""
    in_stream = stdin if stdin is not None else sys.stdin.buffer
    out_stream = stdout if stdout is not None else sys.stdout.buffer
    eff_engine = engine if engine is not None else get_default_engine()

    while True:
        try:
            msg, framing = _read_framed_message(in_stream)
        except ValueError as exc:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            _write_framed_message(out_stream, err_resp, "jsonl")
            continue

        if msg is None:
            return 0

        resp = handle_jsonrpc_message(msg, engine=eff_engine)
        if resp is not None:
            _write_framed_message(out_stream, resp, framing)


def main(argv: list[str] | None = None) -> int:
    args = list(argv if argv is not None else sys.argv[1:])
    if "--version" in args:
        sys.stdout.write(f"a2a-iq-mcp-server {__version__}\n")
        return 0
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
