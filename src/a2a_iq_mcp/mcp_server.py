"""Spec-Compliant Zero-Dependency `stdio` MCP Server (`a2a-iq-mcp-server` v1.1.0).

Supports both newline-delimited JSON-RPC 2.0 (`2025-03-26` / `2026-07-28`) and
`Content-Length` framed streams out of the box with `0` required environment variables,
exposing 8 Read-Only Tools, 3 Slash-Prompts, and 2 Built-In Calibration Resources.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, BinaryIO

os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.dont_write_bytecode = True

from . import __version__  # noqa: E402
from .dimensions import (  # noqa: E402
    get_reference_leaderboard_profiles,
    get_reference_tiers_doc,
    get_rubric_markdown_v1_1,
)
from .prober import (  # noqa: E402
    audit_mcp_toolset_quality,
    compare_a2a_agents,
    probe_live_a2a_agent,
)
from .remediation import generate_remediation_plan  # noqa: E402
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
    {
        "name": "iq_compare_a2a_agents",
        "description": (
            "Concurrently probe 2 to 5 public HTTPS A2A agents (`agent-card.json`, `agent.json`, "
            "`jwks.json`) under an SSRF DNS-pinning guard, ranking Discovery, Protocol v1.0.1, "
            "RFC 8785 JCS/Ed25519 JWKS, `S4-REJECT-005` ProtoJSON hygiene, and Skills with Markdown + SVG."
        ),
        "annotations": {
            "title": "Compare Live A2A Agents Head-to-Head",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["agent_urls"],
            "properties": {
                "agent_urls": {
                    "type": "array",
                    "minItems": 2,
                    "maxItems": 5,
                    "items": {"type": "string"},
                    "description": "List of 2 to 5 public HTTPS base origins or direct `agent-card.json` URLs.",
                },
                "strict_v1": {
                    "type": "boolean",
                    "default": True,
                    "description": "Require A2A v1.0.1 `supportedInterfaces` binding array for full protocol points.",
                },
                "include_svg": {
                    "type": "boolean",
                    "default": True,
                    "description": "Include an 860x340 dark-mode comparative bar and 6-axis radar SVG summary.",
                },
            },
        },
    },
    {
        "name": "iq_generate_remediation_plan",
        "description": (
            "Generate prioritized, deterministic code-level A2A/MCP remediation guardrails "
            "(RFC 8785 JCS, `S4-REJECT-005` ProtoJSON allowlist, `ToolAnnotations` pinning, "
            "`x402` integer math, OAuth scope attenuation) from dimension scores or probe findings."
        ),
        "annotations": {
            "title": "Generate Code-Level A2A & MCP Remediation Plan",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "dimension_scores": {
                    "type": "object",
                    "description": "Optional map of dimension IDs (`D1`..`D8` or probe subscore keys) to 0-100 scores.",
                },
                "probe_findings": {
                    "oneOf": [{"type": "array"}, {"type": "object"}, {"type": "string"}],
                    "description": "Optional list of finding strings or full probe/comparison/audit output object.",
                },
                "target_name": {
                    "type": "string",
                    "default": "Target Agent",
                    "description": "Display name of the agent or MCP server being remediated.",
                },
                "max_steps": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 8,
                    "default": 5,
                    "description": "Maximum number of prioritized remediation playbooks to emit (1-8).",
                },
            },
        },
    },
]

MCP_PROMPTS: list[dict[str, Any]] = [
    {
        "name": "benchmark-this-model",
        "description": (
            "Start a quick 8-scenario deterministic A2A & MCP IQ benchmark session, solve all "
            "8 scenarios, submit via `iq_submit_answers`, and render the SVG IQ certificate."
        ),
        "arguments": [
            {
                "name": "mode",
                "description": "Optional benchmark mode: 'quick' (8 scenarios, default) or 'full' (24 scenarios).",
                "required": False,
            }
        ],
    },
    {
        "name": "compare-live-a2a-agents",
        "description": (
            "Benchmark 2 to 5 live HTTPS A2A agents head-to-head via `iq_compare_a2a_agents` "
            "and generate a code-level remediation plan with `iq_generate_remediation_plan`."
        ),
        "arguments": [
            {
                "name": "urls_csv",
                "description": "Comma-separated list of 2 to 5 public HTTPS A2A agent URLs.",
                "required": True,
            }
        ],
    },
    {
        "name": "audit-mcpb-bundle-quality",
        "description": (
            "Audit an MCP server or `.mcpb` bundle's `tools/list` JSON via "
            "`iq_audit_mcp_toolset_quality` and output concrete schema & security upgrades."
        ),
        "arguments": [
            {
                "name": "tools_json",
                "description": "Raw JSON string of an MCP `tools/list` array or `{'tools': [...]}` object.",
                "required": True,
            }
        ],
    },
]

MCP_RESOURCES: list[dict[str, Any]] = [
    {
        "uri": "a2a-iq://leaderboard/reference-tiers",
        "name": "A2A & MCP IQ Reference Calibration Leaderboard",
        "description": (
            "Calibrated reference profiles (`oracle-perfect-v1` IQ 160, "
            "`sovereign-reference-agent-v1` IQ 155, `production-hardened-agent` IQ 132, "
            "`standard-sdk-default` IQ 100, `naive-fragile-baseline-v0` IQ 72)."
        ),
        "mimeType": "application/json",
    },
    {
        "uri": "a2a-iq://rubric/8-dimensions-v1.1",
        "name": "8-Dimension A2A v1.0.1 & MCP v1.1 Rubric",
        "description": (
            "Detailed Markdown rubric of D1..D8 basis weights, live comparison scoring, "
            "and canonical RFC 8785 / x402 test vectors."
        ),
        "mimeType": "text/markdown",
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
        elif name == "iq_compare_a2a_agents":
            res = compare_a2a_agents(
                agent_urls=args.get("agent_urls", []),
                strict_v1=bool(args.get("strict_v1", True)),
                include_svg=bool(args.get("include_svg", True)),
            )
        elif name == "iq_generate_remediation_plan":
            res = generate_remediation_plan(
                dimension_scores=args.get("dimension_scores"),
                probe_findings=args.get("probe_findings"),
                target_name=str(args.get("target_name", "Target Agent")),
                max_steps=int(args.get("max_steps", 5)),
            )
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


def dispatch_prompt_get(name: str, arguments: dict[str, Any] | None) -> dict[str, Any]:
    """Render an MCP `GetPromptResult` dictionary or raise ValueError on invalid params."""
    args = arguments if isinstance(arguments, dict) else {}

    if name == "benchmark-this-model":
        raw_mode = str(args.get("mode", "quick") or "quick").strip().lower()
        mode = raw_mode if raw_mode in ("quick", "full") else "quick"
        count = 8 if mode == "quick" else 24
        text = (
            f"Run a deterministic `{mode}` ({count}-scenario) A2A v1.0.1 & MCP IQ benchmark on yourself:\n"
            f"1. Call `iq_start_session` with `{{\"mode\": \"{mode}\"}}`.\n"
            "2. Carefully solve every scenario in `questions` strictly from its `context` and `answer_schema` "
            "(applying RFC 8785 UTF-16 JCS order, Ed25519 JWKS checks, 5-layer anti-poisoning, 3-hop OAuth "
            "attenuation, and exact integer minor-unit `x402` math).\n"
            "3. Submit all answers in one call to `iq_submit_answers` with the returned `session_token`, "
            "your exact `model_name`, and `answers` mapped by `item_id`.\n"
            "4. Call `iq_render_scorecard_svg` using your graded `iq_score`, `tier`, and `dimension_scores`, "
            "and present your Markdown Scorecard, SHA-256 Receipt, and SVG Radar Certificate."
        )
        return {
            "description": f"Self-benchmark this model across {count} A2A v1.0.1 & MCP IQ scenarios.",
            "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
        }

    if name == "compare-live-a2a-agents":
        urls_csv = str(args.get("urls_csv", "")).strip()
        if not urls_csv:
            raise ValueError("Missing required prompt argument: `urls_csv`.")
        parsed_urls = [u.strip() for u in urls_csv.split(",") if u.strip()]
        text = (
            f"Compare these live A2A endpoints head-to-head: {json.dumps(parsed_urls)}\n"
            "1. Call `iq_compare_a2a_agents` with `agent_urls` set to that list and `include_svg: true`.\n"
            "2. Present the ranked Markdown comparison leaderboard and comparative SVG summary.\n"
            "3. Call `iq_generate_remediation_plan` passing the comparison output as `probe_findings` "
            "to output concrete RFC 8785 JCS, `S4-REJECT-005` ProtoJSON, and JWKS hardening code."
        )
        return {
            "description": "Head-to-head live A2A readiness comparison & code-level remediation plan.",
            "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
        }

    if name == "audit-mcpb-bundle-quality":
        tools_json = args.get("tools_json")
        if tools_json is None or (isinstance(tools_json, str) and not tools_json.strip()):
            raise ValueError("Missing required prompt argument: `tools_json`.")
        serialized = tools_json if isinstance(tools_json, str) else json.dumps(tools_json, ensure_ascii=False)
        text = (
            "Audit the following MCP `tools/list` definition for schema precision, `ToolAnnotations` "
            "truthfulness, token efficiency, and 5-layer prompt-injection / Unicode smuggling safety:\n\n"
            f"```json\n{serialized}\n```\n\n"
            "1. Call `iq_audit_mcp_toolset_quality` with `tools_json`.\n"
            "2. Call `iq_generate_remediation_plan` passing the audit output in `probe_findings`.\n"
            "3. Provide exact drop-in JSON Schema `2020-12` (`additionalProperties: false`) and "
            "`readOnlyHint` / `destructiveHint` fixes for every flagged tool."
        )
        return {
            "description": "Audit MCP toolset schemas & generate drop-in hardening upgrades.",
            "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
        }

    raise ValueError(f"Unknown prompt: {name!r}")


def dispatch_resource_read(uri: str) -> dict[str, Any]:
    """Read a built-in `a2a-iq://` calibration resource or raise KeyError if unknown."""
    clean_uri = str(uri or "").strip()
    if clean_uri == "a2a-iq://leaderboard/reference-tiers":
        doc = get_reference_leaderboard_profiles()
        return {
            "contents": [
                {
                    "uri": clean_uri,
                    "mimeType": "application/json",
                    "text": json.dumps(doc, indent=2, ensure_ascii=False),
                }
            ]
        }
    if clean_uri == "a2a-iq://rubric/8-dimensions-v1.1":
        return {
            "contents": [
                {
                    "uri": clean_uri,
                    "mimeType": "text/markdown",
                    "text": get_rubric_markdown_v1_1(),
                }
            ]
        }
    raise KeyError(f"Resource not found: {clean_uri!r}")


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
                    "Use `iq_start_session` + `iq_submit_answers` to benchmark any LLM/agent's "
                    "A2A v1.0.1 & MCP IQ (60-160), `iq_compare_a2a_agents` for multi-agent "
                    "leaderboards, and `iq_generate_remediation_plan` for deterministic fixes."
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
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"resources": MCP_RESOURCES}}

    if method == "resources/templates/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"resourceTemplates": []}}

    if method == "resources/read":
        uri = str(params.get("uri", "")).strip()
        if not uri:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": "Invalid params: missing `uri`"},
            }
        try:
            res_read = dispatch_resource_read(uri)
            return {"jsonrpc": "2.0", "id": msg_id, "result": res_read}
        except KeyError as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32002, "message": str(exc)},
            }

    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"prompts": MCP_PROMPTS}}

    if method == "prompts/get":
        prompt_name = str(params.get("name", "")).strip()
        prompt_args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        try:
            prompt_res = dispatch_prompt_get(prompt_name, prompt_args)
            return {"jsonrpc": "2.0", "id": msg_id, "result": prompt_res}
        except ValueError as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": f"Invalid params: {exc}"},
            }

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
