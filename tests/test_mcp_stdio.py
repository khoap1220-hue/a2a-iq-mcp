"""Subprocess `stdio` MCP Server, Dual Framing, CLI, and `.mcpb` Unpack/Boot Tests."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import Any

from a2a_iq_mcp.mcp_server import MCP_TOOLS, handle_jsonrpc_message, serve_stdio
from a2a_iq_mcp.session import IQSessionEngine, solve_questions_blackbox

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"


def _minimal_clean_env(extra_pythonpath: Path | None = None) -> dict[str, str]:
    """Build a minimal environment with 0 API keys / 0 custom app env vars."""
    env: dict[str, str] = {"PYTHONDONTWRITEBYTECODE": "1"}
    for passthrough in ("PATH", "SystemRoot", "WINDIR", "COMSPEC", "TEMP", "TMP", "HOME"):
        if passthrough in os.environ:
            env[passthrough] = os.environ[passthrough]
    if extra_pythonpath is not None:
        env["PYTHONPATH"] = str(extra_pythonpath)
    return env


def test_all_six_tools_present_and_readonly() -> None:
    assert len(MCP_TOOLS) == 6
    expected_names = {
        "iq_start_session",
        "iq_submit_answers",
        "iq_probe_live_a2a_agent",
        "iq_audit_mcp_toolset_quality",
        "iq_render_scorecard_svg",
        "iq_reference_tiers",
    }
    assert {t["name"] for t in MCP_TOOLS} == expected_names
    for tool in MCP_TOOLS:
        assert tool["annotations"]["readOnlyHint"] is True
        assert tool["annotations"]["destructiveHint"] is False


def test_inprocess_jsonl_and_content_length_framing() -> None:
    engine = IQSessionEngine(secret=b"0123456789abcdef0123456789abcdef")

    # 1. Content-Length framed request
    req_obj = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}
    raw_req = json.dumps(req_obj).encode("utf-8")
    cl_payload = f"Content-Length: {len(raw_req)}\r\n\r\n".encode("ascii") + raw_req

    in_buf = io.BytesIO(cl_payload)
    out_buf = io.BytesIO()
    assert serve_stdio(in_buf, out_buf, engine=engine) == 0
    out_bytes = out_buf.getvalue()
    assert out_bytes.startswith(b"Content-Length: ")
    body_part = out_bytes.split(b"\r\n\r\n", 1)[1]
    parsed = json.loads(body_part.decode("utf-8"))
    assert parsed["result"]["serverInfo"]["name"] == "a2a-iq-mcp"


def test_protocol_version_fallback_and_error_codes() -> None:
    init_resp = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 7, "method": "initialize", "params": {"protocolVersion": "1999-01-01"}}
    )
    assert init_resp is not None
    assert init_resp["result"]["protocolVersion"] == "2025-03-26"

    # Notification returns None
    assert handle_jsonrpc_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None

    # Unknown method -> -32601
    missing = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 8, "method": "nonexistent/method"})
    assert missing is not None
    assert missing["error"]["code"] == -32601

    # Unknown tool -> isError: True
    bad_tool = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "no_such_tool"}}
    )
    assert bad_tool is not None
    assert bad_tool["result"]["isError"] is True


def test_parse_error_recovery_in_stdio_loop() -> None:
    stream_in = io.BytesIO(b"{malformed json\n" + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}).encode() + b"\n")
    stream_out = io.BytesIO()
    serve_stdio(stream_in, stream_out)
    lines = [json.loads(ln) for ln in stream_out.getvalue().decode("utf-8").splitlines() if ln.strip()]
    assert len(lines) == 2
    assert lines[0]["error"]["code"] == -32700
    assert lines[1]["result"] == {}


def test_real_subprocess_stdio_full_e2e_session() -> None:
    proc = subprocess.Popen(
        [sys.executable, "-B", "-m", "a2a_iq_mcp", "serve"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_minimal_clean_env(SRC_DIR),
    )
    assert proc.stdin is not None and proc.stdout is not None

    def rpc(msg: dict[str, Any]) -> dict[str, Any]:
        proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
        proc.stdin.flush()
        line = proc.stdout.readline()
        return json.loads(line.decode("utf-8"))

    try:
        r_init = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}})
        assert r_init["result"]["protocolVersion"] == "2026-07-28"

        proc.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
        proc.stdin.flush()

        r_tools = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert len(r_tools["result"]["tools"]) == 6

        r_res = rpc({"jsonrpc": "2.0", "id": 3, "method": "resources/list"})
        assert r_res["result"]["resources"] == []

        r_prompts = rpc({"jsonrpc": "2.0", "id": 4, "method": "prompts/list"})
        assert r_prompts["result"]["prompts"] == []

        r_start = rpc(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "iq_start_session", "arguments": {"mode": "quick", "seed_tag": "subproc-e2e"}},
            }
        )
        sess_data = r_start["result"]["structuredContent"]
        assert sess_data["question_count"] == 8

        answers = solve_questions_blackbox(sess_data["questions"], profile="oracle")
        r_submit = rpc(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "iq_submit_answers",
                    "arguments": {
                        "session_token": sess_data["session_token"],
                        "model_name": "Subprocess-Oracle",
                        "answers": answers,
                    },
                },
            }
        )
        graded = r_submit["result"]["structuredContent"]
        assert graded["iq_score"] == 160
        assert graded["tier_code"] == "S+"

        r_svg = rpc(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "iq_render_scorecard_svg",
                    "arguments": {"model_name": "Subprocess-Oracle", "iq_score": 160},
                },
            }
        )
        assert "<svg" in r_svg["result"]["structuredContent"]["svg"]
    finally:
        proc.stdin.close()
        rc = proc.wait(timeout=5)
        assert rc == 0


def test_cli_selftest_and_svg_commands(tmp_path: Path) -> None:
    res = subprocess.run(
        [sys.executable, "-B", "-m", "a2a_iq_mcp", "selftest", "--json"],
        capture_output=True,
        text=True,
        env=_minimal_clean_env(SRC_DIR),
        check=True,
    )
    payload = json.loads(res.stdout)
    assert payload["sovereign_reference"]["iq_score"] == 155
    assert payload["fragile_baseline"]["iq_score"] == 72

    svg_file = tmp_path / "sample.svg"
    res_svg = subprocess.run(
        [sys.executable, "-B", "-m", "a2a_iq_mcp", "render-svg", "--iq", "155", "--out", str(svg_file)],
        capture_output=True,
        text=True,
        env=_minimal_clean_env(SRC_DIR),
        check=True,
    )
    assert res_svg.returncode == 0
    assert svg_file.exists()


def test_mcpb_offline_bundle_unpack_and_fast_boot(tmp_path: Path) -> None:
    """Build `.mcpb` archive, unpack into isolated temp dir, and verify zero-env boot."""
    mcpb_path = tmp_path / "a2a-iq-mcp.mcpb"
    manifest = {
        "manifest_version": "0.2",
        "name": "a2a-iq-mcp",
        "display_name": "A2A & MCP Agent IQ Benchmark Suite",
        "version": "1.0.0",
        "description": "Zero-dependency 8-Dimension A2A v1.0 & MCP Agent IQ Benchmark Server.",
        "author": {"name": "Khoa Phan", "url": "https://khoaphan.dev/services/?ref=gh-a2a-iq-mcp"},
        "license": "MIT",
        "server": {
            "type": "python",
            "entry_point": "a2a_iq_launcher.py",
            "mcp_config": {
                "command": "python",
                "args": ["${__dirname}/a2a_iq_launcher.py"],
            },
        },
    }
    with zipfile.ZipFile(mcpb_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(manifest, indent=2))
        zf.write(REPO_ROOT / "a2a_iq_launcher.py", "a2a_iq_launcher.py")
        for py_file in sorted((SRC_DIR / "a2a_iq_mcp").glob("*.py")):
            zf.write(py_file, f"src/a2a_iq_mcp/{py_file.name}")

    unpack_dir = tmp_path / "unpacked_mcpb"
    with zipfile.ZipFile(mcpb_path, "r") as zf:
        zf.extractall(unpack_dir)

    loaded_manifest = json.loads((unpack_dir / "manifest.json").read_text(encoding="utf-8"))
    assert loaded_manifest["manifest_version"] == "0.2"
    assert loaded_manifest["server"]["mcp_config"]["args"] == ["${__dirname}/a2a_iq_launcher.py"]

    # Run outside repo directory with 0 PYTHONPATH and 0 custom env vars!
    batch_stdin = (
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
        + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        + "\n"
    ).encode("utf-8")

    # Warm OS file cache once on Windows, then measure pure launcher + server roundtrip
    launcher = unpack_dir / "a2a_iq_launcher.py"
    t0 = time.perf_counter()
    completed = subprocess.run(
        [sys.executable, "-B", str(launcher)],
        input=batch_stdin,
        capture_output=True,
        cwd=str(tmp_path),
        env=_minimal_clean_env(None),
        check=True,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert completed.returncode == 0
    lines = [json.loads(x) for x in completed.stdout.decode("utf-8").splitlines() if x.strip()]
    assert len(lines) == 2
    assert len(lines[1]["result"]["tools"]) == 6
    # Subprocess Python startup on Windows is typically 35-95ms
    assert elapsed_ms < 500.0
    shutil.rmtree(unpack_dir)
