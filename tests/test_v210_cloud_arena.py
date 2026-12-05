"""Unit & Integration Tests for `v2.1.0` Live Cloudflare D1 Arena & `v2`/`v4` JWKS."""

from __future__ import annotations

import json

import pytest

from a2a_iq_mcp import TRUSTED_IQ_JWKS, __version__, run_cloud_arena
from a2a_iq_mcp.mcp_server import MCP_TOOLS, handle_jsonrpc_message
from a2a_iq_mcp.prober import audit_mcp_toolset_quality


def test_v210_version_and_trusted_jwks_rotations() -> None:
    assert __version__ == "2.1.0"
    by_kid = {k["kid"]: k for k in TRUSTED_IQ_JWKS["keys"]}
    assert by_kid["a2a-live-node-ed25519-2026-12-v2"]["x"] == "-6gGPu2bBq_D5zwV45PMn8fYY-C7BCnLPHyypRnBF-U"
    assert by_kid["khoaphan-dev-ed25519-2026-12-v4"]["x"] == "vWuh6E-HZLPctvyPNE2RzciZOPJpX-5ZtOudbx9lH5k"
    audit = audit_mcp_toolset_quality(MCP_TOOLS)
    assert audit["tool_count"] == 13
    assert audit["quality_score"] == 100


def test_cloud_arena_ssrf_guard_blocks_loopback_and_cleartext() -> None:
    for bad in ("http://example.com", "https://localhost:8080", "https://127.0.0.1", "https://user:pw@example.com"):
        with pytest.raises(ValueError, match="A2A_SSRF_GUARD_BLOCKED"):
            run_cloud_arena("summary", base_url=bad)


def test_cloud_arena_start_grade_leaderboard_and_offline_fallback() -> None:
    calls: list[tuple[str, str, str]] = []

    def mock_transport(method: str, url: str, body: bytes | None, headers: dict[str, str], timeout: float) -> tuple[int, bytes]:
        calls.append((method, url, headers.get("User-Agent", "")))
        if url.endswith("/iq/session/start"):
            return 200, json.dumps({"ok": True, "sessionToken": "tok-123", "mode": "quick", "items": [{"itemId": "D1-1"}]}).encode()
        if url.endswith("/iq/session/grade"):
            payload = json.loads((body or b"{}").decode())
            assert payload["sessionToken"] == "tok-123"
            assert payload["model"] == "Test-Agent"
            return 200, json.dumps({"ok": True, "iq": 148, "tier": "Sovereign A2A Architect", "certificateJws": "a.b.c"}).encode()
        if "/iq/leaderboard" in url:
            return 200, json.dumps({"ok": True, "storage_backend": "d1", "sessions_graded": 1, "leaderboard": [{"model": "Test-Agent", "iq": 148}]}).encode()
        raise ConnectionError("simulated network outage")

    s_res = run_cloud_arena("start", mode="quick", base_url="https://edge.example.org", http_transport=mock_transport)
    assert s_res["sessionToken"] == "tok-123"
    assert "a2a-iq-mcp/2.1.0" in calls[-1][2]

    g_res = run_cloud_arena(
        "grade",
        session_token="tok-123",
        model_name="Test-Agent",
        answers={"D1-1": "b"},
        base_url="https://edge.example.org",
        http_transport=mock_transport,
    )
    assert g_res["iq"] == 148

    lb_res = run_cloud_arena("leaderboard", mode="all", base_url="https://edge.example.org", http_transport=mock_transport)
    assert lb_res["storage_backend"] == "d1"
    assert lb_res["offline_fallback"] is False

    fb_res = run_cloud_arena("summary", mode="all", base_url="https://edge.example.org", http_transport=mock_transport)
    assert fb_res["offline_fallback"] is True
    assert fb_res["storage_backend"] == "offline-reference-fallback"

    p_resp = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 99, "method": "prompts/get", "params": {"name": "cloud-leaderboard-challenge", "arguments": {"mode": "full"}}}
    )
    assert "24-item" in p_resp["result"]["description"]
