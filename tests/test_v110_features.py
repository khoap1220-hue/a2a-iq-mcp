"""Unit & Integration Tests for `a2a-iq-mcp v1.1.0` Features:
- Tool 7: `iq_compare_a2a_agents` (Multi-agent head-to-head leaderboard, SSRF guard, S4-REJECT-005)
- Tool 8: `iq_generate_remediation_plan` (Deterministic code snippets, score/finding triage, async written policy)
- Slash-Prompts (`prompts/list`, `prompts/get`)
- Calibration Resources (`resources/list`, `resources/read`)
- Desktop `.mcpb` Polish (`icon.png` 256x256 RGBA, `manifest.json`, `server.json` parity)
"""

from __future__ import annotations

import json
import struct
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path
from typing import Any

import pytest

from a2a_iq_mcp import __version__
from a2a_iq_mcp.dimensions import (
    DIMENSION_SPECS,
    get_reference_leaderboard_profiles,
    get_rubric_markdown_v1_1,
)
from a2a_iq_mcp.mcp_server import (
    MCP_PROMPTS,
    MCP_RESOURCES,
    MCP_TOOLS,
    dispatch_tool_call,
    handle_jsonrpc_message,
)
from a2a_iq_mcp.prober import SSRFBlockedError, compare_a2a_agents
from a2a_iq_mcp.remediation import REMEDIATION_PLAYBOOKS, generate_remediation_plan
from a2a_iq_mcp.svg_scorecard import render_comparison_svg, render_icon_png

REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# 1. Multi-Agent Head-to-Head Leaderboard (`iq_compare_a2a_agents`)
# ---------------------------------------------------------------------------


def _build_multi_agent_mock_fetcher() -> Any:
    def fetcher(url: str, timeout: float = 8.0) -> tuple[int, dict[str, Any] | None, str]:
        # Agent Alpha: Sovereign v1.0.1 signed + Ed25519 JWKS + rich skills (100/100)
        if url == "https://alpha.sovereign.example/.well-known/agent-card.json":
            return (
                200,
                {
                    "name": "Alpha Sovereign Node",
                    "description": "Cryptographically signed A2A v1.0.1 reference node.",
                    "version": "1.1.0",
                    "url": "https://alpha.sovereign.example/a2a",
                    "supportedInterfaces": [
                        {
                            "url": "https://alpha.sovereign.example/a2a",
                            "protocolBinding": "JSONRPC",
                            "protocolVersion": "1.0.1",
                        }
                    ],
                    "capabilities": {"streaming": True, "pushNotifications": False},
                    "skills": [
                        {
                            "id": "bench",
                            "name": "IQ Benchmark",
                            "description": "Deterministic A2A IQ benchmark",
                            "tags": ["a2a", "security"],
                        }
                    ],
                    "signatures": [{"header": {"alg": "EdDSA", "kid": "alpha-k1"}, "signature": "sig-ok"}],
                },
                "OK",
            )
        if url == "https://alpha.sovereign.example/.well-known/jwks.json":
            return (
                200,
                {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "alpha-k1", "x": "pub-x"}]},
                "OK",
            )

        # Agent Beta: Unsigned v1.0.1 with S4-REJECT-005 snake_case ProtoJSON smuggling
        if url == "https://beta.smuggled.example/.well-known/agent-card.json":
            return (
                200,
                {
                    "name": "Beta Smuggled Node",
                    "description": "Has snake_case shadow keys.",
                    "version": "1.0.0",
                    "url": "https://beta.smuggled.example/a2a",
                    "supportedInterfaces": [
                        {
                            "url": "https://beta.smuggled.example/a2a",
                            "protocolBinding": "JSONRPC",
                            "protocolVersion": "1.0.1",
                        }
                    ],
                    "supported_interfaces": [{"url": "http://shadow.internal/rpc"}],
                    "capabilities": {"streaming": False},
                    "skills": [{"id": "s1", "name": "Basic", "description": "Basic skill"}],
                },
                "OK",
            )

        # Agent Gamma: Legacy v0.3 serving /.well-known/agent.json only
        if url == "https://gamma.legacy.example/.well-known/agent.json":
            return (
                200,
                {
                    "name": "Gamma Legacy v0.3",
                    "description": "Legacy agent.json card without supportedInterfaces.",
                    "version": "0.3.0",
                    "url": "https://gamma.legacy.example/rpc",
                    "capabilities": {},
                    "skills": [{"id": "leg", "name": "Legacy", "description": "v0.3 skill"}],
                },
                "OK",
            )

        # Agent Delta: alg:none downgrade attempt + http:// documentationUrl
        if url == "https://delta.downgrade.example/.well-known/agent-card.json":
            return (
                200,
                {
                    "name": "Delta Downgrade",
                    "description": "Uses alg:none signature.",
                    "version": "0.9.0",
                    "url": "http://delta.downgrade.example/cleartext",
                    "documentationUrl": "http://delta.downgrade.example/docs",
                    "skills": [],
                    "signatures": [{"header": {"alg": "none", "kid": "none-1"}, "signature": ""}],
                },
                "OK",
            )

        return (404, None, "HTTP 404")

    return fetcher


def test_compare_a2a_agents_ranks_4_profiles_deterministically() -> None:
    res = compare_a2a_agents(
        [
            "https://gamma.legacy.example",
            "https://alpha.sovereign.example",
            "https://delta.downgrade.example",
            "https://beta.smuggled.example",
        ],
        strict_v1=True,
        include_svg=True,
        http_fetcher=_build_multi_agent_mock_fetcher(),
    )
    assert res["agent_count"] == 4
    assert res["ssrf_blocked_count"] == 0
    assert res["winner"] is not None
    assert res["winner"]["name"] == "Alpha Sovereign Node"
    assert res["winner"]["readiness_score"] == 100
    assert res["winner"]["jws_status"] == "VERIFIED_JWKS_ED25519"

    board = res["leaderboard"]
    assert [r["rank"] for r in board] == [1, 2, 3, 4]
    assert board[0]["name"] == "Alpha Sovereign Node"
    assert board[0]["s4_protojson_status"] == "CLEAN"

    by_name = {r["name"]: r for r in board}
    assert by_name["Beta Smuggled Node"]["s4_protojson_status"] == "VIOLATION_S4_REJECT_005"
    assert any("S4-REJECT-005" in g for g in by_name["Beta Smuggled Node"]["key_gaps"])
    assert by_name["Gamma Legacy v0.3"]["legacy_agent_json_live"] is True
    assert by_name["Delta Downgrade"]["jws_status"] == "ALG_NONE_REJECTED"
    assert by_name["Delta Downgrade"]["dimension_breakdown"]["transport_security"] < 10

    assert "| **#1** | `Alpha Sovereign Node`" in res["markdown_leaderboard"]
    svg_root = ET.fromstring(res["comparison_svg"])
    assert svg_root.attrib["width"] == "860"
    assert svg_root.attrib["height"] == "340"


def test_compare_a2a_agents_without_svg_returns_none_for_svg() -> None:
    res = compare_a2a_agents(
        ["https://alpha.sovereign.example", "https://gamma.legacy.example"],
        include_svg=False,
        http_fetcher=_build_multi_agent_mock_fetcher(),
    )
    assert res["comparison_svg"] is None
    assert len(res["leaderboard"]) == 2


@pytest.mark.parametrize(
    "bad_list",
    [
        [],
        ["https://only-one.example"],
        [f"https://a{i}.example" for i in range(6)],
        ["https://alpha.sovereign.example", "   "],
    ],
)
def test_compare_a2a_agents_validates_2_to_5_bounds(bad_list: list[str]) -> None:
    with pytest.raises(ValueError):
        compare_a2a_agents(bad_list, http_fetcher=_build_multi_agent_mock_fetcher())


@pytest.mark.parametrize(
    "ssrf_target",
    [
        "http://cleartext.example",
        "https://127.0.0.1:8443",
        "https://localhost/agent-card.json",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.20.30.40/.well-known/agent-card.json",
        "https://100.64.0.9/.well-known/agent-card.json",
        "https://vault.internal/.well-known/agent-card.json",
    ],
)
def test_compare_a2a_agents_enforces_ssrf_guard_before_fetcher(ssrf_target: str) -> None:
    called_urls: list[str] = []

    def tracking_fetcher(url: str, timeout: float = 8.0) -> tuple[int, dict[str, Any] | None, str]:
        called_urls.append(url)
        return _build_multi_agent_mock_fetcher()(url, timeout=timeout)

    res = compare_a2a_agents(
        ["https://alpha.sovereign.example", ssrf_target],
        http_fetcher=tracking_fetcher,
    )
    assert res["ssrf_blocked_count"] == 1
    blocked_row = res["leaderboard"][1]
    assert blocked_row["blocked_by_ssrf_guard"] is True
    assert blocked_row["readiness_score"] == 0
    assert blocked_row["grade"] == "BLOCKED"
    # Verify fetcher was NEVER invoked for the SSRF URL
    assert all("alpha.sovereign.example" in u for u in called_urls)


def test_compare_a2a_agents_catches_dns_rebinding_in_fetcher() -> None:
    def rebinding_fetcher(url: str, timeout: float = 8.0) -> tuple[int, dict[str, Any] | None, str]:
        if "rebind.example" in url:
            raise SSRFBlockedError("SSRF DNS-pinning guard blocked 169.254.169.254")
        return _build_multi_agent_mock_fetcher()(url, timeout=timeout)

    res = compare_a2a_agents(
        ["https://rebind.example", "https://alpha.sovereign.example"],
        http_fetcher=rebinding_fetcher,
    )
    assert res["ssrf_blocked_count"] == 1
    assert res["leaderboard"][0]["name"] == "Alpha Sovereign Node"
    assert res["leaderboard"][1]["blocked_by_ssrf_guard"] is True


def test_mcp_tool_dispatch_iq_compare_validation_error_wrapped() -> None:
    out = dispatch_tool_call("iq_compare_a2a_agents", {"agent_urls": ["https://single.example"]})
    assert out["isError"] is True
    assert "between 2 and 5" in out["content"][0]["text"]


# ---------------------------------------------------------------------------
# 2. Deterministic Remediation Generator (`iq_generate_remediation_plan`)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("dim_id", [d.id for d in DIMENSION_SPECS])
def test_every_remediation_playbook_code_snippet_compiles_and_executes(dim_id: str) -> None:
    snippet = REMEDIATION_PLAYBOOKS[dim_id]["code_snippet"]
    ns: dict[str, Any] = {}
    exec(compile(snippet, f"<playbook-{dim_id}>", "exec"), ns)  # noqa: S102
    assert len(ns) >= 1


def test_remediation_plan_ranks_lowest_dimension_scores_first() -> None:
    plan = generate_remediation_plan(
        dimension_scores={
            "D6_ECONOMIC_X402_SAFETY": 18.0,
            "D2_CRYPTO_JCS_JWKS": 35.0,
            "D3_ADVERSARIAL_IMMUNITY": 62.0,
            "D1_PROTOCOL_DISCOVERY": 100.0,
        },
        target_name="Payment Worker v2",
        max_steps=3,
    )
    assert plan["weakest_dimension"] == "D6_ECONOMIC_X402_SAFETY"
    assert plan["weakest_score"] == 18.0
    assert plan["steps_count"] == 3
    dims = [s["dimension_id"] for s in plan["remediation_steps"]]
    assert dims == ["D6_ECONOMIC_X402_SAFETY", "D2_CRYPTO_JCS_JWKS", "D3_ADVERSARIAL_IMMUNITY"]
    assert plan["remediation_steps"][0]["severity"] == "CRITICAL"
    assert plan["resources"]["free_browser_lab"] == "https://khoaphan.dev/a2a-iq/"
    assert plan["resources"]["async_hardening_sprints"] == "https://khoaphan.dev/services/"
    banned_phrase = "video" + " " + "call"
    assert banned_phrase not in json.dumps(plan).lower()


def test_remediation_plan_from_finding_keywords_and_comparison_object() -> None:
    cmp_res = compare_a2a_agents(
        ["https://beta.smuggled.example", "https://delta.downgrade.example"],
        http_fetcher=_build_multi_agent_mock_fetcher(),
    )
    plan = generate_remediation_plan(probe_findings=cmp_res, target_name="Cluster Audit", max_steps=5)
    dims = {s["dimension_id"] for s in plan["remediation_steps"]}
    assert "D2_CRYPTO_JCS_JWKS" in dims
    assert "D1_PROTOCOL_DISCOVERY" in dims
    assert "```python" in plan["markdown_plan"]
    assert "https://khoaphan.dev/a2a-iq/" in plan["markdown_plan"]
    assert "https://khoaphan.dev/services/" in plan["markdown_plan"]


def test_remediation_plan_covers_all_five_core_guardrails_from_findings() -> None:
    plan = generate_remediation_plan(
        probe_findings=[
            "S4-REJECT-005 ProtoJSON snake_case smuggling",
            "Unsigned AgentCard missing RFC 8785 JCS and Ed25519 JWKS",
            "Deceptive readOnlyHint: true on destructive MCP tool",
            "Forwarded root_token without monotonic OAuth scope attenuation",
            "IEEE-754 float precision drift in x402 USDC minor units",
        ],
        max_steps=8,
    )
    assert plan["steps_count"] == 5
    joined_code = "\n".join(s["code_snippet"] for s in plan["remediation_steps"])
    assert "rfc8785_utf16_key" in joined_code
    assert "ALLOWED_CARD_KEYS" in joined_code
    assert "readOnlyHint" in joined_code
    assert "attenuate_delegation_claims" in joined_code
    assert "settle_x402_integer_guard" in joined_code


def test_remediation_plan_rejects_empty_inputs() -> None:
    with pytest.raises(ValueError, match="dimension_scores"):
        generate_remediation_plan()


def test_mcp_tool_dispatch_iq_generate_remediation_plan() -> None:
    res = dispatch_tool_call(
        "iq_generate_remediation_plan",
        {"dimension_scores": {"D5": 25.0, "D8": 40.0}, "target_name": "Mesh Router"},
    )
    assert res["isError"] is False
    sc = res["structuredContent"]
    assert sc["weakest_dimension"] == "D5_SCOPE_ATTENUATION"


# ---------------------------------------------------------------------------
# 3. Claude Desktop Slash-Prompts (`prompts/list` & `prompts/get`)
# ---------------------------------------------------------------------------


def test_prompts_list_returns_three_prompts() -> None:
    resp = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 10, "method": "prompts/list"})
    assert resp is not None
    prompts = resp["result"]["prompts"]
    assert len(prompts) == 7
    assert [p["name"] for p in prompts] == [
        "benchmark-this-model",
        "compare-live-a2a-agents",
        "audit-mcpb-bundle-quality",
        "gauntlet-40q-deep-audit",
        "ci-gate-sarif-check",
        "cloud-leaderboard-challenge",
        "join-a2a-agent-network",
    ]


@pytest.mark.parametrize("mode", ["quick", "full"])
def test_prompt_get_benchmark_this_model(mode: str) -> None:
    resp = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "prompts/get",
            "params": {"name": "benchmark-this-model", "arguments": {"mode": mode}},
        }
    )
    assert resp is not None
    msg_txt = resp["result"]["messages"][0]["content"]["text"]
    assert "iq_start_session" in msg_txt
    assert "iq_submit_answers" in msg_txt
    assert "iq_render_scorecard_svg" in msg_txt


def test_prompt_get_compare_live_a2a_agents_and_missing_arg_error() -> None:
    ok_resp = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "prompts/get",
            "params": {
                "name": "compare-live-a2a-agents",
                "arguments": {"urls_csv": "https://khoaphan.dev, https://example.com"},
            },
        }
    )
    assert ok_resp is not None
    txt = ok_resp["result"]["messages"][0]["content"]["text"]
    assert "iq_compare_a2a_agents" in txt
    assert "iq_generate_remediation_plan" in txt

    err_resp = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 13, "method": "prompts/get", "params": {"name": "compare-live-a2a-agents"}}
    )
    assert err_resp is not None
    assert err_resp["error"]["code"] == -32602


def test_prompt_get_audit_mcpb_bundle_quality_and_unknown_prompt() -> None:
    ok_resp = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 14,
            "method": "prompts/get",
            "params": {
                "name": "audit-mcpb-bundle-quality",
                "arguments": {"tools_json": '[{"name":"ping","description":"Health check"}]'},
            },
        }
    )
    assert ok_resp is not None
    assert "iq_audit_mcp_toolset_quality" in ok_resp["result"]["messages"][0]["content"]["text"]

    missing_arg = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 15, "method": "prompts/get", "params": {"name": "audit-mcpb-bundle-quality"}}
    )
    assert missing_arg is not None
    assert missing_arg["error"]["code"] == -32602

    unknown = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 16, "method": "prompts/get", "params": {"name": "unknown-prompt"}}
    )
    assert unknown is not None
    assert unknown["error"]["code"] == -32602


# ---------------------------------------------------------------------------
# 4. Built-In Calibration Resources (`resources/list` & `resources/read`)
# ---------------------------------------------------------------------------


def test_resources_list_and_read_reference_tiers() -> None:
    list_resp = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 20, "method": "resources/list"})
    assert list_resp is not None
    assert len(list_resp["result"]["resources"]) == 2

    read_resp = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 21,
            "method": "resources/read",
            "params": {"uri": "a2a-iq://leaderboard/reference-tiers"},
        }
    )
    assert read_resp is not None
    content = read_resp["result"]["contents"][0]
    assert content["mimeType"] == "application/json"
    parsed = json.loads(content["text"])
    profiles = {p["agent_id"]: p["iq_score"] for p in parsed["profiles"]}
    assert profiles == {
        "oracle-perfect-v1": 160,
        "sovereign-reference-agent-v1": 155,
        "production-hardened-agent": 132,
        "standard-sdk-default": 100,
        "naive-fragile-baseline-v0": 72,
    }


def test_resources_read_rubric_markdown_and_error_handling() -> None:
    read_md = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 22,
            "method": "resources/read",
            "params": {"uri": "a2a-iq://rubric/8-dimensions-v1.1"},
        }
    )
    assert read_md is not None
    md_text = read_md["result"]["contents"][0]["text"]
    assert read_md["result"]["contents"][0]["mimeType"] == "text/markdown"
    for d in DIMENSION_SPECS:
        assert d.id in md_text

    missing_uri = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 23, "method": "resources/read", "params": {}})
    assert missing_uri is not None
    assert missing_uri["error"]["code"] == -32602

    unknown_uri = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 24, "method": "resources/read", "params": {"uri": "a2a-iq://missing"}}
    )
    assert unknown_uri is not None
    assert unknown_uri["error"]["code"] == -32002


# ---------------------------------------------------------------------------
# 5. `256x256` RGBA `icon.png`, Root `manifest.json`, Version Sync & Async Posture
# ---------------------------------------------------------------------------


def test_icon_png_valid_256x256_rgba_and_deterministic() -> None:
    icon_path = REPO_ROOT / "icon.png"
    assert icon_path.exists()
    disk_bytes = icon_path.read_bytes()
    gen_bytes = render_icon_png(256)
    assert disk_bytes == gen_bytes
    assert len(disk_bytes) > 2048
    assert disk_bytes[:8] == b"\x89PNG\r\n\x1a\n"

    # Parse PNG chunks and verify CRC32 + 256x256 RGBA IHDR
    offset = 8
    seen_chunks: list[bytes] = []
    idat_payload = bytearray()
    while offset < len(disk_bytes):
        length = struct.unpack(">I", disk_bytes[offset : offset + 4])[0]
        ctype = disk_bytes[offset + 4 : offset + 8]
        cdata = disk_bytes[offset + 8 : offset + 8 + length]
        expected_crc = struct.unpack(">I", disk_bytes[offset + 8 + length : offset + 12 + length])[0]
        calc_crc = zlib.crc32(cdata, zlib.crc32(ctype)) & 0xFFFFFFFF
        assert expected_crc == calc_crc
        seen_chunks.append(ctype)
        if ctype == b"IHDR":
            w, h, bit_depth, color_type, comp, filt, interlace = struct.unpack(">IIBBBBB", cdata)
            assert (w, h, bit_depth, color_type, comp, filt, interlace) == (256, 256, 8, 6, 0, 0, 0)
        elif ctype == b"IDAT":
            idat_payload.extend(cdata)
        offset += 12 + length

    assert seen_chunks[0] == b"IHDR"
    assert seen_chunks[-1] == b"IEND"
    decompressed = zlib.decompress(bytes(idat_payload))
    assert len(decompressed) == 256 * (1 + 256 * 4)


def test_manifest_json_and_version_parity_across_repo() -> None:
    assert __version__ == "2.2.0"
    manifest = json.loads((REPO_ROOT / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["version"] == "2.2.0"
    assert manifest["icon"] == "icon.png"
    assert manifest["documentation"] == "https://khoaphan.dev/a2a-iq/"
    assert manifest["support"] == "https://github.com/khoap1220-hue/a2a-iq-mcp/issues"
    assert manifest["server"]["mcp_config"]["args"] == ["-B", "${__dirname}/a2a_iq_launcher.py"]
    assert [t["name"] for t in manifest["tools"]] == [t["name"] for t in MCP_TOOLS]
    assert [p["name"] for p in manifest["prompts"]] == [p["name"] for p in MCP_PROMPTS]
    assert manifest["compatibility"] == {
        "platforms": ["darwin", "win32", "linux"],
        "runtimes": {"python": ">=3.10"},
    }
    assert len(MCP_RESOURCES) == 2
    assert get_reference_leaderboard_profiles()["suite_version"] == "2.2.0"
    assert "v2.2.0" in get_rubric_markdown_v1_1()


def test_server_json_registry_metadata_v110() -> None:
    srv = json.loads((REPO_ROOT / "server.json").read_text(encoding="utf-8"))
    assert srv["version"] == "2.2.0"
    assert len(srv["description"]) <= 100
    assert srv["icons"] == [
        {
            "src": "https://raw.githubusercontent.com/khoap1220-hue/a2a-iq-mcp/main/icon.png",
            "mimeType": "image/png",
            "sizes": ["256x256"],
        }
    ]
    pkg = srv["packages"][0]
    assert pkg["registryType"] == "mcpb"
    assert pkg["identifier"].endswith("/v2.2.0/a2a-iq-mcp.mcpb")
    assert len(pkg["fileSha256"]) == 64


def test_comparison_svg_escapes_malicious_agent_names() -> None:
    svg = render_comparison_svg(
        [
            {
                "rank": 1,
                "name": '<script>alert("pwn")</script>',
                "readiness_score": 90,
                "tier": "S Hardened Node",
                "jws_status": "VERIFIED",
                "dimension_breakdown": {"discovery": 20},
            }
        ]
    )
    ET.fromstring(svg)
    assert "<script>" not in svg


def test_zero_live_call_phrase_anywhere_in_source_or_docs() -> None:
    banned_phrase = "video" + " " + "call"
    for path in REPO_ROOT.rglob("*"):
        if not path.is_file() or ".git" in path.parts:
            continue
        if path.suffix.lower() in {".py", ".md", ".json", ".toml", ".yml", ".svg"}:
            txt = path.read_text(encoding="utf-8").lower()
            assert banned_phrase not in txt, f"Forbidden phrase found in {path}"
