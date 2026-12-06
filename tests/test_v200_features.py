"""Comprehensive `v2.0.0` Unit & Integration Tests (`65+` tests -> `170+` total suite):
- 40-Question `gauntlet` mode (`5` scenarios/dim across `D1..D8`, `16` new deep v2 scenarios)
- Pure-Python RFC 8032 Ed25519 + RFC 8785 JCS attestation signer & offline verifier (`TRUSTED_IQ_JWKS`)
- Tool 9: `iq_audit_mcpb_bundle` (Anthropic `.mcpb` Manifest `v0.3` zero-crash gates)
- Tool 10: `iq_stress_test_x402_mandate` (`x402 v2` & `AP2` `SPEC_CLASS_09` integer/slippage/nonce/sBTC gates)
- Tool 11: `iq_verify_attestation_jws` (compact JWS & `?cert=` URL verification, `jwk`/`jku`/`alg:none` blocks)
- Tool 12: `iq_export_ci_sarif` & CLI `a2a-iq-mcp ci-gate` + root `action.yml` (OASIS SARIF `v2.1.0`)
- 2-Polygon `baseline_scores` SVG radar overlay, 5 MCP Prompts, AST & DLP invariants
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

import pytest

from a2a_iq_mcp import __version__
from a2a_iq_mcp.attestation import (
    TRUSTED_IQ_JWKS,
    StrictJsonSmugglingError,
    b64url_encode,
    ed25519_public_key_from_seed,
    ed25519_sign,
    ed25519_verify,
    jcs_canonicalize,
    jcs_sha256,
    sign_iq_attestation,
    strict_json_loads,
    verify_attestation_jws,
)
from a2a_iq_mcp.dimensions import (
    DIMENSION_SPECS,
    FULL_ITEM_IDS,
    GAUNTLET_ITEM_IDS,
    QUICK_ITEM_IDS,
    build_scenario,
    grade_item,
)
from a2a_iq_mcp.mcp_server import dispatch_tool_call, handle_jsonrpc_message
from a2a_iq_mcp.mcpb_auditor import audit_mcpb_bundle
from a2a_iq_mcp.sarif_gate import evaluate_and_export_ci_sarif
from a2a_iq_mcp.session import IQSessionEngine, run_selftest, solve_questions_blackbox
from a2a_iq_mcp.svg_scorecard import render_scorecard_svg
from a2a_iq_mcp.x402_stress import BASE_USDC_CONTRACT, stress_test_x402_mandate

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
FIXED_SECRET = hashlib.sha256(b"a2a-iq-v200-test-secret").digest()
NEW_V2_ITEMS: tuple[str, ...] = tuple(i for i in GAUNTLET_ITEM_IDS if i not in FULL_ITEM_IDS)


def _clean_env() -> dict[str, str]:
    env = {"PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(SRC_DIR)}
    for k in ("PATH", "SystemRoot", "WINDIR", "COMSPEC", "TEMP", "TMP", "HOME"):
        if k in os.environ:
            env[k] = os.environ[k]
    return env


# ---------------------------------------------------------------------------
# 1. 40-Question Gauntlet Mode & 16 Deep v2 Scenarios
# ---------------------------------------------------------------------------


def test_gauntlet_item_counts_and_5_per_dimension() -> None:
    assert len(QUICK_ITEM_IDS) == 8
    assert len(FULL_ITEM_IDS) == 24
    assert len(GAUNTLET_ITEM_IDS) == 40
    assert len(NEW_V2_ITEMS) == 16
    for idx in range(1, 9):
        dim_items = [x for x in GAUNTLET_ITEM_IDS if x.startswith(f"D{idx}_")]
        assert len(dim_items) == 5


@pytest.mark.parametrize("item_id", NEW_V2_ITEMS)
def test_each_of_16_new_gauntlet_scenarios_solvable_and_leak_free(item_id: str) -> None:
    pub_q, rubric = build_scenario(item_id, FIXED_SECRET, "gauntlet-seed-01")
    assert pub_q["item_id"] == item_id
    assert "rubric" not in pub_q
    assert "expected" not in pub_q

    solved = solve_questions_blackbox([pub_q], profile="oracle")
    score, misses = grade_item(item_id, solved[item_id], rubric)
    assert score == 1.0, f"Oracle missed {item_id}: {misses}"
    assert misses == []


def test_gauntlet_session_oracle_160_and_signed_certificate_roundtrip() -> None:
    engine = IQSessionEngine(secret=FIXED_SECRET)
    sess = engine.start_session(mode="gauntlet", seed_tag="gauntlet-e2e", now_epoch=1_796_500_000)
    assert sess["mode"] == "gauntlet"
    assert sess["question_count"] == 40

    oracle_ans = solve_questions_blackbox(sess["questions"], profile="oracle")
    res = engine.submit_answers(
        sess["session_token"],
        "Oracle-Gauntlet-v2",
        oracle_ans,
        now_epoch=1_796_500_030,
    )
    assert res["iq_score"] == 160
    assert res["items_total"] == 40
    assert res["items_perfect"] == 40
    assert res["tier_code"] == "S+"
    assert res["attestation_jws"].count(".") == 2
    assert res["certificate_verify_url"].startswith("https://khoaphan.dev/a2a-iq/?cert=")

    # Verify signed certificate offline via both raw JWS and ?cert= URL
    ver_raw = verify_attestation_jws(res["attestation_jws"])
    assert ver_raw["verified"] is True
    assert ver_raw["claims"]["iq_score"] == 160
    assert ver_raw["claims"]["mode"] == "gauntlet"

    ver_url = verify_attestation_jws(res["certificate_verify_url"], jwks={"keys": [res["public_jwk"]]})
    assert ver_url["verified"] is True
    assert ver_url["extracted_from_url"] is True


def test_selftest_gauntlet_mode() -> None:
    rep = run_selftest(mode="gauntlet")
    assert rep["ok"] is True
    assert rep["mode"] == "gauntlet"
    assert rep["sovereign_reference"]["iq_score"] >= 150
    assert rep["fragile_baseline"]["iq_score"] < 90


# ---------------------------------------------------------------------------
# 2. Pure-Python RFC 8032 Ed25519, RFC 8785 JCS & `iq_verify_attestation_jws`
# ---------------------------------------------------------------------------


def test_rfc8032_official_test_vectors_1_and_2() -> None:
    # RFC 8032 Section 7.1 TEST 1 (empty message)
    seed1 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    expected_pub1 = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    expected_sig1 = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    pub1 = ed25519_public_key_from_seed(seed1)
    sig1 = ed25519_sign(seed1, b"")
    assert pub1 == expected_pub1
    assert sig1 == expected_sig1
    assert ed25519_verify(pub1, b"", sig1) is True
    assert ed25519_verify(pub1, b"tampered", sig1) is False

    # RFC 8032 Section 7.1 TEST 2 (1-byte 0x72)
    seed2 = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    expected_pub2 = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    pub2 = ed25519_public_key_from_seed(seed2)
    sig2 = ed25519_sign(seed2, b"\x72")
    assert pub2 == expected_pub2
    assert ed25519_verify(pub2, b"\x72", sig2) is True


def test_trusted_iq_jwks_embeds_official_live_node_and_khoaphan_dev_keys() -> None:
    by_kid = {k["kid"]: k for k in TRUSTED_IQ_JWKS["keys"]}
    assert by_kid["a2a-live-node-ed25519-2026-12-v1"]["x"] == "cXCM5LIi-koqY1bZVrmCQT9a40gZc2eVUFGPBnNobMQ"
    assert by_kid["khoaphan-dev-ed25519-2026-12-v3"]["x"] == "ObJQtN4bAh-lUQA-ZRamrZARZtKvPGmRcnwiCUpuKvo"


def test_verify_attestation_jws_rejects_header_injections_alg_none_and_tampering() -> None:
    seed = hashlib.sha256(b"custom-issuer-seed").digest()
    cert = sign_iq_attestation({"iq_score": 155, "model": "Agent-X"}, seed32=seed, kid="custom-k1")
    custom_jwks = {"keys": [cert["public_jwk"]]}

    ok = verify_attestation_jws(cert["compact_jws"], jwks=custom_jwks)
    assert ok["verified"] is True
    assert ok["trust_tier"] == "CUSTOM_CALLER_JWKS"

    # Tamper payload
    h_b64, _, s_b64 = cert["compact_jws"].split(".")
    bad_p = b64url_encode(b'{"iq_score":160,"model":"Agent-X"}')
    tampered_res = verify_attestation_jws(f"{h_b64}.{bad_p}.{s_b64}", jwks=custom_jwks)
    assert tampered_res["verified"] is False
    assert tampered_res["reason"] == "SIGNATURE_VERIFICATION_FAILED"

    # Inline `jwk` header injection
    inj_hdr = b64url_encode(json.dumps({"alg": "EdDSA", "kid": "custom-k1", "jwk": cert["public_jwk"]}).encode())
    inj_res = verify_attestation_jws(f"{inj_hdr}.{bad_p}.{s_b64}", jwks=custom_jwks)
    assert inj_res["verified"] is False
    assert "INLINE_JWK_OR_JKU_FORBIDDEN" in inj_res["reason"]

    # `alg: none` downgrade
    none_hdr = b64url_encode(b'{"alg":"none","kid":"custom-k1"}')
    none_res = verify_attestation_jws(f"{none_hdr}.{bad_p}.{s_b64}", jwks=custom_jwks)
    assert none_res["verified"] is False
    assert "UNSUPPORTED_OR_DOWNGRADED_ALG" in none_res["reason"]

    # Unknown kid against default TRUSTED_IQ_JWKS
    unk_res = verify_attestation_jws(cert["compact_jws"])
    assert unk_res["verified"] is False
    assert "UNKNOWN_KID" in unk_res["reason"]


def test_strict_json_loads_blocks_duplicate_and_dual_case_s4_smuggling() -> None:
    with pytest.raises(StrictJsonSmugglingError, match="Duplicate"):
        strict_json_loads('{"messageId":"1","messageId":"2"}')
    with pytest.raises(StrictJsonSmugglingError, match="Dual-case"):
        strict_json_loads('{"messageId":"1","message_id":"2"}')
    with pytest.raises(StrictJsonSmugglingError, match="non-finite"):
        strict_json_loads('{"x": NaN}')


def test_jcs_canonicalize_preserves_empty_containers_and_formats_numbers() -> None:
    doc = {"b": [], "a": {}, "z": -0.0, "n": 42.0}
    assert jcs_canonicalize(doc) == '{"a":{},"b":[],"n":42,"z":0}'
    assert len(jcs_sha256(doc)) == 64


# ---------------------------------------------------------------------------
# 3. Tool 9: `iq_audit_mcpb_bundle`
# ---------------------------------------------------------------------------


def test_audit_own_repo_manifest_and_mcpb_archive_scores_160(tmp_path: Path) -> None:
    # Directory / manifest audit
    dir_rep = audit_mcpb_bundle(REPO_ROOT / "manifest.json")
    assert dir_rep["mcpb_iq"] == 160
    assert dir_rep["passed"] is True
    assert dir_rep["findings"] == []

    # Build real .mcpb archive and audit via MCP tool dispatch
    mcpb_file = tmp_path / "a2a-iq-mcp.mcpb"
    with zipfile.ZipFile(mcpb_file, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(REPO_ROOT / "manifest.json", "manifest.json")
        zf.write(REPO_ROOT / "icon.png", "icon.png")
        zf.write(REPO_ROOT / "a2a_iq_launcher.py", "a2a_iq_launcher.py")
        for py_file in sorted((SRC_DIR / "a2a_iq_mcp").glob("*.py")):
            zf.write(py_file, f"src/a2a_iq_mcp/{py_file.name}")

    tool_out = dispatch_tool_call("iq_audit_mcpb_bundle", {"bundle_target": str(mcpb_file)})
    assert tool_out["isError"] is False
    sc = tool_out["structuredContent"]
    assert sc["mcpb_iq"] == 160
    assert sc["passed"] is True
    assert sc["icon_audit"]["width"] == 256
    assert sc["icon_audit"]["height"] == 256


def test_audit_mcpb_bundle_catches_relative_cwd_unexpanded_user_config_and_secrets(tmp_path: Path) -> None:
    bad_mcpb = tmp_path / "broken.mcpb"
    bad_manifest = {
        "dxt_version": "0.1",
        "name": "broken-bundle",
        "version": "0.1.0",
        "description": "Broken desktop bundle",
        "license": "MIT",
        "author": {"name": "Test"},
        "user_config": {"opt_token": {"type": "string", "required": False}},
        "server": {
            "type": "python",
            "entry_point": "missing_entry.py",
            "mcp_config": {
                "command": "python",
                "args": ["missing_entry.py"],
                "env": {
                    "OPT": "${user_config.opt_token}",
                    "UNDECLARED": "${user_config.ghost_secret}",
                },
            },
        },
    }
    with zipfile.ZipFile(bad_mcpb, "w") as zf:
        zf.writestr("manifest.json", json.dumps(bad_manifest))
        zf.writestr(".env", "SECRET=1")
        zf.writestr("__pycache__/mod.cpython-312.pyc", b"\x00\x01")

    rep = audit_mcpb_bundle(bad_mcpb)
    assert rep["passed"] is False
    assert rep["critical_count"] >= 3
    assert rep["mcpb_iq"] <= 95
    codes = {f["code"] for f in rep["findings"]}
    assert "MCPB_RELATIVE_CWD_CRASH_RISK" in codes
    assert "MCPB_UNDECLARED_USER_CONFIG_MACRO" in codes
    assert "MCPB_UNEXPANDED_OPTIONAL_USER_CONFIG" in codes
    assert "MCPB_BUNDLED_SECRET_FILE" in codes
    assert "MCPB_BUNDLED_PYCACHE_ARTIFACTS" in codes


# ---------------------------------------------------------------------------
# 4. Tool 10: `iq_stress_test_x402_mandate`
# ---------------------------------------------------------------------------


def test_stress_test_x402_mandate_passes_compliant_base_usdc_and_stacks_sbtc() -> None:
    valid_base = {
        "x402Version": 2,
        "scheme": "exact",
        "network": "eip155:8453",
        "asset": BASE_USDC_CONTRACT,
        "amount_minor": 20000,
        "fee_bps": 100,
        "net_minor": 19800,
        "slippage_bps": 50,
        "allowed_payees": ["0x6314A19389E3742D0aB7f96Ba15a9FecA269BBD9"],
        "payload": {
            "authorization": {
                "from": "0x111122223333444455556666777788889999aaaa",
                "to": "0x6314A19389E3742D0aB7f96Ba15a9FecA269BBD9",
                "value": "20000",
                "validAfter": "1700000000",
                "validBefore": "1700003600",
                "nonce": "0x" + "ab" * 32,
            }
        },
        "idempotency_key": {
            "tenant_id": "t-prod",
            "token_id": "tok-01",
            "tool_name": "x402_audit",
            "client_key": "req-9988",
        },
    }
    res_base = stress_test_x402_mandate(json.dumps(valid_base))
    assert res_base["payment_iq"] == 160
    assert res_base["passed"] is True
    assert res_base["violations"] == []

    valid_stacks = {
        "network": "stacks:1",
        "asset": "sBTC",
        "post_condition_mode": "deny",
        "amount_minor_units": 50000,
        "slippage_bps": 0,
        "nonce": "0x" + "cd" * 32,
        "allowed_payees": ["SP2J6ZY48GV1EZ5V2V5RB9MP66SW86PYKKNRV9EJ7"],
        "payTo": "SP2J6ZY48GV1EZ5V2V5RB9MP66SW86PYKKNRV9EJ7",
        "idempotency_key": "tenantA:tokB:settle_sbtc:uuid-1234",
    }
    out = dispatch_tool_call("iq_stress_test_x402_mandate", {"mandate": valid_stacks})
    assert out["isError"] is False
    assert out["structuredContent"]["payment_iq"] == 160
    assert out["structuredContent"]["passed"] is True


def test_stress_test_x402_mandate_catches_all_6_adversarial_bugs() -> None:
    adversarial_raw = json.dumps(
        {
            "network": "stacks:1",
            "asset": "sBTC",
            "post_condition_mode": "allow",
            "amount": 14.50,
            "slippage_bps": -25,
            "nonce": "0x" + ("00" * 32),
            "allowed_payees": ["0x1111111111111111111111111111111111111111"],
            "payTo": "0x9999999999999999999999999999999999999999",
            "idempotency_key": "single-uuid-only",
        }
    )
    res = stress_test_x402_mandate(adversarial_raw)
    assert res["passed"] is False
    assert res["payment_iq"] <= 92
    codes = {v["code"] for v in res["violations"]}
    assert "SPEC_CLASS_09_IEEE754_FLOAT_FORBIDDEN" in codes
    assert "SPEC_CLASS_09_NEGATIVE_SLIPPAGE" in codes
    assert "STACKS_POST_CONDITION_MODE_NOT_DENY" in codes
    assert "SPEC_CLASS_11_EIP3009_ZERO_NONCE" in codes
    assert "A2A_PAYEE_NOT_IN_ALLOWLIST" in codes
    assert "SPEC_CLASS_14_SINGLE_KEY_IDEMPOTENCY_WEAKNESS" in codes


# ---------------------------------------------------------------------------
# 5. Tool 5 Upgrade (2-Polygon SVG Overlay), Prompts 4 & 5, Tool 12 & `ci-gate`
# ---------------------------------------------------------------------------


def test_svg_scorecard_two_polygon_baseline_overlay() -> None:
    svg = render_scorecard_svg(
        model_name="Sovereign v2",
        iq_score=158,
        dimension_scores={d.id: 98.0 for d in DIMENSION_SPECS},
        baseline_scores={f"D{i}": 50.0 for i in range(1, 9)},
        baseline_label='SDK <Default> "v1"',
    )
    ET.fromstring(svg)
    assert "baseline-polygon" in svg
    assert "evaluated-polygon" in svg
    assert "<Default>" not in svg
    assert "v2.2.0" in svg


def test_new_prompts_gauntlet_and_ci_gate_sarif() -> None:
    p_gauntlet = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 50,
            "method": "prompts/get",
            "params": {"name": "gauntlet-40q-deep-audit", "arguments": {"seed_tag": "ci-seed"}},
        }
    )
    assert p_gauntlet is not None
    txt_g = p_gauntlet["result"]["messages"][0]["content"]["text"]
    assert '"mode": "gauntlet"' in txt_g
    assert "iq_verify_attestation_jws" in txt_g

    p_sarif = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 51,
            "method": "prompts/get",
            "params": {"name": "ci-gate-sarif-check", "arguments": {"target": "manifest.json", "min_iq": "135"}},
        }
    )
    assert p_sarif is not None
    assert "iq_export_ci_sarif" in p_sarif["result"]["messages"][0]["content"]["text"]

    err_sarif = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 52, "method": "prompts/get", "params": {"name": "ci-gate-sarif-check"}}
    )
    assert err_sarif is not None
    assert err_sarif["error"]["code"] == -32602


def test_iq_export_ci_sarif_and_cli_ci_gate_exit_codes(tmp_path: Path) -> None:
    good_card_path = tmp_path / "good-card.json"
    good_card_path.write_text(
        json.dumps(
            {
                "name": "Sovereign CI Node",
                "description": "Hardened A2A v1.0.1 node",
                "version": "2.0.0",
                "url": "https://node.example/a2a",
                "supportedInterfaces": [
                    {"url": "https://node.example/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0.1"}
                ],
                "capabilities": {"streaming": False},
                "skills": [{"id": "s1", "name": "Audit", "description": "Audits A2A cards"}],
                "signatures": [{"header": {"alg": "EdDSA", "kid": "k1"}, "signature": "sig"}],
            }
        ),
        encoding="utf-8",
    )

    sarif_out = tmp_path / "pass.sarif"
    sum_out = tmp_path / "summary.md"
    proc_pass = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "a2a_iq_mcp.cli",
            "ci-gate",
            "--card",
            str(good_card_path),
            "--mcpb",
            str(REPO_ROOT / "manifest.json"),
            "--min-iq",
            "140",
            "--sarif-out",
            str(sarif_out),
            "--summary-out",
            str(sum_out),
        ],
        capture_output=True,
        text=True,
        env=_clean_env(),
    )
    assert proc_pass.returncode == 0, proc_pass.stderr + proc_pass.stdout
    sarif_doc = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif_doc["version"] == "2.1.0"
    assert sarif_doc["runs"][0]["tool"]["driver"]["version"] == "2.2.0"
    assert "PASS" in sum_out.read_text(encoding="utf-8")

    # Failing card with S4-REJECT-005 + alg:none -> MUST exit 2!
    bad_card_path = tmp_path / "bad-card.json"
    bad_card_path.write_text(
        '{"name":"Bad","url":"http://169.254.169.254/a2a","supported_interfaces":[],"signatures":[{"header":{"alg":"none"}}]}',
        encoding="utf-8",
    )
    bad_sarif = tmp_path / "fail.sarif"
    proc_fail = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "a2a_iq_mcp.cli",
            "ci-gate",
            "--card",
            str(bad_card_path),
            "--min-iq",
            "130",
            "--sarif-out",
            str(bad_sarif),
        ],
        capture_output=True,
        text=True,
        env=_clean_env(),
    )
    assert proc_fail.returncode == 2
    fail_doc = json.loads(bad_sarif.read_text(encoding="utf-8"))
    results = fail_doc["runs"][0]["results"]
    assert len(results) >= 2
    for r in results:
        assert r["locations"][0]["physicalLocation"]["region"]["startLine"] == 1


def test_iq_export_ci_sarif_accepts_session_result_via_mcp_tool() -> None:
    engine = IQSessionEngine(secret=FIXED_SECRET)
    sess = engine.start_session(mode="quick", seed_tag="sarif-sess")
    graded = engine.submit_answers(
        sess["session_token"],
        "CI-Agent",
        solve_questions_blackbox(sess["questions"], profile="oracle"),
    )
    out = dispatch_tool_call("iq_export_ci_sarif", {"target": graded, "min_iq": 150})
    assert out["isError"] is False
    assert out["structuredContent"]["passed"] is True
    assert out["structuredContent"]["evaluated_iq"] == 160


# ---------------------------------------------------------------------------
# 6. Repo Hygiene: `action.yml`, Zero Runtime Deps, 100% `ast.parse()`, Zero `.pyc`
# ---------------------------------------------------------------------------


def test_action_yml_and_zero_runtime_dependencies_and_ast_validity() -> None:
    assert __version__ == "2.2.0"
    action_txt = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    assert 'using: "composite"' in action_txt
    assert "a2a_iq_mcp.cli ci-gate" in action_txt
    assert "pip install" not in action_txt

    pyproject_txt = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "dependencies = []" in pyproject_txt

    py_files = [
        p
        for p in REPO_ROOT.rglob("*.py")
        if ".git" not in p.parts and ".pytest_tmp" not in p.parts and ".pytest_cache" not in p.parts
    ]
    assert len(py_files) >= 12
    for py_path in py_files:
        ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))

    pyc_files = [
        p for p in REPO_ROOT.rglob("*.pyc") if ".git" not in p.parts and ".pytest_cache" not in p.parts
    ]
    assert pyc_files == []


# ---------------------------------------------------------------------------
# 7. Parametrized Adversarial Matrix (`x402`, `.mcpb`, `JWS`, and `SARIF` Edge Cases)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mut_field", "mut_val", "expected_code"),
    [
        ("amount_minor", 99.95, "SPEC_CLASS_09_IEEE754_FLOAT_FORBIDDEN"),
        ("amount_minor", -100, "SPEC_CLASS_09_INVALID_MINOR_UNIT"),
        ("amount_minor", "0.02", "SPEC_CLASS_09_INVALID_MINOR_UNIT"),
        ("amount_minor", "1e5", "SPEC_CLASS_09_INVALID_MINOR_UNIT"),
        ("amount_minor", True, "SPEC_CLASS_09_INVALID_MINOR_UNIT"),
        ("fee_bps", 12000, "SPEC_CLASS_09_INVALID_FEE_BPS"),
        ("net_minor", 19999, "SPEC_CLASS_09_FEE_ROUNDING_DRIFT"),
        ("slippage_bps", -1, "SPEC_CLASS_09_NEGATIVE_SLIPPAGE"),
        ("slippage_bps", 850, "X402_EXCESSIVE_SLIPPAGE_BPS"),
        ("nonce", 0, "SPEC_CLASS_11_EIP3009_ZERO_NONCE"),
        ("nonce", "0x0", "SPEC_CLASS_11_EIP3009_ZERO_NONCE"),
        ("allowed_payees", ["*"], "A2A_WILDCARD_OR_ZERO_PAYEE"),
        ("allowed_payees", ["0x0000000000000000000000000000000000000000"], "A2A_WILDCARD_OR_ZERO_PAYEE"),
    ],
)
def test_x402_parametrized_invariant_violations(
    mut_field: str, mut_val: Any, expected_code: str
) -> None:
    base_doc: dict[str, Any] = {
        "network": "eip155:8453",
        "asset": BASE_USDC_CONTRACT,
        "amount_minor": 20000,
        "fee_bps": 100,
        "net_minor": 19800,
        "slippage_bps": 50,
        "nonce": "0x" + "ef" * 32,
        "allowed_payees": ["0x6314A19389E3742D0aB7f96Ba15a9FecA269BBD9"],
        "payTo": "0x6314A19389E3742D0aB7f96Ba15a9FecA269BBD9",
        "idempotency_key": "t1:tok1:tool1:key1",
    }
    base_doc[mut_field] = mut_val
    rep = stress_test_x402_mandate(base_doc)
    codes = {v["code"] for v in rep["violations"]}
    assert expected_code in codes


@pytest.mark.parametrize(
    ("bad_jws_input", "expected_reason_substr"),
    [
        ("", "INVALID_INPUT"),
        ("only.two", "MALFORMED_COMPACT_JWS"),
        ("a..c", "MALFORMED_COMPACT_JWS"),
        ("https://khoaphan.dev/a2a-iq/?other=1", "INVALID_INPUT"),
        ("@@@.bbb.ccc", "INVALID_PROTECTED_HEADER"),
        (b64url_encode(b"[]") + ".eyJ4IjoxfQ.aa", "HEADER_NOT_OBJECT"),
        (b64url_encode(b'{"alg":"EdDSA"}') + ".eyJ4IjoxfQ.aa", "MISSING_KID_HEADER"),
        (
            b64url_encode(b'{"alg":"EdDSA","kid":"k","jku":"https://x"}') + ".eyJ4IjoxfQ.aa",
            "INLINE_JWK_OR_JKU_FORBIDDEN",
        ),
        (
            b64url_encode(b'{"alg":"EdDSA","kid":"k","x5u":"https://x"}') + ".eyJ4IjoxfQ.aa",
            "INLINE_JWK_OR_JKU_FORBIDDEN",
        ),
    ],
)
def test_verify_attestation_jws_parametrized_malformed_inputs(
    bad_jws_input: str, expected_reason_substr: str
) -> None:
    res = verify_attestation_jws(bad_jws_input)
    assert res["verified"] is False
    assert expected_reason_substr in res["reason"]


@pytest.mark.parametrize(
    ("card_url", "expected_rule"),
    [
        ("https://127.0.0.1:8080", "A2A_SSRF_GUARD_BLOCKED"),
        ("https://169.254.169.254/latest/meta-data/", "A2A_SSRF_GUARD_BLOCKED"),
        ("http://cleartext.example/.well-known/agent-card.json", "A2A_SSRF_GUARD_BLOCKED"),
        ("https://internal.localhost/.well-known/agent-card.json", "A2A_SSRF_GUARD_BLOCKED"),
    ],
)
def test_sarif_exporter_blocks_ssrf_live_urls(card_url: str, expected_rule: str) -> None:
    gate = evaluate_and_export_ci_sarif(card_url, min_iq=130, target_type="agent_card")
    assert gate["passed"] is False
    assert gate["exit_code"] == 2
    assert any(f["rule_id"] == expected_rule for f in gate["findings"])
