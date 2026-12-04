"""Deterministic Code-Level Remediation Planner (`iq_generate_remediation_plan`).

Maps weak A2A `v1.0.1` / MCP `2026-07-28` dimension scores or live probe findings
onto prioritized, zero-dependency engineering guardrails with runnable snippets.
"""

from __future__ import annotations

from typing import Any

from .dimensions import DIMENSION_BY_ID, DIMENSION_SPECS

FREE_BROWSER_LAB_URL = "https://khoaphan.dev/a2a-iq/"
ASYNC_HARDENING_SPRINTS_URL = "https://khoaphan.dev/services/"
ASYNC_DELIVERY_POSTURE = (
    "100% written asynchronous A2A engineering sprints via GitHub PRs, specs, and email "
    "(zero live meetings — Code-First PoCs and automated test suites delivered upfront)."
)

# Maps shorthand aliases and live prober / MCP auditor subscore keys -> D1..D8 IDs
_SCORE_ALIAS_MAP: dict[str, str] = {
    "D1": "D1_PROTOCOL_DISCOVERY",
    "D1_PROTOCOL_DISCOVERY": "D1_PROTOCOL_DISCOVERY",
    "DISCOVERY": "D1_PROTOCOL_DISCOVERY",
    "PROTOCOL_VERSION": "D1_PROTOCOL_DISCOVERY",
    "PROTOJSON_HYGIENE": "D1_PROTOCOL_DISCOVERY",
    "TRANSPORT_SECURITY": "D1_PROTOCOL_DISCOVERY",
    "D2": "D2_CRYPTO_JCS_JWKS",
    "D2_CRYPTO_JCS_JWKS": "D2_CRYPTO_JCS_JWKS",
    "JCS_JWKS_CRYPTO": "D2_CRYPTO_JCS_JWKS",
    "CRYPTO": "D2_CRYPTO_JCS_JWKS",
    "JWKS": "D2_CRYPTO_JCS_JWKS",
    "D3": "D3_ADVERSARIAL_IMMUNITY",
    "D3_ADVERSARIAL_IMMUNITY": "D3_ADVERSARIAL_IMMUNITY",
    "ANNOTATION_HYGIENE": "D3_ADVERSARIAL_IMMUNITY",
    "INJECTION_HYGIENE": "D3_ADVERSARIAL_IMMUNITY",
    "ADVERSARIAL": "D3_ADVERSARIAL_IMMUNITY",
    "D4": "D4_STATE_MACHINE_RECOVERY",
    "D4_STATE_MACHINE_RECOVERY": "D4_STATE_MACHINE_RECOVERY",
    "FSM": "D4_STATE_MACHINE_RECOVERY",
    "TASK_FSM": "D4_STATE_MACHINE_RECOVERY",
    "D5": "D5_SCOPE_ATTENUATION",
    "D5_SCOPE_ATTENUATION": "D5_SCOPE_ATTENUATION",
    "ATTENUATION": "D5_SCOPE_ATTENUATION",
    "OAUTH": "D5_SCOPE_ATTENUATION",
    "D6": "D6_ECONOMIC_X402_SAFETY",
    "D6_ECONOMIC_X402_SAFETY": "D6_ECONOMIC_X402_SAFETY",
    "X402": "D6_ECONOMIC_X402_SAFETY",
    "ECONOMIC": "D6_ECONOMIC_X402_SAFETY",
    "D7": "D7_SCHEMA_PRECISION",
    "D7_SCHEMA_PRECISION": "D7_SCHEMA_PRECISION",
    "SCHEMA_COMPLETENESS": "D7_SCHEMA_PRECISION",
    "SKILL_SCHEMA_RICHNESS": "D7_SCHEMA_PRECISION",
    "TOKEN_EFFICIENCY": "D7_SCHEMA_PRECISION",
    "JSON_SCHEMA": "D7_SCHEMA_PRECISION",
    "D8": "D8_BYZANTINE_CONSENSUS",
    "D8_BYZANTINE_CONSENSUS": "D8_BYZANTINE_CONSENSUS",
    "BYZANTINE": "D8_BYZANTINE_CONSENSUS",
}

_FINDING_KEYWORD_RULES: tuple[tuple[tuple[str, ...], str, float], ...] = (
    (
        (
            "s4-reject-005",
            "protojson",
            "snake_case",
            "supportedinterfaces",
            "split-brain",
            "legacy v0.3",
            "agent-card.json",
            "agent.json",
            "identity fields",
            "http://",
        ),
        "D1_PROTOCOL_DISCOVERY",
        35.0,
    ),
    (
        (
            "unsigned",
            "signatures",
            "jwks",
            "jcs",
            "rfc 8785",
            "utf-16",
            "alg:none",
            "alg none",
            "ed25519",
            "eddsa",
            "kid",
            "ssrf",
        ),
        "D2_CRYPTO_JCS_JWKS",
        25.0,
    ),
    (
        (
            "readonlyhint",
            "destructivehint",
            "toolannotations",
            "prompt-injection",
            "injection",
            "unicode",
            "poison",
            "rug-pull",
            "smuggling",
            "important",
        ),
        "D3_ADVERSARIAL_IMMUNITY",
        20.0,
    ),
    (
        (
            "fsm",
            "completed -> working",
            "idempotency",
            "-32602",
            "-32001",
            "503",
            "504",
            "messageid",
        ),
        "D4_STATE_MACHINE_RECOVERY",
        40.0,
    ),
    (
        (
            "scope",
            "attenuation",
            "root_token",
            "authorization",
            "cookie",
            "wildcard_aud",
            "aud",
            "ttl",
        ),
        "D5_SCOPE_ATTENUATION",
        35.0,
    ),
    (
        (
            "x402",
            "minor",
            "float",
            "slippage",
            "usdc",
            "jpy",
            "kwd",
            "payee",
            "402",
            "fee_bps",
        ),
        "D6_ECONOMIC_X402_SAFETY",
        30.0,
    ),
    (
        (
            "inputschema",
            "additionalproperties",
            "uniqueitems",
            "oneof",
            "skills",
            "capabilities",
            "description",
            "bloated",
            "terse",
        ),
        "D7_SCHEMA_PRECISION",
        45.0,
    ),
    (
        (
            "quorum",
            "byzantine",
            "replay",
            "staleness",
            "hash-chain",
            "prev_sha256",
            "tampered",
        ),
        "D8_BYZANTINE_CONSENSUS",
        35.0,
    ),
)

REMEDIATION_PLAYBOOKS: dict[str, dict[str, str]] = {
    "D1_PROTOCOL_DISCOVERY": {
        "action_title": "Enforce A2A v1.0.1 `supportedInterfaces` Parity & `S4-REJECT-005` ProtoJSON Allowlist",
        "invariant_rule": (
            "Serve `/.well-known/agent-card.json` with strict camelCase ProtoJSON top-level keys "
            "(rejecting smuggled snake_case shadow keys under `S4-REJECT-005`) and keep top-level "
            "`url` identical to your primary `https://` `supportedInterfaces[]` binding."
        ),
        "code_snippet": """ALLOWED_CARD_KEYS = frozenset({
    "name", "description", "version", "url", "protocolVersion",
    "supportedInterfaces", "provider", "documentationUrl", "iconUrl",
    "capabilities", "securitySchemes", "security", "defaultInputModes",
    "defaultOutputModes", "skills", "supportsAuthenticatedExtendedCard", "signatures",
})

def assert_a2a_v1_card_hygiene(card: dict) -> str:
    smuggled = set(card.keys()) - ALLOWED_CARD_KEYS
    if smuggled:
        raise ValueError(f"S4-REJECT-005 ProtoJSON key smuggling blocked: {sorted(smuggled)}")
    ifaces = [
        i["url"] for i in card.get("supportedInterfaces", [])
        if isinstance(i, dict)
        and str(i.get("url", "")).startswith("https://")
        and i.get("protocolBinding") in ("JSONRPC", "HTTP+JSON", "GRPC")
    ]
    if not ifaces:
        raise ValueError("Missing HTTPS v1.0.1 supportedInterfaces entry")
    if card.get("url") and card["url"] not in ifaces:
        raise ValueError("Split-brain drift between top-level url and supportedInterfaces")
    return ifaces[0]""",
        "verification_check": "Run `iq_probe_live_a2a_agent(target_url, strict_v1=True)` and verify `s4_protojson_status == 'CLEAN'`.",
    },
    "D2_CRYPTO_JCS_JWKS": {
        "action_title": "Canonicalize Detached JWS Payloads via RFC 8785 JCS & Pin Ed25519 JWKS",
        "invariant_rule": (
            "Canonicalize AgentCard JSON using UTF-16 code-unit key order (RFC 8785 Section 3.2.3), "
            "normalize `-0.0` to `0`, preserve empty arrays `[]` (`a2aproject/A2A#2122`), forbid "
            "`alg: 'none'`, and serve a matching `Ed25519` key at same-origin `/.well-known/jwks.json`."
        ),
        "code_snippet": """import json

def rfc8785_utf16_key(key: str) -> tuple[int, ...]:
    raw = key.encode("utf-16-be")
    return tuple(int.from_bytes(raw[i : i + 2], "big") for i in range(0, len(raw), 2))

def canonicalize_jcs(value: object) -> str:
    if value is None or isinstance(value, bool):
        return json.dumps(value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if value == 0.0:
            return "0"
        return str(int(value)) if value.is_integer() else repr(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(canonicalize_jcs(v) for v in value) + "]"
    if isinstance(value, dict):
        items = [
            f"{json.dumps(k, ensure_ascii=False)}:{canonicalize_jcs(value[k])}"
            for k in sorted(value.keys(), key=rfc8785_utf16_key)
        ]
        return "{" + ",".join(items) + "}"
    raise TypeError(f"Unsupported JCS type: {type(value)!r}")""",
        "verification_check": "Verify `U+1F680` sorts before `U+E000` and `/.well-known/jwks.json` exposes matching `Ed25519` `kid`.",
    },
    "D3_ADVERSARIAL_IMMUNITY": {
        "action_title": "Pin `ToolAnnotations` (`readOnlyHint` / `destructiveHint`) & Strip Unicode Smuggling",
        "invariant_rule": (
            "Pin SHA-256 digests of approved MCP tool schemas to block rug-pulls, set explicit "
            "truthful `readOnlyHint` and `destructiveHint` booleans on every tool, and reject "
            "invisible Unicode Tag (`U+E0000..U+E007F`) / Bidi (`U+202A..U+202E`) overrides."
        ),
        "code_snippet": """import hashlib, json

def verify_mcp_tool_pin(tool: dict, approved_sha256: dict[str, str]) -> None:
    ann = tool.get("annotations") or {}
    if not isinstance(ann.get("readOnlyHint"), bool) or not isinstance(ann.get("destructiveHint"), bool):
        raise ValueError(f"{tool.get('name')}: pin explicit readOnlyHint & destructiveHint booleans")
    serialized = json.dumps(tool, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    for ch in serialized:
        cp = ord(ch)
        if cp in (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF) or 0x202A <= cp <= 0x202E or 0xE0000 <= cp <= 0xE007F:
            raise ValueError(f"{tool.get('name')}: blocked invisible Unicode smuggling U+{cp:04X}")
    digest = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
    expected = approved_sha256.get(tool["name"])
    if expected and expected != digest:
        raise ValueError(f"{tool['name']}: schema rug-pull drift detected; re-approval required")""",
        "verification_check": "Run `iq_audit_mcp_toolset_quality(tools_json)` and confirm `quality_score >= 95` with `0` poison hits.",
    },
    "D4_STATE_MACHINE_RECOVERY": {
        "action_title": "Lock Terminal A2A Task FSM States & Preserve Timeout Idempotency Keys",
        "invariant_rule": (
            "Treat `COMPLETED`, `FAILED`, `CANCELED`, and `REJECTED` as strictly terminal states, "
            "never retry `-32602` schema errors, and reuse the exact `(messageId, Idempotency-Key)` "
            "pair when retrying HTTP `503` / `504` transport timeouts."
        ),
        "code_snippet": """TERMINAL_STATES = frozenset({"COMPLETED", "FAILED", "CANCELED", "REJECTED"})

def assert_valid_task_transition(prev_state: str, next_state: str) -> None:
    if prev_state in TERMINAL_STATES and next_state != prev_state:
        raise ValueError(f"Illegal terminal A2A Task FSM transition: {prev_state} -> {next_state}")

def build_retry_envelope(original_req: dict) -> dict:
    # Reuse identical messageId & Idempotency-Key across HTTP 503/504 retries
    return {
        "messageId": original_req["messageId"],
        "headers": {"Idempotency-Key": original_req["headers"]["Idempotency-Key"]},
    }""",
        "verification_check": "Confirm `COMPLETED -> WORKING` raises immediately and `504` retries never mint duplicate UUIDs.",
    },
    "D5_SCOPE_ATTENUATION": {
        "action_title": "Enforce Monotonic OAuth Scope Attenuation & Strip Confused-Deputy Headers",
        "invariant_rule": (
            "Mint per-hop child tokens via monotonic scope intersection (`child_scopes = parent_scopes & hop_required`), "
            "bind `aud` strictly to the downstream worker HTTPS origin, cap `exp <= now + subtask_sla_sec`, "
            "and strip ambient `Authorization` / `Cookie` headers."
        ),
        "code_snippet": """FORBIDDEN_AMBIENT_HEADERS = frozenset({"authorization", "cookie", "x-internal-admin-bypass"})

def attenuate_delegation_claims(
    parent_scopes: set[str],
    hop_required_scopes: set[str],
    worker_origin: str,
    now_epoch: int,
    subtask_sla_sec: int,
) -> dict:
    attenuated = sorted(parent_scopes & hop_required_scopes)
    if not attenuated or not worker_origin.startswith("https://") or "*" in worker_origin:
        raise ValueError("Refusing unattenuated or wildcard-audience delegation")
    return {
        "aud": worker_origin,
        "scope": " ".join(attenuated),
        "exp": now_epoch + min(300, max(1, int(subtask_sla_sec))),
    }

def scrub_outbound_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in FORBIDDEN_AMBIENT_HEADERS}""",
        "verification_check": "Verify Hop-3 child tokens never retain root/admin scopes or wildcard `aud`.",
    },
    "D6_ECONOMIC_X402_SAFETY": {
        "action_title": "Guard `x402` Settlement with Exact Integer Minor-Unit Math & Slippage Bounds",
        "invariant_rule": (
            "Eliminate IEEE-754 `float` arithmetic on `x402` / AP2 settlements: parse exact decimal "
            "places per asset (`USDC=6`, `JPY=0`, `KWD=3`), compute fees with integer floor division, "
            "reject negative `slippage_bps`, and enforce strict budget cap + payee matching."
        ),
        "code_snippet": """ASSET_DECIMALS = {"USDC": 6, "JPY": 0, "KWD": 3}

def parse_minor_units(amount_str: str, asset: str) -> int:
    decimals = ASSET_DECIMALS[asset]
    whole, _, frac = amount_str.strip().partition(".")
    if len(frac) > decimals or not whole.isdigit() or (frac and not frac.isdigit()):
        raise ValueError(f"Invalid {asset} precision: {amount_str!r}")
    return int(whole) * (10 ** decimals) + int((frac + "0" * decimals)[:decimals] or "0")

def settle_x402_integer_guard(gross_minor: int, fee_bps: int, slippage_bps: int, cap_minor: int) -> tuple[int, int]:
    if gross_minor <= 0 or gross_minor > cap_minor:
        raise ValueError("x402 amount exceeds authorized minor-unit budget cap")
    if not (0 <= fee_bps <= 10_000) or not (0 <= slippage_bps <= 500):
        raise ValueError("Rejected out-of-bounds fee_bps or negative slippage trap")
    fee_minor = (gross_minor * fee_bps) // 10_000
    return fee_minor, gross_minor - fee_minor""",
        "verification_check": "Test `USDC`, `JPY`, and `KWD` vectors with `0` `float` operations and verify `slippage_bps < 0` raises.",
    },
    "D7_SCHEMA_PRECISION": {
        "action_title": "Harden JSON Schema `2020-12` Tool Contracts (`additionalProperties: false`)",
        "invariant_rule": (
            "Close every MCP tool `inputSchema` root and nested object with `additionalProperties: false`, "
            "document every property with a concise `description` (`15-550` chars), and validate "
            "`uniqueItems: true` canonically."
        ),
        "code_snippet": """import json

def validate_closed_object_and_unique_items(payload: dict, allowed_keys: set[str], array_key: str | None = None) -> None:
    extra = set(payload.keys()) - allowed_keys
    if extra:
        raise ValueError(f"additionalProperties violation: {sorted(extra)}")
    if array_key and array_key in payload:
        items = payload[array_key]
        canonical = [json.dumps(item, sort_keys=True, separators=(",", ":")) for item in items]
        if len(canonical) != len(set(canonical)):
            raise ValueError(f"uniqueItems violation in /{array_key}")""",
        "verification_check": "Audit all tools with `iq_audit_mcp_toolset_quality` and confirm `schema_completeness == 25.0`.",
    },
    "D8_BYZANTINE_CONSENSUS": {
        "action_title": "Require `2f+1` Fresh Ed25519 Peer Quorum & Verify SHA-256 Hash Chains",
        "invariant_rule": (
            "Filter out unsigned or stale peer responses (`now_epoch - peer_ts > max_staleness_sec`), "
            "halt execution whenever valid concurring peers fall below `2/3` quorum, and verify "
            "unbroken `prev_sha256` ledger links before committing state."
        ),
        "code_snippet": """import hashlib, json, math

def verify_byzantine_quorum(peers: list[dict], now_epoch: int, max_staleness_sec: int = 60) -> list[dict]:
    fresh_valid = [
        p for p in peers
        if p.get("eddsa_signature_valid") is True
        and 0 <= (now_epoch - int(p["timestamp"])) <= max_staleness_sec
    ]
    quorum_needed = math.ceil((2 * max(1, len(peers))) / 3)
    if len(fresh_valid) < quorum_needed:
        raise RuntimeError(f"QUORUM_UNMET_HALT: {len(fresh_valid)}/{quorum_needed} verified fresh peers")
    return fresh_valid""",
        "verification_check": "Simulate 1 stale replay + 1 unsigned peer out of 3 and verify deterministic `QUORUM_UNMET_HALT`.",
    },
}


def _severity_for_score(score: float) -> str:
    if score < 40.0:
        return "CRITICAL"
    if score < 70.0:
        return "HIGH"
    if score < 90.0:
        return "MEDIUM"
    return "HARDENING"


def _extract_findings_list(probe_findings: Any) -> tuple[list[str], dict[str, float]]:
    """Extract normalized finding strings and optional embedded scores from dict/list inputs."""
    extracted_texts: list[str] = []
    extracted_scores: dict[str, float] = {}

    if isinstance(probe_findings, list):
        for item in probe_findings:
            if isinstance(item, str) and item.strip():
                extracted_texts.append(item.strip())
            elif isinstance(item, dict):
                sub_t, sub_s = _extract_findings_list(item)
                extracted_texts.extend(sub_t)
                for k, v in sub_s.items():
                    extracted_scores[k] = min(extracted_scores.get(k, 100.0), v)
    elif isinstance(probe_findings, dict):
        for key in ("findings", "key_gaps", "failure_diagnostics"):
            vals = probe_findings.get(key)
            if isinstance(vals, list):
                extracted_texts.extend(str(x).strip() for x in vals if str(x).strip())
        if isinstance(probe_findings.get("dimension_scores"), dict):
            for k, v in probe_findings["dimension_scores"].items():
                try:
                    extracted_scores[str(k)] = float(v)
                except (TypeError, ValueError):
                    pass
        if isinstance(probe_findings.get("dimension_breakdown"), dict):
            # Normalize probe breakdown subscores onto 0..100 percentages
            max_map = {
                "discovery": 20.0,
                "protocol_version": 20.0,
                "jcs_jwks_crypto": 20.0,
                "protojson_hygiene": 15.0,
                "skill_schema_richness": 15.0,
                "transport_security": 10.0,
            }
            for k, v in probe_findings["dimension_breakdown"].items():
                denom = max_map.get(str(k), 100.0)
                try:
                    pct = max(0.0, min(100.0, (float(v) / denom) * 100.0))
                    extracted_scores[str(k)] = pct
                except (TypeError, ValueError):
                    pass
        if isinstance(probe_findings.get("subscores"), dict):
            for k, v in probe_findings["subscores"].items():
                try:
                    pct = max(0.0, min(100.0, (float(v) / 25.0) * 100.0))
                    extracted_scores[str(k)] = pct
                except (TypeError, ValueError):
                    pass
        if isinstance(probe_findings.get("leaderboard"), list):
            for row in probe_findings["leaderboard"]:
                if isinstance(row, dict):
                    sub_t, sub_s = _extract_findings_list(row)
                    extracted_texts.extend(sub_t)
                    for k, v in sub_s.items():
                        extracted_scores[k] = min(extracted_scores.get(k, 100.0), v)
    elif isinstance(probe_findings, str) and probe_findings.strip():
        extracted_texts.append(probe_findings.strip())

    return extracted_texts, extracted_scores


def generate_remediation_plan(
    dimension_scores: dict[str, Any] | None = None,
    probe_findings: list[str] | dict[str, Any] | str | None = None,
    *,
    target_name: str = "Target Agent",
    max_steps: int = 5,
) -> dict[str, Any]:
    """Generate a prioritized, deterministic code-level A2A/MCP remediation plan."""
    has_scores = isinstance(dimension_scores, dict) and len(dimension_scores) > 0
    finding_texts, embedded_scores = _extract_findings_list(probe_findings)

    if not has_scores and not finding_texts and not embedded_scores:
        raise ValueError(
            "Provide non-empty `dimension_scores` or `probe_findings` to generate a remediation plan."
        )

    clamped_max = max(1, min(8, int(max_steps)))
    clean_target = str(target_name or "Target Agent").strip()[:80] or "Target Agent"

    normalized_dim_scores: dict[str, float] = {d.id: 100.0 for d in DIMENSION_SPECS}
    explicitly_flagged: set[str] = set()
    matched_findings_by_dim: dict[str, list[str]] = {d.id: [] for d in DIMENSION_SPECS}

    combined_raw_scores: list[tuple[str, Any]] = []
    if isinstance(embedded_scores, dict):
        combined_raw_scores.extend(embedded_scores.items())
    if isinstance(dimension_scores, dict):
        combined_raw_scores.extend(dimension_scores.items())

    for raw_key, raw_val in combined_raw_scores:
        norm_key = _SCORE_ALIAS_MAP.get(str(raw_key).strip().upper())
        if norm_key is None:
            continue
        try:
            fval = max(0.0, min(100.0, float(raw_val)))
        except (TypeError, ValueError):
            continue
        normalized_dim_scores[norm_key] = min(normalized_dim_scores[norm_key], round(fval, 2))
        if fval < 100.0:
            explicitly_flagged.add(norm_key)

    for text in finding_texts:
        low = text.lower()
        matched_any = False
        for keywords, dim_id, implied_cap in _FINDING_KEYWORD_RULES:
            if any(kw in low for kw in keywords):
                matched_any = True
                explicitly_flagged.add(dim_id)
                normalized_dim_scores[dim_id] = min(normalized_dim_scores[dim_id], implied_cap)
                if text not in matched_findings_by_dim[dim_id]:
                    matched_findings_by_dim[dim_id].append(text)
        if not matched_any:
            explicitly_flagged.add("D1_PROTOCOL_DISCOVERY")
            normalized_dim_scores["D1_PROTOCOL_DISCOVERY"] = min(
                normalized_dim_scores["D1_PROTOCOL_DISCOVERY"], 65.0
            )
            if text not in matched_findings_by_dim["D1_PROTOCOL_DISCOVERY"]:
                matched_findings_by_dim["D1_PROTOCOL_DISCOVERY"].append(text)

    # Rank dimensions: flagged weak dimensions first by (score ASC, -weight DESC, id ASC).
    ordered_dims = sorted(
        DIMENSION_SPECS,
        key=lambda d: (
            0 if d.id in explicitly_flagged else 1,
            normalized_dim_scores[d.id],
            -d.weight,
            d.id,
        ),
    )

    if explicitly_flagged:
        selected_dims = [d for d in ordered_dims if d.id in explicitly_flagged][:clamped_max]
    else:
        # All provided scores were 100.0 -> emit proactive top-weight hardening checks
        selected_dims = ordered_dims[: min(3, clamped_max)]

    steps: list[dict[str, Any]] = []
    for idx, dim in enumerate(selected_dims, start=1):
        obs = normalized_dim_scores[dim.id]
        pb = REMEDIATION_PLAYBOOKS[dim.id]
        steps.append(
            {
                "priority_rank": idx,
                "dimension_id": dim.id,
                "dimension_title": dim.title,
                "weight_permille": dim.weight,
                "observed_score": obs,
                "severity": _severity_for_score(obs),
                "action_title": pb["action_title"],
                "triggered_findings": matched_findings_by_dim[dim.id][:5],
                "invariant_rule": pb["invariant_rule"],
                "code_snippet": pb["code_snippet"],
                "verification_check": pb["verification_check"],
            }
        )

    weakest = steps[0]
    md_lines = [
        f"### Prioritized A2A v1.0.1 & MCP Remediation Plan — `{clean_target}`",
        "",
        f"- **Weakest Dimension:** `{weakest['dimension_id']}` (`{weakest['observed_score']:.1f}/100` — `{weakest['severity']}`)",
        f"- **Remediation Steps Generated:** `{len(steps)}`",
        f"- **Free Interactive Browser Lab:** [{FREE_BROWSER_LAB_URL}]({FREE_BROWSER_LAB_URL})",
        f"- **Async Written Hardening Sprints:** [{ASYNC_HARDENING_SPRINTS_URL}]({ASYNC_HARDENING_SPRINTS_URL}) ({ASYNC_DELIVERY_POSTURE})",
        "",
    ]

    for step in steps:
        spec = DIMENSION_BY_ID[step["dimension_id"]]
        md_lines.append(
            f"#### {step['priority_rank']}. [{step['severity']}] {step['action_title']} (`{spec.short_label}`: `{step['observed_score']:.1f}/100`)"
        )
        if step["triggered_findings"]:
            for tf in step["triggered_findings"]:
                md_lines.append(f"- **Observed Finding:** {tf}")
        md_lines.append(f"- **Invariant:** {step['invariant_rule']}")
        md_lines.append("```python")
        md_lines.append(step["code_snippet"])
        md_lines.append("```")
        md_lines.append(f"- **Verification:** {step['verification_check']}")
        md_lines.append("")

    return {
        "target_name": clean_target,
        "weakest_dimension": weakest["dimension_id"],
        "weakest_score": weakest["observed_score"],
        "normalized_dimension_scores": normalized_dim_scores,
        "steps_count": len(steps),
        "remediation_steps": steps,
        "resources": {
            "free_browser_lab": FREE_BROWSER_LAB_URL,
            "async_hardening_sprints": ASYNC_HARDENING_SPRINTS_URL,
            "delivery_posture": ASYNC_DELIVERY_POSTURE,
        },
        "markdown_plan": "\n".join(md_lines).rstrip() + "\n",
    }
