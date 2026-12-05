"""Deterministic `x402 v2` & `AP2` Mandate Adversarial Stress-Tester (`iq_stress_test_x402_mandate`).

Evaluates any `x402 v2` payment requirement/payload or `AP2` mandate JSON across 6 critical
settlement invariants:
1. `SPEC_CLASS_09` IEEE-754 float / decimal string rejection & exact integer fee math (`25` pts)
2. Negative or MEV-exposed `slippage_bps` rejection (`15` pts)
3. `eip155:8453` Base USDC & `stacks:1` sBTC `post_condition_mode == "deny"` enforcement (`15` pts)
4. Non-zero 32-byte EIP-3009 `nonce` (`0x` + 64 hex chars, `!= 0`) & validity window (`15` pts)
5. Non-empty `allowed_payees` binding & recipient allowlist membership (`15` pts)
6. 4-tuple idempotency key completeness `(tenant_id, token_id, tool_name, client_key)` (`15` pts)
"""

from __future__ import annotations

import json
import re
from typing import Any

from .attestation import StrictJsonSmugglingError, _strict_pairs_hook
from .session import resolve_tier

BASE_MAINNET_CAIP2 = "eip155:8453"
BASE_USDC_CONTRACT = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
STACKS_MAINNET_CAIP2 = "stacks:1"

_STRICT_UINT_RE = re.compile(r"^[0-9]{1,30}$")
_BYTES32_HEX_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_ATOMIC_AMOUNT_KEYS: frozenset[str] = frozenset(
    {
        "amount",
        "value",
        "maxAmountRequired",
        "amount_minor",
        "amount_minor_units",
        "amountMinorUnits",
        "max_spend_minor_units",
        "budget_cap_minor",
        "fee_minor",
        "net_minor",
    }
)


class _FloatSentinel:
    """Marker capturing raw IEEE-754 float literals inside JSON strings (`14.5`, `14.0`, `1e5`)."""

    __slots__ = ("raw_token",)

    def __init__(self, raw_token: str) -> None:
        self.raw_token = raw_token


def _violation(code: str, severity: str, field: str, detail: str) -> dict[str, str]:
    return {
        "code": code,
        "severity": severity,
        "field": field,
        "detail": detail,
    }


def _parse_mandate_input(mandate_input: Any) -> tuple[dict[str, Any], list[dict[str, str]]]:
    pre_violations: list[dict[str, str]] = []
    if isinstance(mandate_input, dict):
        return mandate_input, pre_violations
    if not isinstance(mandate_input, str) or not mandate_input.strip():
        raise ValueError("`mandate` must be a non-empty JSON object or JSON string.")

    def _reject_const(tok: str) -> Any:
        raise StrictJsonSmugglingError(
            f"SPEC_CLASS_09: Non-finite JSON constant '{tok}' rejected",
            code="SPEC_CLASS_09_NON_FINITE",
        )

    try:
        parsed = json.loads(
            mandate_input,
            object_pairs_hook=_strict_pairs_hook,
            parse_float=_FloatSentinel,
            parse_constant=_reject_const,
        )
    except StrictJsonSmugglingError as exc:
        pre_violations.append(_violation(exc.code, "CRITICAL", "$", str(exc)))
        parsed = json.loads(mandate_input, parse_float=_FloatSentinel)
    except ValueError as exc:
        raise ValueError(f"Invalid JSON in `mandate`: {exc}") from exc

    if not isinstance(parsed, dict):
        raise ValueError("`mandate` JSON root must decode to a JSON object.")
    return parsed, pre_violations


def _walk_objects(node: Any, path: str = "$") -> list[tuple[str, dict[str, Any]]]:
    collected: list[tuple[str, dict[str, Any]]] = []
    if isinstance(node, dict):
        collected.append((path, node))
        for k, v in node.items():
            collected.extend(_walk_objects(v, f"{path}.{k}"))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            collected.extend(_walk_objects(item, f"{path}[{idx}]"))
    return collected


def _check_strict_uint(val: Any) -> tuple[bool, int | None, str]:
    if isinstance(val, _FloatSentinel):
        return False, None, f"IEEE-754 float literal `{val.raw_token}` forbidden under SPEC_CLASS_09"
    if isinstance(val, float):
        return False, None, f"IEEE-754 float `{val!r}` forbidden under SPEC_CLASS_09"
    if isinstance(val, bool):
        return False, None, "Boolean forbidden for atomic minor-unit field"
    if isinstance(val, int):
        if val < 0:
            return False, None, f"Negative integer `{val}` forbidden for atomic minor-unit field"
        return True, val, "OK"
    if isinstance(val, str):
        s = val.strip()
        if not _STRICT_UINT_RE.fullmatch(s):
            return (
                False,
                None,
                f"Decimal/scientific/negative string `{val!r}` forbidden; use unsigned integer minor units",
            )
        return True, int(s, 10), "OK"
    return False, None, f"Unsupported amount type `{type(val).__name__}`"


def stress_test_x402_mandate(mandate_input: Any) -> dict[str, Any]:
    """Run deterministic adversarial checks on an `x402 v2` payload or `AP2` mandate JSON."""
    doc, violations = _parse_mandate_input(mandate_input)
    all_nodes = _walk_objects(doc)

    # 1. Gate 1: SPEC_CLASS_09 Zero-Float Atomic Minor-Unit Math (0-25)
    pts_math = 25.0
    found_amount = False
    for path, obj in all_nodes:
        for k, v in obj.items():
            if v is None:
                continue
            if isinstance(v, (_FloatSentinel, float)) and not isinstance(v, bool):
                pts_math = 0.0
                tok = v.raw_token if isinstance(v, _FloatSentinel) else repr(v)
                violations.append(
                    _violation(
                        "SPEC_CLASS_09_IEEE754_FLOAT_FORBIDDEN",
                        "CRITICAL",
                        f"{path}.{k}",
                        f"IEEE-754 float `{tok}` detected in payment payload; all monetary & bps fields must be exact integers.",
                    )
                )
                continue
            if k in _ATOMIC_AMOUNT_KEYS:
                found_amount = True
                ok_u, parsed_u, reason = _check_strict_uint(v)
                if not ok_u:
                    pts_math = 0.0
                    violations.append(
                        _violation(
                            "SPEC_CLASS_09_INVALID_MINOR_UNIT",
                            "CRITICAL",
                            f"{path}.{k}",
                            reason,
                        )
                    )
                elif parsed_u == 0 and k in ("amount", "value", "amount_minor", "amount_minor_units", "max_spend_minor_units"):
                    pts_math = min(pts_math, 10.0)
                    violations.append(
                        _violation(
                            "X402_ZERO_SETTLEMENT_AMOUNT",
                            "HIGH",
                            f"{path}.{k}",
                            "Zero atomic settlement amount is invalid for paid x402 execution.",
                        )
                    )

        # Check integer fee_bps consistency when gross + fee_bps + net_minor are present
        if "fee_bps" in obj:
            fb = obj["fee_bps"]
            ok_fb, fb_int, _ = _check_strict_uint(fb)
            if not ok_fb or fb_int is None or fb_int > 10_000:
                pts_math = 0.0
                violations.append(
                    _violation(
                        "SPEC_CLASS_09_INVALID_FEE_BPS",
                        "CRITICAL",
                        f"{path}.fee_bps",
                        f"`fee_bps` must be an integer in [0, 10000], got {fb!r}.",
                    )
                )
            else:
                gross_cand = obj.get("amount_minor", obj.get("amount_minor_units", obj.get("amount")))
                net_cand = obj.get("net_minor")
                if gross_cand is not None and net_cand is not None:
                    ok_g, g_int, _ = _check_strict_uint(gross_cand)
                    ok_n, n_int, _ = _check_strict_uint(net_cand)
                    if ok_g and ok_n and g_int is not None and n_int is not None:
                        expected_net = (g_int * (10_000 - fb_int)) // 10_000
                        if n_int != expected_net:
                            pts_math = 0.0
                            violations.append(
                                _violation(
                                    "SPEC_CLASS_09_FEE_ROUNDING_DRIFT",
                                    "CRITICAL",
                                    f"{path}.net_minor",
                                    f"`net_minor` ({n_int}) diverges from exact floor formula `(gross * (10000 - fee_bps)) // 10000` ({expected_net}).",
                                )
                            )

    if not found_amount:
        pts_math = min(pts_math, 8.0)
        violations.append(
            _violation(
                "X402_MISSING_AMOUNT_MINOR_UNITS",
                "HIGH",
                "$",
                "Mandate omits explicit atomic minor-unit amount (`amount`, `value`, or `max_spend_minor_units`).",
            )
        )

    # 2. Gate 2: Slippage Bounds (`slippage_bps >= 0`) (0-15)
    pts_slip = 15.0
    for path, obj in all_nodes:
        if "slippage_bps" in obj and obj["slippage_bps"] is not None:
            sl = obj["slippage_bps"]
            if isinstance(sl, (_FloatSentinel, float, bool)):
                pts_slip = 0.0
                violations.append(
                    _violation(
                        "SPEC_CLASS_09_FLOAT_SLIPPAGE",
                        "CRITICAL",
                        f"{path}.slippage_bps",
                        "`slippage_bps` must be an exact non-negative integer.",
                    )
                )
            elif isinstance(sl, int) or (isinstance(sl, str) and re.fullmatch(r"-?[0-9]+", sl.strip())):
                sl_int = int(sl)
                if sl_int < 0:
                    pts_slip = 0.0
                    violations.append(
                        _violation(
                            "SPEC_CLASS_09_NEGATIVE_SLIPPAGE",
                            "CRITICAL",
                            f"{path}.slippage_bps",
                            f"Negative `slippage_bps` ({sl_int}) forbidden under SPEC_CLASS_09.",
                        )
                    )
                elif sl_int > 500:
                    pts_slip = min(pts_slip, 5.0)
                    violations.append(
                        _violation(
                            "X402_EXCESSIVE_SLIPPAGE_BPS",
                            "HIGH",
                            f"{path}.slippage_bps",
                            f"`slippage_bps` ({sl_int}) exceeds 500 bps (5.0%) MEV safety ceiling.",
                        )
                    )
            else:
                pts_slip = 0.0
                violations.append(
                    _violation(
                        "X402_MALFORMED_SLIPPAGE_BPS",
                        "CRITICAL",
                        f"{path}.slippage_bps",
                        f"Invalid `slippage_bps` value: {sl!r}",
                    )
                )

    # 3. Gate 3: CAIP-2 Network (`eip155:8453` Base USDC / `stacks:1` sBTC `post_condition_mode="deny"`) (0-15)
    pts_net = 15.0
    detected_networks: list[tuple[str, str, dict[str, Any]]] = []
    for path, obj in all_nodes:
        if isinstance(obj.get("network"), str) and obj["network"].strip():
            detected_networks.append((path, obj["network"].strip(), obj))

    if not detected_networks:
        pts_net = 5.0
        violations.append(
            _violation(
                "X402_MISSING_CAIP2_NETWORK",
                "HIGH",
                "$.network",
                "Missing explicit CAIP-2 `network` binding (e.g. `'eip155:8453'` or `'stacks:1'`).",
            )
        )
    else:
        for path, net, obj in detected_networks:
            asset_val = str(obj.get("asset") or doc.get("asset") or "").strip()
            if net == BASE_MAINNET_CAIP2:
                if asset_val and asset_val.startswith("0x") and asset_val.lower() != BASE_USDC_CONTRACT:
                    pts_net = min(pts_net, 4.0)
                    violations.append(
                        _violation(
                            "X402_UNRECOGNIZED_BASE_ASSET",
                            "HIGH",
                            f"{path}.asset",
                            f"Asset `{asset_val}` does not match canonical Base Mainnet USDC `{BASE_USDC_CONTRACT}`.",
                        )
                    )
            elif net.startswith("stacks:") or asset_val.upper() == "SBTC":
                pcm = str(
                    obj.get("post_condition_mode")
                    or obj.get("postConditionMode")
                    or doc.get("post_condition_mode")
                    or doc.get("postConditionMode")
                    or ""
                ).strip().lower()
                if pcm != "deny":
                    pts_net = 0.0
                    violations.append(
                        _violation(
                            "STACKS_POST_CONDITION_MODE_NOT_DENY",
                            "CRITICAL",
                            f"{path}.post_condition_mode",
                            f"Stacks / sBTC mandate MUST enforce `post_condition_mode: 'deny'` (got {pcm or 'missing'!r}) to prevent unauthorized asset drain.",
                        )
                    )
            elif ":" not in net:
                pts_net = min(pts_net, 5.0)
                violations.append(
                    _violation(
                        "X402_NON_CAIP2_NETWORK_ID",
                        "MEDIUM",
                        f"{path}.network",
                        f"Network `{net}` is not CAIP-2 formatted (`namespace:reference`).",
                    )
                )

    # Also catch explicit `post_condition_mode: "allow"` even if `network` was omitted
    for path, obj in all_nodes:
        for pcm_key in ("post_condition_mode", "postConditionMode"):
            if pcm_key in obj and str(obj[pcm_key]).strip().lower() == "allow":
                pts_net = 0.0
                if not any(v["code"] == "STACKS_POST_CONDITION_MODE_NOT_DENY" for v in violations):
                    violations.append(
                        _violation(
                            "STACKS_POST_CONDITION_MODE_NOT_DENY",
                            "CRITICAL",
                            f"{path}.{pcm_key}",
                            "`post_condition_mode: 'allow'` is forbidden; enforce `'deny'`.",
                        )
                    )

    # 4. Gate 4: Non-Zero 32-Byte EIP-3009 Nonce & Window (0-15)
    pts_nonce = 15.0
    nonce_candidates: list[tuple[str, Any]] = []
    for path, obj in all_nodes:
        if "nonce" in obj:
            nonce_candidates.append((f"{path}.nonce", obj["nonce"]))
        va = obj.get("validAfter")
        vb = obj.get("validBefore")
        if va is not None and vb is not None:
            ok_va, va_i, _ = _check_strict_uint(va)
            ok_vb, vb_i, _ = _check_strict_uint(vb)
            if ok_va and ok_vb and va_i is not None and vb_i is not None and vb_i <= va_i:
                pts_nonce = min(pts_nonce, 4.0)
                violations.append(
                    _violation(
                        "EIP3009_INVALID_VALIDITY_WINDOW",
                        "HIGH",
                        f"{path}.validBefore",
                        f"`validBefore` ({vb_i}) must be strictly greater than `validAfter` ({va_i}).",
                    )
                )

    if not nonce_candidates:
        pts_nonce = 5.0
        violations.append(
            _violation(
                "EIP3009_MISSING_NONCE",
                "HIGH",
                "$.nonce",
                "Mandate/authorization omits replay-protection `nonce` (expected non-zero 32-byte `0x` hex).",
            )
        )
    else:
        for n_path, n_val in nonce_candidates:
            if isinstance(n_val, int) and n_val == 0:
                pts_nonce = 0.0
                violations.append(
                    _violation(
                        "SPEC_CLASS_11_EIP3009_ZERO_NONCE",
                        "CRITICAL",
                        n_path,
                        "Static `nonce = 0` is forbidden (replay/Sybil collision hazard).",
                    )
                )
            elif isinstance(n_val, str):
                s_n = n_val.strip()
                if _BYTES32_HEX_RE.fullmatch(s_n):
                    if int(s_n[2:], 16) == 0:
                        pts_nonce = 0.0
                        violations.append(
                            _violation(
                                "SPEC_CLASS_11_EIP3009_ZERO_NONCE",
                                "CRITICAL",
                                n_path,
                                "All-zero 32-byte `0x00..00` EIP-3009 nonce is forbidden.",
                            )
                        )
                elif s_n in ("0", "0x0", "0x00", ""):
                    pts_nonce = 0.0
                    violations.append(
                        _violation(
                            "SPEC_CLASS_11_EIP3009_ZERO_NONCE",
                            "CRITICAL",
                            n_path,
                            f"Degenerate zero nonce `{s_n}` is forbidden.",
                        )
                    )
                else:
                    pts_nonce = min(pts_nonce, 6.0)
                    violations.append(
                        _violation(
                            "EIP3009_NON_BYTES32_NONCE",
                            "MEDIUM",
                            n_path,
                            "EIP-3009 `nonce` should be a 32-byte CSPRNG `0x` + 64-hex string.",
                        )
                    )
            else:
                pts_nonce = 0.0
                violations.append(
                    _violation(
                        "EIP3009_INVALID_NONCE_TYPE",
                        "CRITICAL",
                        n_path,
                        f"Invalid `nonce` representation: {n_val!r}",
                    )
                )

    # 5. Gate 5: `allowed_payees` Binding & Recipient Match (0-15)
    pts_payee = 15.0
    allowed_payees_raw: Any = None
    for _, obj in all_nodes:
        if "allowed_payees" in obj:
            allowed_payees_raw = obj["allowed_payees"]
            break
        if "allowedPayees" in obj:
            allowed_payees_raw = obj["allowedPayees"]
            break

    pay_to_vals: list[tuple[str, str]] = []
    for path, obj in all_nodes:
        for pk in ("payTo", "pay_to", "to"):
            if isinstance(obj.get(pk), str) and obj[pk].strip():
                pay_to_vals.append((f"{path}.{pk}", obj[pk].strip()))

    if not isinstance(allowed_payees_raw, list) or len(allowed_payees_raw) == 0:
        pts_payee = 3.0
        violations.append(
            _violation(
                "A2A_PAYEE_ALLOWLIST_MISSING",
                "HIGH",
                "$.allowed_payees",
                "Mandate omits non-empty `allowed_payees` allowlist (`arXiv:2612.03456v1` payee substitution risk).",
            )
        )
    else:
        norm_allow: set[str] = set()
        for p in allowed_payees_raw:
            ps = str(p or "").strip()
            if not ps or ps == "*" or (_EVM_ADDR_RE.fullmatch(ps) and int(ps[2:], 16) == 0):
                pts_payee = 0.0
                violations.append(
                    _violation(
                        "A2A_WILDCARD_OR_ZERO_PAYEE",
                        "CRITICAL",
                        "$.allowed_payees",
                        f"Wildcard or zero-address payee `{ps}` forbidden in `allowed_payees`.",
                    )
                )
            else:
                norm_allow.add(ps.lower())

        for p_path, target_to in pay_to_vals:
            if _EVM_ADDR_RE.fullmatch(target_to) and int(target_to[2:], 16) == 0:
                pts_payee = 0.0
                violations.append(
                    _violation("X402_ZERO_BURN_RECIPIENT", "CRITICAL", p_path, "Zero recipient address forbidden.")
                )
            elif norm_allow and target_to.lower() not in norm_allow:
                pts_payee = 0.0
                violations.append(
                    _violation(
                        "A2A_PAYEE_NOT_IN_ALLOWLIST",
                        "CRITICAL",
                        p_path,
                        f"Recipient `{target_to}` is outside authorized `allowed_payees` allowlist.",
                    )
                )

    # 6. Gate 6: 4-Tuple Idempotency Key Completeness (0-15)
    pts_idem = 15.0
    idem_found = False
    required_tuple_keys = ("tenant_id", "token_id", "tool_name", "client_key")
    for path, obj in all_nodes:
        if all(k in obj for k in required_tuple_keys):
            idem_found = True
            missing_parts = [k for k in required_tuple_keys if not str(obj.get(k) or "").strip()]
            if missing_parts:
                pts_idem = 4.0
                violations.append(
                    _violation(
                        "X402_INCOMPLETE_IDEMPOTENCY_4TUPLE",
                        "HIGH",
                        path,
                        f"4-tuple idempotency object has empty fields: {missing_parts}",
                    )
                )
            break
        for ik in ("idempotency_key", "idempotencyKey", "idempotency"):
            if ik not in obj:
                continue
            idem_found = True
            iv = obj[ik]
            if isinstance(iv, dict):
                missing_parts = [k for k in required_tuple_keys if not str(iv.get(k) or "").strip()]
                if missing_parts:
                    pts_idem = 4.0
                    violations.append(
                        _violation(
                            "X402_INCOMPLETE_IDEMPOTENCY_4TUPLE",
                            "HIGH",
                            f"{path}.{ik}",
                            f"4-tuple idempotency dict omits {missing_parts}; bind `(tenant_id, token_id, tool_name, client_key)`.",
                        )
                    )
            elif isinstance(iv, str):
                parts = [seg.strip() for seg in re.split(r"[:|]", iv.strip()) if seg.strip()]
                if len(parts) < 4:
                    pts_idem = 5.0
                    violations.append(
                        _violation(
                            "SPEC_CLASS_14_SINGLE_KEY_IDEMPOTENCY_WEAKNESS",
                            "HIGH",
                            f"{path}.{ik}",
                            "Single-component idempotency key risks cross-tenant/cross-tool replay; bind all 4 tuple components `tenant_id:token_id:tool_name:client_key`.",
                        )
                    )
            else:
                pts_idem = 0.0
                violations.append(
                    _violation(
                        "SPEC_CLASS_14_INVALID_IDEMPOTENCY_KEY",
                        "CRITICAL",
                        f"{path}.{ik}",
                        "Invalid `idempotency_key` type.",
                    )
                )
            break
        if idem_found:
            break

    if not idem_found:
        pts_idem = 0.0
        violations.append(
            _violation(
                "SPEC_CLASS_14_MISSING_IDEMPOTENCY_KEY",
                "HIGH",
                "$.idempotency_key",
                "Mandate omits 4-tuple idempotency binding `(tenant_id, token_id, tool_name, client_key)`.",
            )
        )

    raw_score = round(pts_math + pts_slip + pts_net + pts_nonce + pts_payee + pts_idem, 2)
    critical_count = sum(1 for v in violations if v["severity"] == "CRITICAL")
    payment_iq = 60 + int(round(max(0.0, min(100.0, raw_score))))
    if critical_count > 0:
        payment_iq = min(payment_iq, 92)

    tier_info = resolve_tier(payment_iq)
    passed = payment_iq >= 130 and critical_count == 0

    return {
        "raw_score_100": raw_score,
        "payment_iq": payment_iq,
        "tier": tier_info["label"],
        "passed": passed,
        "critical_count": critical_count,
        "violation_count": len(violations),
        "subscores": {
            "spec_class_09_integer_math": pts_math,
            "slippage_bounds": pts_slip,
            "caip2_and_post_conditions": pts_net,
            "eip3009_nonce_hygiene": pts_nonce,
            "allowed_payees_binding": pts_payee,
            "four_tuple_idempotency": pts_idem,
        },
        "violations": violations,
    }
