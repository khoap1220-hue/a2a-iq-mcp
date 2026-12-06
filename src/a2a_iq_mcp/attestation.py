"""Pure-Stdlib RFC 8032 Ed25519 + RFC 8785 JCS Attestation Signer & Offline Verifier (`v2.0.0`).

Zero external dependencies (`Python 3.10+` stdlib only):
- RFC 8785 JSON Canonicalization Scheme (UTF-16BE key sort, `-0.0 -> 0`, `[]`/`{}` preservation).
- `S4-REJECT-005` strict JSON loader rejecting duplicate keys, dual-case collisions, and `NaN`/`Inf`.
- RFC 8032 Ed25519 Twisted Edwards signature generation & verification (rejecting malleable `s >= L`).
- Offline `A2A-IQ v2.0` Compact JWS & `?cert=<jws>` URL verifier pinned to `TRUSTED_IQ_JWKS`.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import urllib.parse
from typing import Any

TRUSTED_IQ_JWKS: dict[str, Any] = {
    "keys": [
        {
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": "a2a-live-node-ed25519-2026-12-v1",
            "use": "sig",
            "alg": "EdDSA",
            "x": "cXCM5LIi-koqY1bZVrmCQT9a40gZc2eVUFGPBnNobMQ",
        },
        {
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": "a2a-live-node-ed25519-2026-12-v2",
            "use": "sig",
            "alg": "EdDSA",
            "x": "-6gGPu2bBq_D5zwV45PMn8fYY-C7BCnLPHyypRnBF-U",
        },
        {
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": "khoaphan-dev-ed25519-2026-12-v3",
            "use": "sig",
            "alg": "EdDSA",
            "x": "ObJQtN4bAh-lUQA-ZRamrZARZtKvPGmRcnwiCUpuKvo",
        },
        {
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": "khoaphan-dev-ed25519-2026-12-v4",
            "use": "sig",
            "alg": "EdDSA",
            "x": "vWuh6E-HZLPctvyPNE2RzciZOPJpX-5ZtOudbx9lH5k",
        },
        {
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": "khoaphan-dev-ed25519-2026-12-v5",
            "use": "sig",
            "alg": "EdDSA",
            "x": "2DAXTnBO3XiMVh2uyOQX1qNiotXpC4ti92hMfEGesFI",
        },
    ]
}

OFFICIAL_TRUSTED_KIDS: frozenset[str] = frozenset(
    k["kid"] for k in TRUSTED_IQ_JWKS["keys"] if isinstance(k.get("kid"), str)
)

# Out-of-band in-memory registry for locally minted `IQSessionEngine` certificates
# (never trusted from inline JWS headers).
_LOCAL_RUNTIME_JWKS: dict[str, dict[str, Any]] = {}

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_SNAKE_PART_RE = re.compile(r"_([a-zA-Z0-9])")
_FORBIDDEN_JOSE_HEADERS: frozenset[str] = frozenset({"jwk", "jku", "x5u", "x5c", "crit"})


class StrictJsonSmugglingError(ValueError):
    """Raised on duplicate keys, `S4-REJECT-005` dual-case shadow keys, or `NaN`/`Infinity`."""

    def __init__(self, message: str, *, code: str = "S4-REJECT-005") -> None:
        super().__init__(message)
        self.code = code


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(encoded: str) -> bytes:
    if not isinstance(encoded, str) or not encoded:
        raise ValueError("Invalid empty base64url segment")
    if not _B64URL_RE.fullmatch(encoded):
        raise ValueError("Non-base64url characters detected")
    pad = "=" * ((4 - (len(encoded) % 4)) % 4)
    return base64.urlsafe_b64decode((encoded + pad).encode("ascii"))


def _snake_to_camel(key: str) -> str:
    if "_" not in key or key.startswith("_"):
        return key
    return _SNAKE_PART_RE.sub(lambda m: m.group(1).upper(), key)


def _reject_nan_inf(token: str) -> Any:
    raise StrictJsonSmugglingError(
        f"RFC 8785 / JSON-RPC forbids non-finite constant '{token}'",
        code="NON_FINITE_JSON_NUMBER",
    )


def _strict_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    camel_seen: dict[str, str] = {}
    for key, val in pairs:
        if key in out:
            raise StrictJsonSmugglingError(
                f"S4-REJECT-005: Duplicate JSON key '{key}' rejected",
                code="S4-REJECT-005",
            )
        camel = _snake_to_camel(key)
        if camel in camel_seen and camel_seen[camel] != key:
            prev = camel_seen[camel]
            raise StrictJsonSmugglingError(
                f"S4-REJECT-005: Dual-case shadow key collision '{prev}' vs '{key}'",
                code="S4-REJECT-005",
            )
        camel_seen[camel] = key
        out[key] = val
    return out


def strict_json_loads(raw: bytes | str) -> Any:
    """Parse JSON while rejecting duplicate keys, `S4-REJECT-005` collisions, and `NaN`/`Infinity`."""
    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    if not isinstance(text, str):
        raise TypeError("JSON input must be str or bytes")
    return json.loads(
        text,
        object_pairs_hook=_strict_pairs_hook,
        parse_constant=_reject_nan_inf,
    )


# ---------------------------------------------------------------------------
# Pure-Stdlib RFC 8785 JSON Canonicalization Scheme (JCS)
# ---------------------------------------------------------------------------


def _jcs_escape_string(value: str) -> str:
    out: list[str] = ['"']
    for ch in value:
        cp = ord(ch)
        if cp == 0x08:
            out.append("\\b")
        elif cp == 0x09:
            out.append("\\t")
        elif cp == 0x0A:
            out.append("\\n")
        elif cp == 0x0C:
            out.append("\\f")
        elif cp == 0x0D:
            out.append("\\r")
        elif cp == 0x22:
            out.append('\\"')
        elif cp == 0x5C:
            out.append("\\\\")
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        elif 0xD800 <= cp <= 0xDFFF:
            raise ValueError("Lone UTF-16 surrogate forbidden in RFC 8785 JCS")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_format_number(value: int | float) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if not math.isfinite(value):
        raise ValueError("RFC 8785 forbids NaN and Infinity")
    if value == 0.0:
        return "0"
    if value.is_integer() and abs(value) < 1e21:
        return str(int(value))
    abs_v = abs(value)
    sign = "-" if value < 0 else ""
    raw_repr = repr(abs_v)
    if 1e-6 <= abs_v < 1e21:
        if "e" in raw_repr or "E" in raw_repr:
            mant, exp_s = raw_repr.lower().split("e", 1)
            exp = int(exp_s)
            digits = mant.replace(".", "")
            if exp >= 0:
                zeros = exp - (len(digits) - 1)
                if zeros >= 0:
                    return f"{sign}{digits}{'0' * zeros}"
                split_at = len(digits) + zeros
                return f"{sign}{digits[:split_at]}.{digits[split_at:]}"
            return f"{sign}0.{'0' * (-exp - 1)}{digits}"
        if raw_repr.endswith(".0"):
            return f"{sign}{raw_repr[:-2]}"
        return f"{sign}{raw_repr}"
    sci = f"{abs_v:.17g}".lower()
    if "e" not in sci:
        exp = int(math.floor(math.log10(abs_v)))
        scaled = abs_v / (10.0**exp)
        mant = repr(round(scaled, 15)).rstrip("0").rstrip(".")
        exp_sign = "+" if exp >= 0 else "-"
        return f"{sign}{mant}e{exp_sign}{abs(exp)}"
    mant, exp_s = sci.split("e", 1)
    exp = int(exp_s)
    exp_sign = "+" if exp >= 0 else "-"
    return f"{sign}{mant}e{exp_sign}{abs(exp)}"


def jcs_canonicalize(value: Any) -> str:
    """Serialize `value` deterministically per RFC 8785 JSON Canonicalization Scheme (JCS)."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        return _jcs_format_number(value)
    if isinstance(value, str):
        return _jcs_escape_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(jcs_canonicalize(item) for item in value) + "]"
    if isinstance(value, dict):
        for k in value:
            if not isinstance(k, str):
                raise ValueError("RFC 8785 object keys must be strings")
        sorted_items = sorted(value.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        return "{" + ",".join(f"{_jcs_escape_string(k)}:{jcs_canonicalize(v)}" for k, v in sorted_items) + "}"
    raise TypeError(f"Unsupported type for RFC 8785 JCS: {type(value).__name__}")


def jcs_sha256(value: Any) -> str:
    """Return hex SHA-256 of RFC 8785 canonical JSON."""
    return hashlib.sha256(jcs_canonicalize(value).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Pure-Stdlib RFC 8032 Ed25519 (Twisted Edwards Extended Coordinates)
# ---------------------------------------------------------------------------

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _recover_x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    x2 = ((y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)) % _P
    if x2 == 0:
        return 0 if sign == 0 else None
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _recover_x(_BY, 0)
assert _BX is not None
_BASE_POINT = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)
_NEUTRAL_POINT = (0, 1, 1, 0)


def _point_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * 2 * _D * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return (e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P


def _point_double(pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, _ = pt
    a = (x1 * x1) % _P
    b = (y1 * y1) % _P
    c = (2 * z1 * z1) % _P
    h = (a + b) % _P
    e = (h - ((x1 + y1) * (x1 + y1)) % _P) % _P
    g = (a - b) % _P
    f = (c + g) % _P
    return (e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P


def _scalar_mult(scalar: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    result = _NEUTRAL_POINT
    addend = pt
    k = scalar
    while k > 0:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_double(addend)
        k >>= 1
    return result


def _point_encode(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _P - 2, _P)
    xp = (x * zi) % _P
    yp = (y * zi) % _P
    return (yp | ((xp & 1) << 255)).to_bytes(32, "little")


def _point_decode(encoded: bytes) -> tuple[int, int, int, int] | None:
    if len(encoded) != 32:
        return None
    n = int.from_bytes(encoded, "little")
    y = n & ((1 << 255) - 1)
    sign = (n >> 255) & 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return x, y, 1, (x * y) % _P


def _point_equal(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return ((x1 * z2 - x2 * z1) % _P == 0) and ((y1 * z2 - y2 * z1) % _P == 0)


def ed25519_public_key_from_seed(seed32: bytes) -> bytes:
    """Derive 32-byte RFC 8032 Ed25519 public key from a 32-byte private seed."""
    if len(seed32) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    digest = bytearray(hashlib.sha512(seed32).digest())
    digest[0] &= 248
    digest[31] &= 127
    digest[31] |= 64
    s = int.from_bytes(digest[:32], "little")
    return _point_encode(_scalar_mult(s, _BASE_POINT))


def ed25519_sign(seed32: bytes, message: bytes) -> bytes:
    """Sign `message` using 32-byte Ed25519 seed per RFC 8032 §5.1.6."""
    if len(seed32) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    digest = bytearray(hashlib.sha512(seed32).digest())
    digest[0] &= 248
    digest[31] &= 127
    digest[31] |= 64
    s = int.from_bytes(digest[:32], "little")
    prefix = bytes(digest[32:])
    pub_bytes = _point_encode(_scalar_mult(s, _BASE_POINT))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_bytes = _point_encode(_scalar_mult(r, _BASE_POINT))
    k = int.from_bytes(hashlib.sha512(r_bytes + pub_bytes + message).digest(), "little") % _L
    s_scalar = (r + k * s) % _L
    return r_bytes + s_scalar.to_bytes(32, "little")


def ed25519_verify(pub32: bytes, message: bytes, signature64: bytes) -> bool:
    """Verify 64-byte Ed25519 signature against 32-byte public key per RFC 8032 §5.1.7."""
    if len(pub32) != 32 or len(signature64) != 64:
        return False
    r_bytes = signature64[:32]
    s_scalar = int.from_bytes(signature64[32:], "little")
    if s_scalar >= _L:
        return False
    a_pt = _point_decode(pub32)
    r_pt = _point_decode(r_bytes)
    if a_pt is None or r_pt is None:
        return False
    k = int.from_bytes(hashlib.sha512(r_bytes + pub32 + message).digest(), "little") % _L
    lhs = _scalar_mult(s_scalar, _BASE_POINT)
    rhs = _point_add(r_pt, _scalar_mult(k, a_pt))
    return _point_equal(lhs, rhs)


# ---------------------------------------------------------------------------
# A2A-IQ v2.0 Compact JWS Certificate Signer & Offline Verifier
# ---------------------------------------------------------------------------


def register_local_runtime_jwk(jwk: dict[str, Any]) -> None:
    """Register an out-of-band local runtime public JWK for same-process session verification."""
    kid = jwk.get("kid")
    if isinstance(kid, str) and kid and jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519":
        _LOCAL_RUNTIME_JWKS[kid] = dict(jwk)


def build_ed25519_jwk(seed32: bytes, kid: str | None = None) -> dict[str, str]:
    """Build an RFC 8037 OKP Ed25519 public JWK dictionary from `seed32`."""
    pub32 = ed25519_public_key_from_seed(seed32)
    pub_x = b64url_encode(pub32)
    eff_kid = kid or f"a2a-iq-local-ed25519-{hashlib.sha256(pub32).hexdigest()[:12]}"
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": eff_kid,
        "use": "sig",
        "alg": "EdDSA",
        "x": pub_x,
    }


def sign_iq_attestation(
    claims: dict[str, Any],
    *,
    seed32: bytes,
    kid: str | None = None,
    typ: str = "a2a-iq+jwt",
) -> dict[str, Any]:
    """Sign `claims` as an RFC 8785 JCS + RFC 8032 Ed25519 Compact JWS certificate."""
    jwk = build_ed25519_jwk(seed32, kid=kid)
    eff_kid = jwk["kid"]
    header = {
        "alg": "EdDSA",
        "kid": eff_kid,
        "typ": typ,
    }
    header_b64 = b64url_encode(jcs_canonicalize(header).encode("utf-8"))
    canonical_claims = jcs_canonicalize(claims)
    payload_b64 = b64url_encode(canonical_claims.encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig64 = ed25519_sign(seed32, signing_input)
    compact_jws = f"{header_b64}.{payload_b64}.{b64url_encode(sig64)}"
    payload_sha256 = hashlib.sha256(canonical_claims.encode("utf-8")).hexdigest()
    return {
        "compact_jws": compact_jws,
        "kid": eff_kid,
        "alg": "EdDSA",
        "public_jwk": jwk,
        "payload_jcs_sha256": payload_sha256,
        "verify_url": f"https://khoaphan.dev/a2a-iq/?cert={compact_jws}",
    }


def extract_compact_jws(jws_or_url: str) -> tuple[str, bool]:
    """Extract compact JWS from raw string or `https://khoaphan.dev/a2a-iq/?cert=<jws>` URL."""
    raw = str(jws_or_url or "").strip()
    if not raw:
        raise ValueError("Empty JWS or certificate URL")
    if raw.startswith(("https://", "http://")):
        parsed = urllib.parse.urlsplit(raw)
        for source in (parsed.query, parsed.fragment):
            if not source:
                continue
            qmap = urllib.parse.parse_qs(source)
            for param_key in ("cert", "jws", "token", "attestation"):
                vals = qmap.get(param_key)
                if vals and vals[0].strip():
                    return vals[0].strip(), True
        raise ValueError("Certificate URL does not contain a `?cert=<compact_jws>` parameter")
    return raw, False


def verify_attestation_jws(
    compact_jws_or_url: str,
    jwks: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Offline RFC 8032 Ed25519 + RFC 8785 JCS verifier for `A2A-IQ v2.0` Compact JWS certificates."""
    try:
        compact_jws, from_url = extract_compact_jws(compact_jws_or_url)
    except ValueError as exc:
        return {
            "verified": False,
            "reason": f"INVALID_INPUT: {exc}",
            "extracted_from_url": False,
        }

    parts = compact_jws.split(".")
    if len(parts) != 3 or any(not p for p in parts):
        return {
            "verified": False,
            "reason": "MALFORMED_COMPACT_JWS: expected 3 non-empty dot-separated base64url segments",
            "extracted_from_url": from_url,
        }

    header_b64, payload_b64, sig_b64 = parts
    try:
        header = strict_json_loads(b64url_decode(header_b64))
    except Exception as exc:
        return {
            "verified": False,
            "reason": f"INVALID_PROTECTED_HEADER: {exc}",
            "extracted_from_url": from_url,
        }

    if not isinstance(header, dict):
        return {
            "verified": False,
            "reason": "HEADER_NOT_OBJECT",
            "extracted_from_url": from_url,
        }

    injected_hdrs = sorted(set(header.keys()) & _FORBIDDEN_JOSE_HEADERS)
    if injected_hdrs:
        return {
            "verified": False,
            "reason": f"INLINE_JWK_OR_JKU_FORBIDDEN: disallowed header keys {injected_hdrs}",
            "header": header,
            "extracted_from_url": from_url,
        }

    alg = header.get("alg")
    if alg != "EdDSA":
        return {
            "verified": False,
            "reason": f"UNSUPPORTED_OR_DOWNGRADED_ALG: expected 'EdDSA', got {alg!r}",
            "header": header,
            "extracted_from_url": from_url,
        }

    kid = header.get("kid")
    if not isinstance(kid, str) or not kid.strip():
        return {
            "verified": False,
            "reason": "MISSING_KID_HEADER",
            "header": header,
            "extracted_from_url": from_url,
        }

    keys_by_kid: dict[str, tuple[dict[str, Any], str]] = {}
    if jwks is not None:
        if not isinstance(jwks, dict) or not isinstance(jwks.get("keys"), list):
            return {
                "verified": False,
                "reason": "INVALID_CUSTOM_JWKS: expected object with 'keys' array",
                "kid": kid,
                "extracted_from_url": from_url,
            }
        for kobj in jwks["keys"]:
            if isinstance(kobj, dict) and isinstance(kobj.get("kid"), str):
                tier = (
                    "OFFICIAL_TRUSTED_ROOT"
                    if kobj["kid"] in OFFICIAL_TRUSTED_KIDS
                    and kobj.get("x")
                    in {tk["x"] for tk in TRUSTED_IQ_JWKS["keys"] if tk["kid"] == kobj["kid"]}
                    else "CUSTOM_CALLER_JWKS"
                )
                keys_by_kid[kobj["kid"]] = (kobj, tier)
    else:
        for kobj in _LOCAL_RUNTIME_JWKS.values():
            keys_by_kid[kobj["kid"]] = (kobj, "LOCAL_SESSION_EPHEMERAL")
        for kobj in TRUSTED_IQ_JWKS["keys"]:
            keys_by_kid[kobj["kid"]] = (kobj, "OFFICIAL_TRUSTED_ROOT")

    if kid not in keys_by_kid:
        return {
            "verified": False,
            "reason": f"UNKNOWN_KID: '{kid}' not present in active JWKS",
            "kid": kid,
            "header": header,
            "extracted_from_url": from_url,
        }

    jwk, trust_tier = keys_by_kid[kid]
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519" or not isinstance(jwk.get("x"), str):
        return {
            "verified": False,
            "reason": "INVALID_JWK_CURVE: expected OKP Ed25519 key with base64url 'x'",
            "kid": kid,
            "header": header,
            "extracted_from_url": from_url,
        }

    try:
        pub32 = b64url_decode(jwk["x"])
        sig64 = b64url_decode(sig_b64)
    except Exception as exc:
        return {
            "verified": False,
            "reason": f"INVALID_KEY_OR_SIGNATURE_ENCODING: {exc}",
            "kid": kid,
            "header": header,
            "extracted_from_url": from_url,
        }

    try:
        payload_raw = b64url_decode(payload_b64)
        claims = strict_json_loads(payload_raw)
    except Exception as exc:
        return {
            "verified": False,
            "reason": f"INVALID_PAYLOAD_JSON: {exc}",
            "kid": kid,
            "header": header,
            "extracted_from_url": from_url,
        }

    if not isinstance(claims, dict):
        return {
            "verified": False,
            "reason": "PAYLOAD_NOT_OBJECT",
            "kid": kid,
            "header": header,
            "extracted_from_url": from_url,
        }

    canonical_claims = jcs_canonicalize(claims)
    payload_jcs_digest = hashlib.sha256(canonical_claims.encode("utf-8")).hexdigest()
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")

    if not ed25519_verify(pub32, signing_input, sig64):
        return {
            "verified": False,
            "reason": "SIGNATURE_VERIFICATION_FAILED",
            "kid": kid,
            "alg": "EdDSA",
            "header": header,
            "payload_jcs_sha256": payload_jcs_digest,
            "extracted_from_url": from_url,
        }

    return {
        "verified": True,
        "reason": "VERIFIED_ED25519_JWS",
        "alg": "EdDSA",
        "kid": kid,
        "trust_tier": trust_tier,
        "extracted_from_url": from_url,
        "payload_jcs_sha256": payload_jcs_digest,
        "header": header,
        "claims": claims,
    }
