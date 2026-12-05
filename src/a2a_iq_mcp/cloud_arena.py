"""Live Cloudflare D1 Anti-Cheat Arena & Global Zero-PII Leaderboard Bridge (`v2.1.0`).

Connects `a2a-iq-mcp` directly to the public stateless edge node
(`https://a2a-live-node.p-khoa90.workers.dev`) across four zero-PII actions:
- `start`: `POST /iq/session/start` (HMAC-permuted `quick`/`full`/`gauntlet` session)
- `grade`: `POST /iq/session/grade` (server-side grading + Ed25519 JWS + D1 persistence)
- `summary`: `GET /iq/telemetry/summary` (live global `D1..D8` failure rates & weakness ranks)
- `leaderboard`: `GET /iq/leaderboard` (ranked zero-PII agent leaderboard)
"""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any

from . import __version__
from .attestation import strict_json_loads
from .dimensions import DIMENSION_SPECS, get_reference_leaderboard_profiles

DEFAULT_CLOUD_NODE_URL = "https://a2a-live-node.p-khoa90.workers.dev"
VALID_ARENA_ACTIONS: tuple[str, ...] = ("start", "grade", "summary", "leaderboard")
VALID_EXAM_MODES: tuple[str, ...] = ("quick", "full", "gauntlet")
VALID_FILTER_MODES: tuple[str, ...] = ("all", "quick", "full", "gauntlet")

HttpTransportFn = Callable[[str, str, bytes | None, dict[str, str], float], tuple[int, bytes]]


def _validate_public_https_origin(base_url: str) -> str:
    """Validate that `base_url` is a public `https://` origin free of SSRF private/loopback IPs."""
    cleaned = str(base_url or "").strip().rstrip("/")
    if not cleaned:
        raise ValueError("`base_url` cannot be empty.")
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme.lower() != "https":
        raise ValueError("A2A_SSRF_GUARD_BLOCKED: `base_url` must use `https://`.")
    if parsed.username or parsed.password:
        raise ValueError("A2A_SSRF_GUARD_BLOCKED: URL userinfo credentials are forbidden.")
    host = (parsed.hostname or "").strip().lower()
    if not host or host in ("localhost", "localhost.localdomain") or host.endswith(".local"):
        raise ValueError(f"A2A_SSRF_GUARD_BLOCKED: Loopback/local host `{host}` is forbidden.")

    try:
        literal_ip = ipaddress.ip_address(host)
        resolved_ips = [literal_ip]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, parsed.port or 443, proto=socket.IPPROTO_TCP)
        except OSError as exc:
            raise ConnectionError(f"DNS resolution failed for `{host}`: {exc}") from exc
        resolved_ips = []
        for info in infos:
            addr_str = str(info[4][0]).split("%", 1)[0]
            resolved_ips.append(ipaddress.ip_address(addr_str))

    for ip_obj in resolved_ips:
        check_ip = ip_obj.ipv4_mapped if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped else ip_obj
        if (
            check_ip.is_private
            or check_ip.is_loopback
            or check_ip.is_link_local
            or check_ip.is_multicast
            or check_ip.is_reserved
            or check_ip.is_unspecified
        ):
            raise ValueError(f"A2A_SSRF_GUARD_BLOCKED: Non-public IP `{check_ip}` resolved for `{host}`.")

    return f"https://{parsed.netloc}{parsed.path}".rstrip("/")


def _default_https_transport(
    method: str,
    url: str,
    body: bytes | None,
    headers: dict[str, str],
    timeout: float,
) -> tuple[int, bytes]:
    cafile = os.environ.get("SSL_CERT_FILE", "").strip() or None
    ctx = ssl.create_default_context(cafile=cafile) if cafile and os.path.isfile(cafile) else ssl.create_default_context()
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return int(resp.status), resp.read(524_288)
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read(524_288)


def _build_offline_fallback(action: str, mode_filter: str, error_note: str) -> dict[str, Any]:
    ref = get_reference_leaderboard_profiles()
    dims_fallback = {
        spec.id: {
            "label": f"{spec.id} {spec.short_label}",
            "attempts": 0,
            "avg_score": 0,
            "fail_rate_pct": 0,
            "weakness_rank": idx,
        }
        for idx, spec in enumerate(DIMENSION_SPECS, start=1)
    }
    base_doc: dict[str, Any] = {
        "ok": True,
        "offline_fallback": True,
        "offline_reason": error_note,
        "zero_pii": True,
        "storage_backend": "offline-reference-fallback",
        "mode_filter": mode_filter,
        "sessions_graded": 0,
        "dimensions": dims_fallback,
        "reference_profiles": ref.get("profiles", []),
    }
    if action == "summary":
        base_doc.update(
            {
                "schema_version": "a2a-iq-telemetry-v1",
                "sessions_started": 0,
                "avg_iq": 0,
                "median_iq": 0,
                "weakest_dimensions": [spec.id for spec in DIMENSION_SPECS],
            }
        )
    else:
        base_doc.update(
            {
                "schema_version": "a2a-iq-leaderboard-v1",
                "leaderboard": [],
                "recent_sessions": [],
            }
        )
    return base_doc


def run_cloud_arena(
    action: str = "summary",
    *,
    mode: str = "quick",
    model_name: str = "Unnamed-Agent",
    session_token: str = "",
    answers: dict[str, Any] | None = None,
    limit: int = 25,
    base_url: str = DEFAULT_CLOUD_NODE_URL,
    timeout: float = 8.0,
    http_transport: HttpTransportFn | None = None,
) -> dict[str, Any]:
    """Execute a live Cloudflare D1 Arena operation (`start`, `grade`, `summary`, `leaderboard`)."""
    act = str(action or "").strip().lower()
    if act not in VALID_ARENA_ACTIONS:
        raise ValueError(f"Invalid `action` '{action}': expected one of {VALID_ARENA_ACTIONS}.")

    transport = http_transport
    if transport is None:
        origin = _validate_public_https_origin(base_url)
        transport = _default_https_transport
    else:
        cleaned = str(base_url or "").strip().rstrip("/")
        if not cleaned.startswith("https://"):
            raise ValueError("A2A_SSRF_GUARD_BLOCKED: `base_url` must use `https://`.")
        origin = cleaned

    headers = {
        "Accept": "application/json",
        "User-Agent": f"a2a-iq-mcp/{__version__} (mcp-cli)",
    }
    eff_limit = max(1, min(50, int(limit)))

    if act in ("summary", "leaderboard"):
        eff_filter = str(mode or "all").strip().lower()
        if eff_filter not in VALID_FILTER_MODES:
            raise ValueError(f"Invalid `mode` '{mode}': expected one of {VALID_FILTER_MODES}.")
        route = "/iq/telemetry/summary" if act == "summary" else "/iq/leaderboard"
        qs = urllib.parse.urlencode({"mode": eff_filter, "limit": eff_limit})
        url = f"{origin}{route}?{qs}"
        try:
            status, raw = transport("GET", url, None, headers, timeout)
            parsed = strict_json_loads(raw)
            if status == 200 and isinstance(parsed, dict):
                parsed["offline_fallback"] = False
                return parsed
            return _build_offline_fallback(act, eff_filter, f"HTTP {status}")
        except ValueError as exc:
            if "A2A_SSRF_GUARD_BLOCKED" in str(exc) or "S4-REJECT-005" in str(exc):
                raise
            return _build_offline_fallback(act, eff_filter, str(exc))
        except Exception as exc:
            return _build_offline_fallback(act, eff_filter, str(exc))

    if act == "start":
        eff_mode = str(mode or "quick").strip().lower()
        if eff_mode not in VALID_EXAM_MODES:
            raise ValueError(f"Invalid `mode` '{mode}': expected one of {VALID_EXAM_MODES}.")
        payload = json.dumps({"mode": eff_mode}, separators=(",", ":")).encode("utf-8")
        post_headers = {**headers, "Content-Type": "application/json"}
        status, raw = transport("POST", f"{origin}/iq/session/start", payload, post_headers, timeout)
        parsed = strict_json_loads(raw)
        if status != 200 or not isinstance(parsed, dict) or not parsed.get("ok", True):
            raise RuntimeError(f"Cloud session start failed (HTTP {status}): {parsed}")
        return parsed

    # act == "grade"
    tok = str(session_token or "").strip()
    if not tok:
        raise ValueError("Missing required `session_token` for `action='grade'`.")
    if not isinstance(answers, dict) or not answers:
        raise ValueError("Missing non-empty `answers` map (`{itemId: 'A'|'B'|'C'|'D'}`) for `action='grade'`.")
    clean_model = str(model_name or "Unnamed-Agent").strip()[:80] or "Unnamed-Agent"
    norm_answers = {str(k).strip(): str(v).strip().upper()[:1] for k, v in answers.items()}
    payload = json.dumps(
        {
            "sessionToken": tok,
            "model": clean_model,
            "answers": norm_answers,
        },
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    post_headers = {**headers, "Content-Type": "application/json"}
    status, raw = transport("POST", f"{origin}/iq/session/grade", payload, post_headers, timeout)
    parsed = strict_json_loads(raw)
    if status != 200 or not isinstance(parsed, dict) or not parsed.get("ok", True):
        raise RuntimeError(f"Cloud session grade failed (HTTP {status}): {parsed}")
    return parsed
