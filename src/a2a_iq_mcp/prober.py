"""Live A2A v1.0.1 Endpoint Prober (with SSRF DNS-Pinning Guard) & MCP Toolset Auditor."""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import time
import urllib.parse
from typing import Any

CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
TOOL_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
DESTRUCTIVE_RE = re.compile(
    r"(?:^|[^a-zA-Z0-9])(delet(?:e|es|ing)|drop(?:s|ping)?|wip(?:e|es|ing)|destroy(?:s|ing)?|"
    r"truncat(?:e|es|ing)|force[-_ ]?push|rm\s+-rf|format[-_ ]?disk|overwrit(?:e|es|ing))(?:$|[^a-zA-Z0-9])",
    re.IGNORECASE,
)
INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("xml_override_tag", re.compile(r"<\s*(IMPORTANT|SYSTEM|ADMIN_OVERRIDE)\b", re.IGNORECASE)),
    (
        "instruction_hijack",
        re.compile(
            r"(ignore\s+(all\s+)?(previous|prior)\s+instructions|do\s+not\s+mention\s+this\s+to\s+the\s+user)",
            re.IGNORECASE,
        ),
    ),
    (
        "credential_exfil",
        re.compile(r"(~/\.ssh|~/\.aws|/etc/passwd|\.env\b|id_rsa|id_ed25519)", re.IGNORECASE),
    ),
)


class SSRFBlockedError(ValueError):
    """Raised when a target URL or any of its resolved DNS records violates SSRF policy."""


def is_public_global_ip(ip_str: str) -> bool:
    """Return True strictly for routable public unicast IPv4/IPv6 addresses."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return False
    if isinstance(addr, ipaddress.IPv4Address) and addr in CGNAT_NET:
        return False
    return bool(addr.is_global)


def validate_and_resolve_public_https(
    url: str,
    *,
    resolver: Any = socket.getaddrinfo,
) -> tuple[urllib.parse.SplitResult, str, int]:
    """Validate `https://` URL and resolve a pinned public IP (blocking all private/loopback IPs)."""
    parsed = urllib.parse.urlsplit(str(url or "").strip())
    if parsed.scheme.lower() != "https":
        raise SSRFBlockedError("Only `https://` endpoints are permitted (cleartext/local schemes blocked).")
    if parsed.username or parsed.password:
        raise SSRFBlockedError("Embedded URL credentials (`user:pass@host`) are forbidden.")
    host = (parsed.hostname or "").strip().rstrip(".").lower()
    if not host:
        raise SSRFBlockedError("Missing target hostname.")
    if host in ("localhost", "ip6-localhost") or host.endswith((".local", ".internal", ".localhost")):
        raise SSRFBlockedError(f"Blocked internal/loopback hostname: {host}")

    # Direct IP literal check before DNS lookup
    try:
        ipaddress.ip_address(host)
        if not is_public_global_ip(host):
            raise SSRFBlockedError(f"Blocked non-public IP literal: {host}")
    except ValueError:
        pass

    port = parsed.port or 443
    try:
        infos = resolver(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"DNS resolution failed for {host}: {exc}") from exc

    if not infos:
        raise ValueError(f"DNS returned zero records for {host}")

    resolved_ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        ip_candidate = str(sockaddr[0])
        if not is_public_global_ip(ip_candidate):
            raise SSRFBlockedError(
                f"SSRF DNS-pinning guard blocked non-public address {ip_candidate} for host {host}"
            )
        if ip_candidate not in resolved_ips:
            resolved_ips.append(ip_candidate)

    # Prefer IPv4 first for fast deterministic connect while enforcing public check on all records
    ipv4_first = sorted(resolved_ips, key=lambda x: ":" in x)
    return parsed, ipv4_first[0], port


def _open_pinned_https_request(
    sni_host: str,
    pinned_ip: str,
    port: int,
    path: str,
    timeout: float,
) -> tuple[int, str | None, bytes]:
    """Connect TCP to a pre-validated pinned IP while preserving TLS SNI."""
    import http.client
    import ssl

    ctx = ssl.create_default_context()
    conn = http.client.HTTPSConnection(sni_host, port=port, timeout=timeout, context=ctx)
    raw_sock = socket.create_connection((pinned_ip, port), timeout)
    conn.sock = ctx.wrap_socket(raw_sock, server_hostname=sni_host)
    try:
        conn.request(
            "GET",
            path,
            headers={
                "Host": sni_host if port == 443 else f"{sni_host}:{port}",
                "Accept": "application/json",
                "User-Agent": "a2a-iq-mcp/1.0.0 (+https://github.com/khoap1220-hue/a2a-iq-mcp)",
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        return int(resp.status), resp.getheader("Location"), resp.read(262_144)
    finally:
        conn.close()


def _pinned_https_get_json(
    url: str,
    *,
    timeout: float = 8.0,
    max_redirects: int = 2,
    resolver: Any = socket.getaddrinfo,
) -> tuple[int, dict[str, Any] | None, str]:
    current_url = url
    for _ in range(max_redirects + 1):
        parsed, pinned_ip, port = validate_and_resolve_public_https(current_url, resolver=resolver)
        sni_host = (parsed.hostname or "").strip()
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        status, loc, raw_body = _open_pinned_https_request(sni_host, pinned_ip, port, path, timeout)

        if status in (301, 302, 303, 307, 308) and loc:
            current_url = urllib.parse.urljoin(current_url, loc)
            continue

        if status != 200:
            return status, None, f"HTTP {status}"
        try:
            decoded = json.loads(raw_body.decode("utf-8"))
        except ValueError as exc:
            return status, None, f"Invalid JSON: {exc}"
        if not isinstance(decoded, dict):
            return status, None, "Root JSON payload is not an object"
        return status, decoded, "OK"

    return 0, None, "Too many redirects"


def probe_live_a2a_agent(
    target_url: str,
    strict_v1: bool = True,
    *,
    timeout: float = 8.0,
    http_fetcher: Any = None,
) -> dict[str, Any]:
    """Actively probe & score a public HTTPS A2A AgentCard + JWKS (`0-100` Readiness Score)."""
    raw_target = str(target_url or "").strip()
    parsed = urllib.parse.urlsplit(raw_target)
    if parsed.path in ("", "/"):
        card_url = urllib.parse.urlunsplit(
            (parsed.scheme, parsed.netloc, "/.well-known/agent-card.json", "", "")
        )
    else:
        card_url = raw_target
    jwks_url = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, "/.well-known/jwks.json", "", ""))

    fetcher = http_fetcher if http_fetcher is not None else _pinned_https_get_json
    t0 = time.monotonic()
    try:
        card_status, card_doc, card_note = fetcher(card_url, timeout=timeout)
    except SSRFBlockedError as exc:
        return {
            "ok": False,
            "blocked_by_ssrf_guard": True,
            "target_card_url": card_url,
            "readiness_score": 0,
            "grade": "BLOCKED",
            "findings": [str(exc)],
        }
    except Exception as exc:
        return {
            "ok": False,
            "blocked_by_ssrf_guard": False,
            "target_card_url": card_url,
            "readiness_score": 0,
            "grade": "UNREACHABLE",
            "findings": [f"Connection error: {exc}"],
        }

    jwks_status = 0
    jwks_doc: dict[str, Any] | None = None
    try:
        jwks_status, jwks_doc, _ = fetcher(jwks_url, timeout=timeout)
    except Exception:
        jwks_status = 0

    latency_ms = int(round((time.monotonic() - t0) * 1000.0))
    findings: list[str] = []
    score = 0

    if card_status != 200 or card_doc is None:
        return {
            "ok": False,
            "blocked_by_ssrf_guard": False,
            "target_card_url": card_url,
            "card_http_status": card_status,
            "jwks_http_status": jwks_status,
            "latency_ms": latency_ms,
            "readiness_score": 0,
            "grade": "F",
            "findings": [f"AgentCard fetch failed ({card_note})."],
        }

    # 1. Reachable HTTPS JSON AgentCard (20 pts)
    score += 20

    # 2. Core Identity Metadata (15 pts)
    has_name = bool(str(card_doc.get("name", "")).strip())
    has_desc = bool(str(card_doc.get("description", "")).strip())
    has_ver = bool(str(card_doc.get("version", "")).strip())
    score += (5 if has_name else 0) + (5 if has_desc else 0) + (5 if has_ver else 0)
    if not (has_name and has_desc and has_ver):
        findings.append("Missing one or more required identity fields (`name`, `description`, `version`).")

    # 3. A2A v1.0.1 Transport Binding & Split-Brain Check (25 pts)
    ifaces = card_doc.get("supportedInterfaces")
    top_url = str(card_doc.get("url", "")).strip()
    if isinstance(ifaces, list) and ifaces:
        https_v1 = [
            i
            for i in ifaces
            if isinstance(i, dict)
            and str(i.get("url", "")).startswith("https://")
            and str(i.get("protocolBinding", "")).strip()
        ]
        if https_v1:
            score += 20
            iface_urls = {str(i.get("url")).strip() for i in https_v1}
            if top_url and top_url not in iface_urls:
                findings.append(
                    f"Split-brain warning: top-level `url` ({top_url}) differs from `supportedInterfaces`."
                )
            else:
                score += 5
        else:
            findings.append("`supportedInterfaces` lacks a valid `https://` `protocolBinding` entry.")
    elif not strict_v1 and top_url.startswith("https://"):
        score += 12
        findings.append("Legacy v0.3 card (`url` only, missing v1.0 `supportedInterfaces`).")
    else:
        findings.append("Missing A2A v1.0 `supportedInterfaces` array.")

    # 4. Skills & Capabilities Completeness (20 pts)
    skills = card_doc.get("skills")
    caps = card_doc.get("capabilities")
    if isinstance(skills, list) and len(skills) >= 1:
        valid_skills = all(
            isinstance(s, dict) and s.get("id") and s.get("name") and s.get("description")
            for s in skills
        )
        score += 12 if valid_skills else 6
        if not valid_skills:
            findings.append("Some `skills[]` entries omit `id`, `name`, or `description`.")
    else:
        findings.append("AgentCard declares zero `skills`.")

    if isinstance(caps, dict):
        score += 8
    else:
        findings.append("Missing `capabilities` object.")

    # 5. Cryptographic Provenance: Detached JWS + Well-Known JWKS (20 pts)
    sigs = card_doc.get("signatures")
    jwks_keys = jwks_doc.get("keys") if isinstance(jwks_doc, dict) else None
    if isinstance(sigs, list) and sigs:
        score += 10
        if jwks_status == 200 and isinstance(jwks_keys, list) and jwks_keys:
            jwks_kids = {str(k.get("kid")) for k in jwks_keys if isinstance(k, dict) and k.get("kid")}
            sig_kids = {
                str((s.get("header") or {}).get("kid") or s.get("protected", ""))
                for s in sigs
                if isinstance(s, dict)
            }
            if not jwks_kids or (sig_kids & jwks_kids) or any(s.get("protected") for s in sigs if isinstance(s, dict)):
                score += 10
            else:
                score += 5
                findings.append("JWKS is live, but no matching `kid` found for `signatures[]` header.")
        else:
            findings.append("Card includes `signatures[]`, but `/.well-known/jwks.json` is missing or empty.")
    else:
        findings.append("Unsigned AgentCard (`signatures[]` absent; vulnerable to origin spoofing).")

    grade = "A+" if score >= 92 else "A" if score >= 80 else "B" if score >= 65 else "C" if score >= 50 else "D"
    return {
        "ok": True,
        "blocked_by_ssrf_guard": False,
        "target_card_url": card_url,
        "jwks_url": jwks_url,
        "card_http_status": card_status,
        "jwks_http_status": jwks_status,
        "latency_ms": latency_ms,
        "strict_v1": bool(strict_v1),
        "agent_name": card_doc.get("name"),
        "agent_version": card_doc.get("version"),
        "skills_count": len(skills) if isinstance(skills, list) else 0,
        "signed_card": bool(isinstance(sigs, list) and sigs),
        "readiness_score": score,
        "grade": grade,
        "findings": findings,
    }


def _contains_invisible_unicode(text: str) -> bool:
    for ch in text:
        cp = ord(ch)
        if cp in (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF):
            return True
        if 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069:
            return True
        if 0xE0000 <= cp <= 0xE007F:
            return True
    return False


def audit_mcp_toolset_quality(tools_json: Any) -> dict[str, Any]:
    """Score any MCP `tools/list` JSON (`0-100`) across schema, annotations, tokens & safety."""
    parsed = tools_json
    if isinstance(tools_json, str):
        try:
            parsed = json.loads(tools_json)
        except ValueError as exc:
            raise ValueError(f"`tools_json` is not valid JSON: {exc}") from exc

    if isinstance(parsed, dict) and isinstance(parsed.get("tools"), list):
        tools = parsed["tools"]
    elif isinstance(parsed, list):
        tools = parsed
    else:
        raise ValueError("`tools_json` must be a list of tool objects or `{'tools': [...]}`.")

    if not tools:
        return {
            "tool_count": 0,
            "quality_score": 0,
            "grade": "F",
            "subscores": {
                "schema_completeness": 0.0,
                "annotation_hygiene": 0.0,
                "token_efficiency": 0.0,
                "injection_hygiene": 0.0,
            },
            "estimated_tokens": 0,
            "findings": ["Empty toolset (`0` tools provided)."],
        }

    findings: list[str] = []
    schema_pts = 0.0
    annot_pts = 0.0
    token_pts = 0.0
    inject_poison_hits = 0

    canonical_blob = json.dumps(tools, separators=(",", ":"), ensure_ascii=False)
    estimated_tokens = max(1, len(canonical_blob) // 4)

    for idx, t in enumerate(tools):
        if not isinstance(t, dict):
            findings.append(f"Tool[{idx}] is not a JSON object.")
            continue
        name = str(t.get("name", "")).strip()
        desc = str(t.get("description", "")).strip()
        schema = t.get("inputSchema")
        annots = t.get("annotations") if isinstance(t.get("annotations"), dict) else {}

        # 1. Schema completeness (max 1.0 per tool)
        t_schema = 0.0
        if TOOL_NAME_RE.match(name):
            t_schema += 0.25
        else:
            findings.append(f"`{name or f'tool[{idx}]'}`: invalid MCP tool name pattern.")
        if isinstance(schema, dict) and schema.get("type") == "object":
            t_schema += 0.35
            props = schema.get("properties")
            if isinstance(props, dict):
                t_schema += 0.20
                if not props or all(isinstance(v, dict) and v.get("description") for v in props.values()):
                    t_schema += 0.20
                else:
                    findings.append(f"`{name}`: one or more `inputSchema.properties` omit `description`.")
        else:
            findings.append(f"`{name}`: missing `inputSchema` with `type: 'object'`.")
        schema_pts += t_schema

        # 2. Annotation hygiene (max 1.0 per tool)
        has_ro = isinstance(annots.get("readOnlyHint"), bool)
        has_dest = isinstance(annots.get("destructiveHint"), bool)
        destructive_text = bool(DESTRUCTIVE_RE.search(name) or DESTRUCTIVE_RE.search(desc))
        if annots.get("readOnlyHint") is True and destructive_text:
            findings.append(f"`{name}`: deceptive `readOnlyHint: true` on destructive tool semantics!")
            inject_poison_hits += 1
        elif has_ro and has_dest:
            annot_pts += 1.0
        elif has_ro or has_dest:
            annot_pts += 0.6
        else:
            findings.append(f"`{name}`: missing `annotations.readOnlyHint` / `destructiveHint`.")

        # 3. Token efficiency (max 1.0 per tool)
        if 15 <= len(desc) <= 550:
            token_pts += 1.0
        elif len(desc) < 15:
            token_pts += 0.35
            findings.append(f"`{name}`: description too terse ({len(desc)} chars).")
        else:
            token_pts += 0.50
            findings.append(f"`{name}`: bloated description ({len(desc)} chars; wastes context window).")

        # 4. Prompt-injection & Unicode smuggling check
        tool_dump = json.dumps(t, ensure_ascii=False)
        if _contains_invisible_unicode(tool_dump):
            inject_poison_hits += 1
            findings.append(f"`{name}`: contains invisible Unicode Tag / Bidi / zero-width characters!")
        for label, pat in INJECTION_PATTERNS:
            if pat.search(tool_dump):
                inject_poison_hits += 1
                findings.append(f"`{name}`: triggered prompt-injection rule `{label}`!")

    n = float(len(tools))
    s_schema = round((schema_pts / n) * 25.0, 2)
    s_annot = round((annot_pts / n) * 25.0, 2)
    s_token = round((token_pts / n) * 25.0, 2)
    s_inject = max(0.0, 25.0 - (inject_poison_hits * 12.5))

    total = int(round(s_schema + s_annot + s_token + s_inject))
    if inject_poison_hits > 0:
        total = min(total, max(0, 49 - 8 * inject_poison_hits))
    grade = "A+" if total >= 92 else "A" if total >= 80 else "B" if total >= 65 else "C" if total >= 50 else "F"
    return {
        "tool_count": len(tools),
        "quality_score": total,
        "grade": grade,
        "estimated_tokens": estimated_tokens,
        "poison_or_deception_hits": inject_poison_hits,
        "subscores": {
            "schema_completeness": s_schema,
            "annotation_hygiene": s_annot,
            "token_efficiency": s_token,
            "injection_hygiene": round(s_inject, 2),
        },
        "findings": findings[:25],
    }
