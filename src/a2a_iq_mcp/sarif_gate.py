"""OASIS SARIF `v2.1.0` & GitHub Actions `$GITHUB_STEP_SUMMARY` Gate (`iq_export_ci_sarif` & `ci-gate`).

Evaluates an A2A AgentCard (JSON object, local `.json` path, or live HTTPS URL), `.mcpb` bundle/manifest,
or `iq_submit_answers` session result against `min_iq` (default `130`), emitting:
- Valid OASIS SARIF `v2.1.0` JSON ready for `github/codeql-action/upload-sarif@v3`
- Crisp `$GITHUB_STEP_SUMMARY` Markdown report table
- Deterministic CI exit code (`0` if `evaluated_iq >= min_iq` and `0` `CRITICAL` findings, else `2`)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import __version__
from .attestation import StrictJsonSmugglingError, jcs_sha256, strict_json_loads
from .mcpb_auditor import audit_mcpb_bundle
from .prober import _audit_s4_protojson_hygiene, is_public_global_ip, probe_live_a2a_agent
from .session import resolve_tier

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
REPO_INFO_URI = "https://github.com/khoap1220-hue/a2a-iq-mcp"


def _sarif_level(severity: str) -> str:
    sev = severity.upper()
    if sev in ("CRITICAL", "HIGH"):
        return "error"
    if sev == "MEDIUM":
        return "warning"
    return "note"


def _audit_offline_agent_card(card: dict[str, Any], source_uri: str, pre_findings: list[dict[str, str]]) -> dict[str, Any]:
    """Deterministic offline AgentCard v1.0.1 + S4-REJECT-005 + JCS/JWKS readiness scorer (0-100 -> IQ 60-160)."""
    findings: list[dict[str, str]] = list(pre_findings)
    score = 20  # Valid parseable JSON object

    has_name = bool(str(card.get("name", "")).strip())
    has_desc = bool(str(card.get("description", "")).strip())
    has_ver = bool(str(card.get("version", "")).strip())
    score += (5 if has_name else 0) + (5 if has_desc else 0) + (5 if has_ver else 0)
    if not (has_name and has_desc and has_ver):
        findings.append(
            {
                "rule_id": "A2A_CARD_IDENTITY_INCOMPLETE",
                "severity": "MEDIUM",
                "message": "AgentCard omits one or more required identity fields (`name`, `description`, `version`).",
                "uri": source_uri,
            }
        )

    ifaces = card.get("supportedInterfaces")
    top_url = str(card.get("url", "")).strip()
    if isinstance(ifaces, list) and ifaces:
        https_v1 = [
            i
            for i in ifaces
            if isinstance(i, dict)
            and str(i.get("url", "")).startswith("https://")
            and str(i.get("protocolBinding", "")).strip()
        ]
        cleartext = [
            i for i in ifaces if isinstance(i, dict) and str(i.get("url", "")).startswith("http://")
        ]
        if cleartext:
            findings.append(
                {
                    "rule_id": "A2A_CARD_CLEARTEXT_HTTP_INTERFACE",
                    "severity": "HIGH",
                    "message": "`supportedInterfaces[]` exposes cleartext `http://` endpoint.",
                    "uri": source_uri,
                }
            )
        if https_v1:
            score += 20
            iface_urls = {str(i.get("url")).strip() for i in https_v1}
            if top_url and top_url not in iface_urls:
                findings.append(
                    {
                        "rule_id": "A2A_CARD_SPLIT_BRAIN_URL",
                        "severity": "MEDIUM",
                        "message": f"Split-brain drift: top-level `url` ({top_url}) mismatches `supportedInterfaces`.",
                        "uri": source_uri,
                    }
                )
            else:
                score += 5
        else:
            findings.append(
                {
                    "rule_id": "A2A_CARD_MISSING_HTTPS_BINDING",
                    "severity": "HIGH",
                    "message": "`supportedInterfaces[]` lacks a valid `https://` `protocolBinding` entry.",
                    "uri": source_uri,
                }
            )
    else:
        findings.append(
            {
                "rule_id": "A2A_CARD_MISSING_SUPPORTED_INTERFACES",
                "severity": "HIGH",
                "message": "Missing A2A v1.0.1 `supportedInterfaces[]` binding array.",
                "uri": source_uri,
            }
        )

    # Check embedded URLs for obvious SSRF literals (`localhost`, `127.0.0.1`, `169.254.169.254`)
    candidate_urls = [top_url] + [
        str(i.get("url", "")) for i in (ifaces or []) if isinstance(i, dict)
    ]
    for u in candidate_urls:
        if not u:
            continue
        low_u = u.lower()
        if "169.254.169.254" in low_u or "localhost" in low_u or "127.0.0.1" in low_u or ".internal" in low_u:
            findings.append(
                {
                    "rule_id": "A2A_CARD_SSRF_ENDPOINT",
                    "severity": "CRITICAL",
                    "message": f"AgentCard endpoint `{u}` references loopback/internal/metadata host.",
                    "uri": source_uri,
                }
            )
        else:
            # Check raw IP literal if present
            host_part = low_u.split("://")[-1].split("/")[0].split(":")[0]
            if host_part.replace(".", "").isdigit() and not is_public_global_ip(host_part):
                findings.append(
                    {
                        "rule_id": "A2A_CARD_PRIVATE_IP_ENDPOINT",
                        "severity": "CRITICAL",
                        "message": f"AgentCard endpoint `{u}` uses non-public IP literal.",
                        "uri": source_uri,
                    }
                )

    skills = card.get("skills")
    if isinstance(skills, list) and len(skills) >= 1:
        valid_skills = all(
            isinstance(s, dict) and s.get("id") and s.get("name") and s.get("description")
            for s in skills
        )
        score += 12 if valid_skills else 6
        if not valid_skills:
            findings.append(
                {
                    "rule_id": "A2A_CARD_INCOMPLETE_SKILLS",
                    "severity": "LOW",
                    "message": "One or more `skills[]` entries omit `id`, `name`, or `description`.",
                    "uri": source_uri,
                }
            )
    else:
        findings.append(
            {
                "rule_id": "A2A_CARD_EMPTY_SKILLS",
                "severity": "MEDIUM",
                "message": "AgentCard declares zero `skills[]`.",
                "uri": source_uri,
            }
        )

    if isinstance(card.get("capabilities"), dict):
        score += 8
    else:
        findings.append(
            {
                "rule_id": "A2A_CARD_MISSING_CAPABILITIES",
                "severity": "LOW",
                "message": "AgentCard omits `capabilities` object.",
                "uri": source_uri,
            }
        )

    sigs = card.get("signatures")
    if isinstance(sigs, list) and sigs:
        alg_none = any(
            isinstance(s, dict) and str((s.get("header") or {}).get("alg", "")).lower() == "none"
            for s in sigs
        )
        if alg_none:
            findings.append(
                {
                    "rule_id": "A2A_CARD_ALG_NONE_SIGNATURE",
                    "severity": "CRITICAL",
                    "message": "AgentCard `signatures[]` uses forbidden `alg: 'none'` downgrade.",
                    "uri": source_uri,
                }
            )
        else:
            score += 20
    else:
        findings.append(
            {
                "rule_id": "A2A_CARD_UNSIGNED",
                "severity": "MEDIUM",
                "message": "Unsigned AgentCard (`signatures[]` absent; recommend RFC 8785 JCS + Ed25519 JWKS).",
                "uri": source_uri,
            }
        )

    s4_pts, s4_status, s4_gaps = _audit_s4_protojson_hygiene(card)
    if s4_status == "VIOLATION_S4_REJECT_005":
        score = max(0, score - 25)
        for g in s4_gaps:
            findings.append(
                {
                    "rule_id": "S4_REJECT_005_PROTOJSON_SMUGGLING",
                    "severity": "CRITICAL",
                    "message": g,
                    "uri": source_uri,
                }
            )
    elif s4_gaps:
        score = max(0, score - (15 - s4_pts))
        for g in s4_gaps:
            findings.append(
                {
                    "rule_id": "A2A_CARD_NON_STANDARD_KEYS",
                    "severity": "MEDIUM",
                    "message": g,
                    "uri": source_uri,
                }
            )

    unsigned_copy = {k: v for k, v in card.items() if k != "signatures"}
    card_jcs_digest = jcs_sha256(unsigned_copy)

    critical_count = sum(1 for f in findings if f["severity"] == "CRITICAL")
    iq_val = 60 + max(0, min(100, score))
    if critical_count > 0:
        iq_val = min(iq_val, 95)

    return {
        "target_kind": "agent_card",
        "target_label": str(card.get("name") or source_uri),
        "artifact_uri": source_uri,
        "evaluated_iq": iq_val,
        "card_jcs_sha256": card_jcs_digest,
        "findings": findings,
    }


def _detect_and_evaluate(
    target: Any,
    target_type: str = "auto",
    *,
    http_fetcher: Any = None,
) -> dict[str, Any]:
    norm_type = str(target_type or "auto").strip().lower()
    if norm_type not in ("auto", "agent_card", "mcpb", "session_result"):
        raise ValueError("`target_type` must be 'auto', 'agent_card', 'mcpb', or 'session_result'.")

    # 1. Dict input
    if isinstance(target, dict):
        if norm_type == "session_result" or (
            norm_type == "auto" and "iq_score" in target and "dimension_scores" in target
        ):
            iq_val = max(60, min(160, int(target["iq_score"])))
            diags = target.get("failure_diagnostics") or []
            findings = [
                {
                    "rule_id": f"A2A_IQ_DIAG_{str(d).split(':', 1)[0].split('.', 1)[0]}",
                    "severity": "HIGH" if iq_val < 115 else "MEDIUM",
                    "message": str(d),
                    "uri": "a2a-iq-session.json",
                }
                for d in diags
            ]
            return {
                "target_kind": "session_result",
                "target_label": str(target.get("model_name") or "Evaluated Agent"),
                "artifact_uri": "a2a-iq-session.json",
                "evaluated_iq": iq_val,
                "findings": findings,
            }

        if norm_type == "mcpb" or (
            norm_type == "auto" and ("manifest_version" in target or "dxt_version" in target or "mcp_config" in json.dumps(target))
        ):
            rep = audit_mcpb_bundle(target)
            return {
                "target_kind": "mcpb",
                "target_label": str(rep["bundle_name"]),
                "artifact_uri": "manifest.json",
                "evaluated_iq": int(rep["mcpb_iq"]),
                "findings": [
                    {
                        "rule_id": f["code"],
                        "severity": f["severity"],
                        "message": f["message"],
                        "uri": "manifest.json",
                    }
                    for f in rep["findings"]
                ],
            }

        return _audit_offline_agent_card(target, "agent-card.json", [])

    if not isinstance(target, (str, Path)):
        raise ValueError("`target` must be a string (URL, path, or JSON) or JSON object.")

    raw = str(target).strip()
    if not raw:
        raise ValueError("`target` cannot be empty.")

    # 2. Live URL
    if raw.startswith(("https://", "http://")) and norm_type in ("auto", "agent_card"):
        probe_kwargs: dict[str, Any] = {}
        if http_fetcher is not None:
            probe_kwargs["http_fetcher"] = http_fetcher
        live = probe_live_a2a_agent(raw, strict_v1=True, **probe_kwargs)
        blocked = bool(live.get("blocked_by_ssrf_guard"))
        score = int(live.get("readiness_score", 0))
        iq_val = 60 if blocked or not live.get("ok") else (60 + max(0, min(100, score)))
        findings = [
            {
                "rule_id": (
                    "A2A_SSRF_GUARD_BLOCKED"
                    if blocked
                    else ("S4_REJECT_005_PROTOJSON_SMUGGLING" if "S4-REJECT-005" in str(f) else "A2A_LIVE_PROBE_FINDING")
                ),
                "severity": "CRITICAL" if (blocked or "S4-REJECT-005" in str(f) or not live.get("ok")) else "MEDIUM",
                "message": str(f),
                "uri": "agent-card.json",
            }
            for f in live.get("findings", [])
        ]
        if any(f["severity"] == "CRITICAL" for f in findings):
            iq_val = min(iq_val, 95)
        return {
            "target_kind": "agent_card",
            "target_label": str(live.get("agent_name") or raw),
            "artifact_uri": "agent-card.json",
            "evaluated_iq": iq_val,
            "findings": findings,
        }

    # 3. Inline JSON string
    if raw.startswith("{"):
        pre_findings: list[dict[str, str]] = []
        try:
            parsed = strict_json_loads(raw)
        except StrictJsonSmugglingError as exc:
            pre_findings.append(
                {
                    "rule_id": exc.code,
                    "severity": "CRITICAL",
                    "message": str(exc),
                    "uri": "agent-card.json",
                }
            )
            parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise ValueError("Inline JSON `target` must decode to a JSON object.")
        if pre_findings and norm_type in ("auto", "agent_card") and "iq_score" not in parsed and "manifest_version" not in parsed:
            return _audit_offline_agent_card(parsed, "agent-card.json", pre_findings)
        res = _detect_and_evaluate(parsed, target_type=norm_type, http_fetcher=http_fetcher)
        res["findings"] = pre_findings + res["findings"]
        if pre_findings:
            res["evaluated_iq"] = min(int(res["evaluated_iq"]), 95)
        return res

    # 4. Filesystem path (`.mcpb`, directory, `manifest.json`, or `agent-card.json`)
    path_obj = Path(raw)
    if not path_obj.exists():
        raise ValueError(f"Target file or directory not found: {raw}")

    if (
        norm_type == "mcpb"
        or path_obj.is_dir()
        or path_obj.suffix.lower() in (".mcpb", ".dxt", ".zip")
        or path_obj.name.lower() == "manifest.json"
    ):
        rep = audit_mcpb_bundle(path_obj)
        rel_uri = path_obj.name if path_obj.is_file() else "manifest.json"
        return {
            "target_kind": "mcpb",
            "target_label": str(rep["bundle_name"]),
            "artifact_uri": rel_uri,
            "evaluated_iq": int(rep["mcpb_iq"]),
            "findings": [
                {
                    "rule_id": f["code"],
                    "severity": f["severity"],
                    "message": f["message"],
                    "uri": rel_uri,
                }
                for f in rep["findings"]
            ],
        }

    # JSON file on disk -> parse and route
    raw_file_text = path_obj.read_text(encoding="utf-8")
    pre_file_findings: list[dict[str, str]] = []
    try:
        file_doc = strict_json_loads(raw_file_text)
    except StrictJsonSmugglingError as exc:
        pre_file_findings.append(
            {
                "rule_id": exc.code,
                "severity": "CRITICAL",
                "message": str(exc),
                "uri": path_obj.name,
            }
        )
        file_doc = json.loads(raw_file_text)

    if not isinstance(file_doc, dict):
        raise ValueError(f"JSON file `{path_obj}` must contain a root object.")

    if norm_type == "auto" and ("iq_score" in file_doc and "dimension_scores" in file_doc):
        res = _detect_and_evaluate(file_doc, target_type="session_result")
        res["artifact_uri"] = path_obj.name
        return res
    if norm_type == "auto" and ("manifest_version" in file_doc or "dxt_version" in file_doc):
        rep = audit_mcpb_bundle(path_obj)
        return {
            "target_kind": "mcpb",
            "target_label": str(rep["bundle_name"]),
            "artifact_uri": path_obj.name,
            "evaluated_iq": int(rep["mcpb_iq"]),
            "findings": [
                {
                    "rule_id": f["code"],
                    "severity": f["severity"],
                    "message": f["message"],
                    "uri": path_obj.name,
                }
                for f in rep["findings"]
            ],
        }

    return _audit_offline_agent_card(file_doc, path_obj.name, pre_file_findings)


def build_sarif_v210(evaluations: list[dict[str, Any]], min_iq: int) -> dict[str, Any]:
    """Construct an OASIS SARIF `v2.1.0` report from one or more evaluated targets."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for ev in evaluations:
        ev_iq = int(ev["evaluated_iq"])
        uri = str(ev.get("artifact_uri") or "agent-card.json")
        label = str(ev.get("target_label") or uri)

        for f in ev["findings"]:
            rid = str(f["rule_id"])
            lvl = _sarif_level(str(f["severity"]))
            if rid not in rules_by_id:
                rules_by_id[rid] = {
                    "id": rid,
                    "name": rid,
                    "shortDescription": {"text": f"A2A/MCP Security & Conformance Rule ({rid})"},
                    "helpUri": "https://khoaphan.dev/a2a-iq/",
                    "defaultConfiguration": {"level": lvl},
                }
            results.append(
                {
                    "ruleId": rid,
                    "level": lvl,
                    "message": {"text": f"[{label}] {f['message']}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": str(f.get("uri") or uri)},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                }
            )

        if ev_iq < min_iq:
            gate_rid = "A2A_IQ_BELOW_THRESHOLD"
            if gate_rid not in rules_by_id:
                rules_by_id[gate_rid] = {
                    "id": gate_rid,
                    "name": gate_rid,
                    "shortDescription": {"text": "Evaluated A2A/MCP IQ fell below CI minimum threshold."},
                    "helpUri": "https://khoaphan.dev/a2a-iq/",
                    "defaultConfiguration": {"level": "error"},
                }
            results.append(
                {
                    "ruleId": gate_rid,
                    "level": "error",
                    "message": {
                        "text": f"Target '{label}' scored IQ {ev_iq} (minimum required: {min_iq})."
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                }
            )

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "a2a-iq-mcp",
                        "version": __version__,
                        "informationUri": REPO_INFO_URI,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
                "invocations": [{"executionSuccessful": True}],
            }
        ],
    }


def build_step_summary_markdown(evaluations: list[dict[str, Any]], min_iq: int, passed: bool) -> str:
    """Render a GitHub Actions `$GITHUB_STEP_SUMMARY` Markdown table."""
    verdict_str = "PASS" if passed else "FAIL"
    lines = [
        f"## A2A & MCP Agent IQ CI Gate (`v{__version__}`) — `{verdict_str}`",
        "",
        f"- **Minimum Required IQ:** `{min_iq}`",
        f"- **Gate Verdict:** **`{verdict_str}`**",
        "",
        "| Target | Kind | Evaluated IQ | Tier | Critical | Findings | Status |",
        "| :--- | :---: | :---: | :--- | :---: | :---: | :---: |",
    ]
    for ev in evaluations:
        iq_v = int(ev["evaluated_iq"])
        tier_lbl = resolve_tier(iq_v)["label"]
        crit = sum(1 for f in ev["findings"] if f["severity"] == "CRITICAL")
        row_ok = iq_v >= min_iq and crit == 0
        safe_lbl = str(ev["target_label"]).replace("|", "\\|")
        lines.append(
            f"| `{safe_lbl}` | `{ev['target_kind']}` | **`{iq_v}/160`** | `{tier_lbl}` | "
            f"`{crit}` | `{len(ev['findings'])}` | `{'PASS' if row_ok else 'FAIL'}` |"
        )

    all_findings = [
        (ev["target_label"], f) for ev in evaluations for f in ev["findings"]
    ]
    if all_findings:
        lines.extend(
            [
                "",
                "### Detected Findings",
                "",
                "| Severity | Rule ID | Target | Detail |",
                "| :---: | :--- | :--- | :--- |",
            ]
        )
        for lbl, f in all_findings[:25]:
            s_lbl = str(lbl).replace("|", "\\|")
            s_msg = str(f["message"]).replace("|", "\\|")
            lines.append(f"| `{f['severity']}` | `{f['rule_id']}` | `{s_lbl}` | {s_msg} |")

    return "\n".join(lines) + "\n"


def evaluate_and_export_ci_sarif(
    target: Any,
    min_iq: int = 130,
    target_type: str = "auto",
    *,
    http_fetcher: Any = None,
) -> dict[str, Any]:
    """Evaluate a single target against `min_iq` and emit OASIS SARIF `v2.1.0` + Step Summary."""
    clamped_min = max(60, min(160, int(min_iq)))
    ev = _detect_and_evaluate(target, target_type=target_type, http_fetcher=http_fetcher)
    return finalize_ci_gate_evaluations([ev], min_iq=clamped_min)


def finalize_ci_gate_evaluations(evaluations: list[dict[str, Any]], min_iq: int = 130) -> dict[str, Any]:
    """Combine 1+ target evaluations into a unified CI Gate SARIF v2.1.0 & Markdown summary."""
    if not evaluations:
        raise ValueError("At least one evaluation target (`--card` or `--mcpb`) is required.")
    clamped_min = max(60, min(160, int(min_iq)))
    effective_iq = min(int(e["evaluated_iq"]) for e in evaluations)
    critical_count = sum(
        1 for e in evaluations for f in e["findings"] if f["severity"] == "CRITICAL"
    )
    total_findings = sum(len(e["findings"]) for e in evaluations)
    passed = effective_iq >= clamped_min and critical_count == 0
    sarif_doc = build_sarif_v210(evaluations, clamped_min)
    summary_md = build_step_summary_markdown(evaluations, clamped_min, passed)

    return {
        "passed": passed,
        "exit_code": 0 if passed else 2,
        "evaluated_iq": effective_iq,
        "min_iq": clamped_min,
        "tier": resolve_tier(effective_iq)["label"],
        "target_kind": evaluations[0]["target_kind"] if len(evaluations) == 1 else "multi_target",
        "target_label": evaluations[0]["target_label"] if len(evaluations) == 1 else f"{len(evaluations)} targets",
        "critical_count": critical_count,
        "findings_count": total_findings,
        "findings": [f for e in evaluations for f in e["findings"]],
        "sarif": sarif_doc,
        "step_summary_markdown": summary_md,
    }
