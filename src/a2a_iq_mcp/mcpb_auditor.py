"""Anthropic `.mcpb` Manifest `v0.3` & Zero-Crash Offline Bundle Auditor (`iq_audit_mcpb_bundle`).

Audits a `.mcpb` archive file, unpacked bundle directory, `manifest.json` file path, or raw
`manifest.json` JSON string/dict across 6 deterministic production gates:
1. `manifest_version == "0.3"` & required identity metadata (`20` pts)
2. `${__dirname}` external-`cwd` entry-point safety & `-B` bytecode guard (`20` pts)
3. Unexpanded `${user_config.*}` zero-env cold-start crash immunity (`20` pts)
4. `icon.png` `256x256` PNG signature & IHDR header verification (`15` pts)
5. `tools[]` & `prompts[]` declaration completeness + 5-layer anti-poisoning (`15` pts)
6. Archive bloat, `.pyc` / `__pycache__` hygiene & secret file exclusion (`10` pts)
"""

from __future__ import annotations

import json
import re
import struct
import zipfile
from pathlib import Path
from typing import Any

from .attestation import StrictJsonSmugglingError, strict_json_loads
from .prober import INJECTION_PATTERNS, _contains_invisible_unicode
from .session import resolve_tier

_USER_CONFIG_MACRO_RE = re.compile(r"\$\{\s*user_config\.([a-zA-Z0-9_.-]+)\s*\}")
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_SECRET_ARCHIVE_BASENAMES: frozenset[str] = frozenset(
    {".env", ".env.local", ".env.production", "id_rsa", "id_ed25519", "credentials.json"}
)


def _make_finding(code: str, severity: str, message: str) -> dict[str, str]:
    return {"code": code, "severity": severity, "message": message}


def _inspect_png_bytes(raw: bytes) -> tuple[bool, int, int, str]:
    """Validate PNG magic bytes and parse `(width, height)` from the `IHDR` chunk."""
    if len(raw) < 24 or raw[:8] != _PNG_MAGIC:
        return False, 0, 0, "File lacks valid 8-byte PNG signature."
    chunk_len = struct.unpack(">I", raw[8:12])[0]
    chunk_type = raw[12:16]
    if chunk_type != b"IHDR" or chunk_len < 13 or len(raw) < 24:
        return False, 0, 0, "Corrupted PNG: missing leading IHDR chunk."
    width, height = struct.unpack(">II", raw[16:24])
    return True, int(width), int(height), "OK"


def _load_bundle_context(bundle_target: Any) -> dict[str, Any]:
    """Load manifest object plus optional binary archive/directory metadata."""
    ctx: dict[str, Any] = {
        "source_mode": "manifest_only",
        "source_label": "inline-manifest",
        "manifest": None,
        "icon_bytes": None,
        "file_entries": [],
        "total_bytes": 0,
        "load_errors": [],
    }

    if isinstance(bundle_target, dict):
        ctx["manifest"] = bundle_target
        return ctx

    if not isinstance(bundle_target, (str, Path)):
        raise ValueError("`bundle_target` must be a `.mcpb` path, directory path, JSON string, or dict.")

    raw_str = str(bundle_target).strip()
    if not raw_str:
        raise ValueError("`bundle_target` cannot be empty.")

    if raw_str.startswith("{"):
        try:
            parsed = strict_json_loads(raw_str)
        except StrictJsonSmugglingError as exc:
            ctx["load_errors"].append(_make_finding(exc.code, "CRITICAL", str(exc)))
            parsed = json.loads(raw_str)
        except ValueError as exc:
            raise ValueError(f"Malformed `manifest.json` string: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("`manifest.json` root must be a JSON object.")
        ctx["manifest"] = parsed
        return ctx

    candidate_path = Path(raw_str)
    if not candidate_path.exists():
        raise ValueError(f"Bundle path does not exist: {raw_str}")

    if candidate_path.is_file() and candidate_path.name.lower() == "manifest.json":
        ctx["source_label"] = str(candidate_path)
        raw_manifest = candidate_path.read_text(encoding="utf-8")
        try:
            parsed = strict_json_loads(raw_manifest)
        except StrictJsonSmugglingError as exc:
            ctx["load_errors"].append(_make_finding(exc.code, "CRITICAL", str(exc)))
            parsed = json.loads(raw_manifest)
        if not isinstance(parsed, dict):
            raise ValueError("`manifest.json` root must be a JSON object.")
        ctx["manifest"] = parsed
        parent_dir = candidate_path.parent
        icon_rel = str(parsed.get("icon", "")).strip()
        if icon_rel and (parent_dir / icon_rel).is_file():
            ctx["source_mode"] = "directory"
            ctx["icon_bytes"] = (parent_dir / icon_rel).read_bytes()
            files = [p for p in parent_dir.rglob("*") if p.is_file() and ".git" not in p.parts]
            ctx["file_entries"] = [p.relative_to(parent_dir).as_posix() for p in files]
            ctx["total_bytes"] = sum(p.stat().st_size for p in files)
        return ctx

    if candidate_path.is_file():
        ctx["source_mode"] = "archive"
        ctx["source_label"] = candidate_path.name
        ctx["total_bytes"] = candidate_path.stat().st_size
        if not zipfile.is_zipfile(candidate_path):
            raise ValueError(f"File is not a valid ZIP/.mcpb archive: {candidate_path}")
        with zipfile.ZipFile(candidate_path, "r") as zf:
            names = zf.namelist()
            ctx["file_entries"] = list(names)
            manifest_member = next(
                (n for n in names if n == "manifest.json" or n.endswith("/manifest.json")),
                None,
            )
            if manifest_member is None:
                ctx["load_errors"].append(
                    _make_finding(
                        "MCPB_MISSING_MANIFEST",
                        "CRITICAL",
                        "Archive does not contain `manifest.json`.",
                    )
                )
                ctx["manifest"] = {}
                return ctx
            prefix = manifest_member[: -len("manifest.json")]
            raw_bytes = zf.read(manifest_member)
            try:
                parsed = strict_json_loads(raw_bytes)
            except StrictJsonSmugglingError as exc:
                ctx["load_errors"].append(_make_finding(exc.code, "CRITICAL", str(exc)))
                parsed = json.loads(raw_bytes.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("Archive `manifest.json` root must be a JSON object.")
            ctx["manifest"] = parsed
            icon_rel = str(parsed.get("icon", "")).strip().lstrip("./")
            if icon_rel:
                icon_member = f"{prefix}{icon_rel}"
                if icon_member in names:
                    ctx["icon_bytes"] = zf.read(icon_member)
        return ctx

    if candidate_path.is_dir():
        ctx["source_mode"] = "directory"
        ctx["source_label"] = candidate_path.name or str(candidate_path)
        m_file = candidate_path / "manifest.json"
        files = [p for p in candidate_path.rglob("*") if p.is_file() and ".git" not in p.parts]
        ctx["file_entries"] = [p.relative_to(candidate_path).as_posix() for p in files]
        ctx["total_bytes"] = sum(p.stat().st_size for p in files)
        if not m_file.is_file():
            ctx["load_errors"].append(
                _make_finding(
                    "MCPB_MISSING_MANIFEST",
                    "CRITICAL",
                    "Directory does not contain `manifest.json`.",
                )
            )
            ctx["manifest"] = {}
            return ctx
        raw_manifest = m_file.read_text(encoding="utf-8")
        try:
            parsed = strict_json_loads(raw_manifest)
        except StrictJsonSmugglingError as exc:
            ctx["load_errors"].append(_make_finding(exc.code, "CRITICAL", str(exc)))
            parsed = json.loads(raw_manifest)
        if not isinstance(parsed, dict):
            raise ValueError("Directory `manifest.json` root must be a JSON object.")
        ctx["manifest"] = parsed
        icon_rel = str(parsed.get("icon", "")).strip().lstrip("./")
        if icon_rel and (candidate_path / icon_rel).is_file():
            ctx["icon_bytes"] = (candidate_path / icon_rel).read_bytes()
        return ctx

    raise ValueError(f"Unsupported `bundle_target`: {raw_str}")


def audit_mcpb_bundle(bundle_target: Any) -> dict[str, Any]:
    """Audit a `.mcpb` archive, directory, or `manifest.json` against Anthropic `.mcpb v0.3` gates."""
    ctx = _load_bundle_context(bundle_target)
    manifest: dict[str, Any] = ctx["manifest"] or {}
    findings: list[dict[str, str]] = list(ctx["load_errors"])
    mode = str(ctx["source_mode"])
    entries: list[str] = list(ctx["file_entries"])

    # 1. Manifest v0.3 & Core Identity (0-20)
    pts_manifest = 0.0
    m_ver = str(manifest.get("manifest_version", "")).strip()
    if m_ver == "0.3":
        pts_manifest += 10.0
    elif "dxt_version" in manifest:
        pts_manifest += 2.0
        findings.append(
            _make_finding(
                "MCPB_LEGACY_DXT_VERSION",
                "HIGH",
                "Uses deprecated `dxt_version`; upgrade to `manifest_version: '0.3'`.",
            )
        )
    else:
        findings.append(
            _make_finding(
                "MCPB_INVALID_MANIFEST_VERSION",
                "CRITICAL",
                f"Expected `manifest_version == '0.3'`, got {m_ver!r}.",
            )
        )

    required_meta = ("name", "version", "description", "license")
    missing_meta = [k for k in required_meta if not str(manifest.get(k, "")).strip()]
    author = manifest.get("author")
    has_author = isinstance(author, dict) and bool(str(author.get("name", "")).strip())
    if not missing_meta and has_author:
        pts_manifest += 10.0
    else:
        pts_manifest += max(0.0, 10.0 - 2.5 * (len(missing_meta) + (0 if has_author else 1)))
        findings.append(
            _make_finding(
                "MCPB_MISSING_IDENTITY_FIELDS",
                "MEDIUM",
                f"Missing required manifest metadata: {missing_meta + ([] if has_author else ['author.name'])}.",
            )
        )

    # 2. `${__dirname}` External-cwd Entry-Point Safety (0-20)
    pts_entrypoint = 0.0
    server = manifest.get("server") if isinstance(manifest.get("server"), dict) else {}
    mcp_cfg = server.get("mcp_config") if isinstance(server.get("mcp_config"), dict) else {}
    cmd = str(mcp_cfg.get("command", "")).strip()
    args = mcp_cfg.get("args") if isinstance(mcp_cfg.get("args"), list) else []
    entry_pt = str(server.get("entry_point", "")).strip().lstrip("./")

    if cmd and args:
        pts_entrypoint += 6.0
        joined_args = " ".join(str(a) for a in args)
        if "${__dirname}" in joined_args:
            pts_entrypoint += 10.0
        else:
            findings.append(
                _make_finding(
                    "MCPB_RELATIVE_CWD_CRASH_RISK",
                    "CRITICAL",
                    "`server.mcp_config.args` omits `${__dirname}/`; bundle crashes when spawned from an external working directory.",
                )
            )
        if str(server.get("type", "")).lower() == "python":
            if "-B" in [str(a) for a in args] or (
                isinstance(mcp_cfg.get("env"), dict)
                and str(mcp_cfg["env"].get("PYTHONDONTWRITEBYTECODE", "")) == "1"
            ):
                pts_entrypoint += 4.0
            else:
                pts_entrypoint += 2.0
                findings.append(
                    _make_finding(
                        "MCPB_PYTHON_BYTECODE_FLAG_MISSING",
                        "LOW",
                        "Python `.mcpb` server should pass `-B` in `mcp_config.args` to avoid writing `.pyc` into bundle cache.",
                    )
                )
        else:
            pts_entrypoint += 4.0
    else:
        findings.append(
            _make_finding(
                "MCPB_MISSING_MCP_CONFIG",
                "CRITICAL",
                "Missing `server.mcp_config.command` or `args` array.",
            )
        )

    if mode in ("archive", "directory") and entry_pt:
        if not any(e == entry_pt or e.endswith(f"/{entry_pt}") for e in entries):
            pts_entrypoint = max(0.0, pts_entrypoint - 10.0)
            findings.append(
                _make_finding(
                    "MCPB_ENTRYPOINT_NOT_FOUND",
                    "CRITICAL",
                    f"Declared `server.entry_point` ({entry_pt!r}) is missing from bundle files.",
                )
            )

    # 3. Unexpanded `${user_config.*}` Zero-Env Cold-Start Safety (0-20)
    pts_user_cfg = 20.0
    user_cfg_schema = manifest.get("user_config") if isinstance(manifest.get("user_config"), dict) else {}
    env_map = mcp_cfg.get("env") if isinstance(mcp_cfg.get("env"), dict) else {}
    macro_targets: list[tuple[str, str]] = []
    for arg_val in args:
        for m in _USER_CONFIG_MACRO_RE.finditer(str(arg_val)):
            macro_targets.append(("args", m.group(1)))
    for env_k, env_v in env_map.items():
        for m in _USER_CONFIG_MACRO_RE.finditer(str(env_v)):
            macro_targets.append((f"env.{env_k}", m.group(1)))

    for loc, cfg_key in macro_targets:
        spec = user_cfg_schema.get(cfg_key)
        if not isinstance(spec, dict):
            pts_user_cfg -= 15.0
            findings.append(
                _make_finding(
                    "MCPB_UNDECLARED_USER_CONFIG_MACRO",
                    "CRITICAL",
                    f"`{loc}` references `${{user_config.{cfg_key}}}` which is not declared in `user_config` (passes literal unexpanded macro string at runtime).",
                )
            )
        elif not bool(spec.get("required", False)) and "default" not in spec:
            pts_user_cfg -= 10.0
            findings.append(
                _make_finding(
                    "MCPB_UNEXPANDED_OPTIONAL_USER_CONFIG",
                    "HIGH",
                    f"`{loc}` injects optional `${{user_config.{cfg_key}}}` without a `default`; ensure server handles empty or literal unexpanded `${{user_config.*}}` on cold start.",
                )
            )
    pts_user_cfg = max(0.0, pts_user_cfg)

    # 4. `icon.png` 256x256 PNG Signature & IHDR Verification (0-15)
    pts_icon = 0.0
    icon_field = str(manifest.get("icon", "")).strip()
    icon_info: dict[str, Any] = {"declared": icon_field or None, "verified_mode": mode}
    if not icon_field:
        findings.append(
            _make_finding(
                "MCPB_MISSING_ICON_FIELD",
                "MEDIUM",
                "Manifest omits `icon` (`icon.png` 256x256 RGBA PNG recommended for Desktop & Registry).",
            )
        )
    elif mode == "manifest_only":
        if icon_field.lower().endswith(".png"):
            pts_icon = 15.0
        else:
            pts_icon = 7.0
            findings.append(
                _make_finding(
                    "MCPB_NON_PNG_ICON",
                    "LOW",
                    f"`icon` ({icon_field!r}) should be a `256x256` `.png` image.",
                )
            )
    else:
        icon_bytes = ctx.get("icon_bytes")
        if not icon_bytes:
            findings.append(
                _make_finding(
                    "MCPB_ICON_FILE_MISSING",
                    "HIGH",
                    f"Declared `icon` ({icon_field!r}) not found inside bundle.",
                )
            )
        else:
            ok_png, w, h, png_note = _inspect_png_bytes(icon_bytes)
            icon_info.update({"valid_png": ok_png, "width": w, "height": h, "bytes": len(icon_bytes)})
            if not ok_png:
                findings.append(_make_finding("MCPB_CORRUPT_ICON_PNG", "HIGH", png_note))
            elif w == 256 and h == 256 and len(icon_bytes) > 1024:
                pts_icon = 15.0
            elif w >= 128 and h >= 128 and w == h:
                pts_icon = 11.0
                findings.append(
                    _make_finding(
                        "MCPB_NON_256_ICON_DIMENSIONS",
                        "LOW",
                        f"`icon.png` is `{w}x{h}`; canonical `.mcpb` / MCP Registry size is `256x256`.",
                    )
                )
            else:
                pts_icon = 5.0
                findings.append(
                    _make_finding(
                        "MCPB_UNDERSIZED_OR_NON_SQUARE_ICON",
                        "MEDIUM",
                        f"`icon.png` dimensions `{w}x{h}` violate square `256x256` desktop standard.",
                    )
                )

    # 5. `tools[]` & `prompts[]` Completeness + Anti-Poisoning (0-15)
    pts_surface = 0.0
    tools_decl = manifest.get("tools")
    prompts_decl = manifest.get("prompts")
    if isinstance(tools_decl, list) and len(tools_decl) >= 1:
        valid_t = all(isinstance(t, dict) and t.get("name") and t.get("description") for t in tools_decl)
        pts_surface += 8.0 if valid_t else 4.0
        if not valid_t:
            findings.append(
                _make_finding(
                    "MCPB_INCOMPLETE_TOOL_DECLARATIONS",
                    "MEDIUM",
                    "One or more `manifest.tools[]` entries omit `name` or `description`.",
                )
            )
    else:
        findings.append(
            _make_finding(
                "MCPB_MISSING_TOOLS_ARRAY",
                "MEDIUM",
                "Manifest omits static `tools[]` preview array.",
            )
        )

    if isinstance(prompts_decl, list) and len(prompts_decl) >= 1:
        valid_p = all(isinstance(p, dict) and p.get("name") and p.get("description") for p in prompts_decl)
        pts_surface += 7.0 if valid_p else 4.0
        if not valid_p:
            findings.append(
                _make_finding(
                    "MCPB_INCOMPLETE_PROMPT_DECLARATIONS",
                    "LOW",
                    "One or more `manifest.prompts[]` entries omit `name` or `description`.",
                )
            )
    else:
        findings.append(
            _make_finding(
                "MCPB_MISSING_PROMPTS_ARRAY",
                "LOW",
                "Manifest omits `prompts[]` slash-command templates for Claude Desktop.",
            )
        )

    manifest_dump = json.dumps(manifest, ensure_ascii=False)
    if _contains_invisible_unicode(manifest_dump):
        pts_surface = 0.0
        findings.append(
            _make_finding(
                "MCPB_UNICODE_SMUGGLING",
                "CRITICAL",
                "Manifest contains invisible Unicode Tag / Bidi override characters.",
            )
        )
    for label, pat in INJECTION_PATTERNS:
        if pat.search(manifest_dump):
            pts_surface = 0.0
            findings.append(
                _make_finding(
                    "MCPB_MANIFEST_PROMPT_POISONING",
                    "CRITICAL",
                    f"Manifest triggered prompt-injection detector `{label}`.",
                )
            )
            break

    # 6. Archive Bloat, `.pyc` Hygiene & Secret Leak Check (0-10)
    pts_bloat = 10.0
    total_bytes = int(ctx["total_bytes"])
    if mode in ("archive", "directory"):
        if total_bytes > 50 * 1024 * 1024:
            pts_bloat -= 10.0
            findings.append(
                _make_finding(
                    "MCPB_SEVERE_ARCHIVE_BLOAT",
                    "CRITICAL",
                    f"Bundle size ({total_bytes} bytes) exceeds 50 MB desktop limit.",
                )
            )
        elif total_bytes > 15 * 1024 * 1024:
            pts_bloat -= 5.0
            findings.append(
                _make_finding(
                    "MCPB_ARCHIVE_BLOAT_WARNING",
                    "MEDIUM",
                    f"Bundle size ({total_bytes} bytes) exceeds 15 MB lean threshold.",
                )
            )

        pyc_hits = [e for e in entries if e.endswith((".pyc", ".pyo")) or "__pycache__/" in e]
        if pyc_hits:
            pts_bloat -= 5.0
            findings.append(
                _make_finding(
                    "MCPB_BUNDLED_PYCACHE_ARTIFACTS",
                    "MEDIUM",
                    f"Bundle contains {len(pyc_hits)} `.pyc`/`__pycache__` bytecode files.",
                )
            )

        secret_hits = [
            e for e in entries if Path(e).name in _SECRET_ARCHIVE_BASENAMES or e.endswith(".pem")
        ]
        if secret_hits:
            pts_bloat = 0.0
            findings.append(
                _make_finding(
                    "MCPB_BUNDLED_SECRET_FILE",
                    "CRITICAL",
                    f"Bundle packages sensitive credential/env files: {secret_hits[:5]}",
                )
            )
    pts_bloat = max(0.0, pts_bloat)

    raw_score = round(pts_manifest + pts_entrypoint + pts_user_cfg + pts_icon + pts_surface + pts_bloat, 2)
    critical_count = sum(1 for f in findings if f["severity"] == "CRITICAL")
    mcpb_iq = 60 + int(round(max(0.0, min(100.0, raw_score))))
    if critical_count > 0:
        mcpb_iq = min(mcpb_iq, 95)

    tier_info = resolve_tier(mcpb_iq)
    passed = mcpb_iq >= 130 and critical_count == 0

    return {
        "bundle_name": manifest.get("name") or ctx["source_label"],
        "manifest_version": m_ver or None,
        "bundle_version": manifest.get("version"),
        "source_mode": mode,
        "total_bytes": total_bytes,
        "raw_score_100": raw_score,
        "mcpb_iq": mcpb_iq,
        "tier": tier_info["label"],
        "passed": passed,
        "critical_count": critical_count,
        "icon_audit": icon_info,
        "subscores": {
            "manifest_v03_identity": pts_manifest,
            "dirname_external_cwd_safety": pts_entrypoint,
            "user_config_zero_env_safety": pts_user_cfg,
            "icon_png_256_hygiene": pts_icon,
            "tools_prompts_and_injection": pts_surface,
            "archive_bloat_and_secrets": pts_bloat,
        },
        "findings": findings,
    }
