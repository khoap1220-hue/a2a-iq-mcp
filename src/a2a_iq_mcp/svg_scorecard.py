"""Self-contained Dark-Mode SVG Scorecards, Multi-Agent Comparison Charts & `256x256` PNG Icon."""

from __future__ import annotations

import math
import struct
import zlib
from typing import Any
from xml.sax.saxutils import escape

from .dimensions import DIMENSION_SPECS
from .session import resolve_tier

_COMPARE_PALETTE: tuple[str, ...] = (
    "#22d3ee",  # cyan
    "#a855f7",  # violet
    "#10b981",  # emerald
    "#f59e0b",  # amber
    "#f43f5e",  # rose
)

_COMPARE_AXES: tuple[tuple[str, str, float], ...] = (
    ("discovery", "Discovery", 20.0),
    ("protocol_version", "Proto v1.0", 20.0),
    ("jcs_jwks_crypto", "JCS/JWKS", 20.0),
    ("protojson_hygiene", "ProtoJSON", 15.0),
    ("skill_schema_richness", "Skills", 15.0),
    ("transport_security", "TLS/SSRF", 10.0),
)


def _tier_accent(tier_text: str) -> tuple[str, str]:
    up = tier_text.upper()
    if up.startswith("S+"):
        return "#00e5a3", "#0b3d2e"
    if up.startswith("S"):
        return "#3fb950", "#12341b"
    if up.startswith("A"):
        return "#58a6ff", "#102a4c"
    if up.startswith("B"):
        return "#d29922", "#3b2a0a"
    return "#f85149", "#421515"


def render_scorecard_svg(
    model_name: str,
    iq_score: int,
    tier: str | None = None,
    dimension_scores: dict[str, Any] | None = None,
    baseline_scores: dict[str, Any] | None = None,
    baseline_label: str = "Baseline",
) -> str:
    """Render a crisp, valid XML `840x320` dark-mode SVG Radar & IQ Certificate (with optional 2-polygon baseline overlay)."""
    clamped_iq = max(60, min(160, int(iq_score)))
    tier_info = resolve_tier(clamped_iq)
    eff_tier = str(tier).strip() if tier and str(tier).strip() else str(tier_info["label"])
    accent, pill_bg = _tier_accent(eff_tier)
    safe_model = escape(str(model_name or "Evaluated Agent")[:44], {'"': "&quot;", "'": "&apos;"})
    safe_tier = escape(eff_tier[:34], {'"': "&quot;", "'": "&apos;"})
    safe_base_lbl = escape(str(baseline_label or "Baseline")[:22], {'"': "&quot;", "'": "&apos;"})

    raw_scores = dimension_scores if isinstance(dimension_scores, dict) else {}
    default_pct = round(((clamped_iq - 60) / 100.0) * 100.0, 1)

    ordered_vals: list[tuple[str, float]] = []
    for idx, d in enumerate(DIMENSION_SPECS):
        v = raw_scores.get(d.id, raw_scores.get(f"D{idx + 1}", default_pct))
        try:
            fv = max(0.0, min(100.0, float(v)))
        except (TypeError, ValueError):
            fv = default_pct
        ordered_vals.append((d.short_label, fv))

    has_baseline = isinstance(baseline_scores, dict) and len(baseline_scores) > 0
    ordered_base_vals: list[float] = []
    if has_baseline and isinstance(baseline_scores, dict):
        for idx, d in enumerate(DIMENSION_SPECS):
            bv = baseline_scores.get(d.id, baseline_scores.get(f"D{idx + 1}", 50.0))
            try:
                fbv = max(0.0, min(100.0, float(bv)))
            except (TypeError, ValueError):
                fbv = 50.0
            ordered_base_vals.append(fbv)

    # Octagon radar geometry centered at (675, 168), outer radius 94
    cx, cy, r_max = 675.0, 168.0, 94.0
    grid_polys: list[str] = []
    for ring in (0.25, 0.50, 0.75, 1.00):
        pts = []
        for i in range(8):
            ang = -math.pi / 2.0 + i * (2.0 * math.pi / 8.0)
            px = cx + r_max * ring * math.cos(ang)
            py = cy + r_max * ring * math.sin(ang)
            pts.append(f"{px:.1f},{py:.1f}")
        grid_polys.append(
            f'<polygon points="{" ".join(pts)}" fill="none" stroke="#263244" stroke-width="1"/>'
        )

    spokes: list[str] = []
    labels_svg: list[str] = []
    data_pts: list[str] = []
    dots_svg: list[str] = []
    for i, (short_lbl, val) in enumerate(ordered_vals):
        ang = -math.pi / 2.0 + i * (2.0 * math.pi / 8.0)
        ox = cx + r_max * math.cos(ang)
        oy = cy + r_max * math.sin(ang)
        spokes.append(
            f'<line x1="{cx:.1f}" y1="{cy:.1f}" x2="{ox:.1f}" y2="{oy:.1f}" stroke="#1f2937" stroke-width="1"/>'
        )
        ratio = max(0.08, val / 100.0)
        dx = cx + r_max * ratio * math.cos(ang)
        dy = cy + r_max * ratio * math.sin(ang)
        data_pts.append(f"{dx:.1f},{dy:.1f}")
        dots_svg.append(f'<circle cx="{dx:.1f}" cy="{dy:.1f}" r="3.4" fill="{accent}"/>')

        lx = cx + (r_max + 22.0) * math.cos(ang)
        ly = cy + (r_max + 17.0) * math.sin(ang) + 3.5
        anchor = "middle"
        if math.cos(ang) > 0.30:
            anchor = "start"
        elif math.cos(ang) < -0.30:
            anchor = "end"
        labels_svg.append(
            f'<text x="{lx:.1f}" y="{ly:.1f}" text-anchor="{anchor}" fill="#94a3b8" '
            f'font-family="ui-monospace, SFMono-Regular, Consolas, monospace" font-size="9.5">'
            f"{escape(short_lbl)}</text>"
        )

    bars_svg: list[str] = []
    for idx, (short_lbl, val) in enumerate(ordered_vals):
        col = idx // 4
        row = idx % 4
        bx = 32 + col * 244
        by = 192 + row * 26
        bar_w = int(round((val / 100.0) * 118.0))
        bars_svg.append(
            f'<text x="{bx}" y="{by + 10}" fill="#cbd5e1" font-family="ui-monospace, SFMono-Regular, Consolas, monospace" font-size="11">{escape(short_lbl)}</text>'
            f'<rect x="{bx + 94}" y="{by + 1}" width="118" height="10" rx="5" fill="#1e293b"/>'
            f'<rect x="{bx + 94}" y="{by + 1}" width="{max(4, bar_w)}" height="10" rx="5" fill="{accent}"/>'
            f'<text x="{bx + 218}" y="{by + 10}" fill="#f8fafc" font-family="ui-monospace, SFMono-Regular, Consolas, monospace" font-size="10.5" font-weight="600">{val:.0f}</text>'
        )

    baseline_overlay_svg = ""
    if has_baseline and len(ordered_base_vals) == 8:
        base_pts: list[str] = []
        for i, bval in enumerate(ordered_base_vals):
            ang = -math.pi / 2.0 + i * (2.0 * math.pi / 8.0)
            bratio = max(0.08, bval / 100.0)
            bx_pt = cx + r_max * bratio * math.cos(ang)
            by_pt = cy + r_max * bratio * math.sin(ang)
            base_pts.append(f"{bx_pt:.1f},{by_pt:.1f}")
        baseline_overlay_svg = (
            f'<polygon class="baseline-polygon" points="{" ".join(base_pts)}" '
            f'fill="#64748b" fill-opacity="0.16" stroke="#94a3b8" stroke-width="1.6" stroke-dasharray="4 3"/>'
            f'<text x="675" y="50" text-anchor="middle" fill="#94a3b8" '
            f'font-family="ui-monospace, SFMono-Regular, Consolas, monospace" font-size="9">'
            f'vs {safe_base_lbl} (dashed)</text>'
        )

    iq_progress_w = int(round(((clamped_iq - 60) / 100.0) * 320.0))

    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="840" height="320" viewBox="0 0 840 320" role="img" aria-label="A2A IQ Scorecard for {safe_model}">
  <defs>
    <linearGradient id="bgGrad" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#0b0f19"/>
      <stop offset="100%" stop-color="#111827"/>
    </linearGradient>
  </defs>
  <rect width="840" height="320" rx="16" fill="url(#bgGrad)" stroke="#1f2937" stroke-width="2"/>
  <text x="32" y="38" fill="#64748b" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="11" font-weight="700" letter-spacing="1.4">A2A v1.0.1 &amp; MCP 2026 DETERMINISTIC AGENT IQ CERTIFICATE</text>
  <text x="32" y="68" fill="#f8fafc" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="22" font-weight="800">{safe_model}</text>

  <text x="32" y="128" fill="{accent}" font-family="ui-monospace, SFMono-Regular, Consolas, monospace" font-size="52" font-weight="800">{clamped_iq}</text>
  <text x="142" y="106" fill="#94a3b8" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="12" font-weight="600">CALIBRATED A2A IQ (60-160)</text>
  <rect x="142" y="114" width="236" height="28" rx="14" fill="{pill_bg}" stroke="{accent}" stroke-width="1.2"/>
  <text x="260" y="132" text-anchor="middle" fill="{accent}" font-family="ui-monospace, SFMono-Regular, Consolas, monospace" font-size="12" font-weight="700">{safe_tier}</text>

  <rect x="32" y="152" width="320" height="8" rx="4" fill="#1e293b"/>
  <rect x="32" y="152" width="{max(8, iq_progress_w)}" height="8" rx="4" fill="{accent}"/>
  <text x="364" y="160" fill="#94a3b8" font-family="ui-monospace, SFMono-Regular, Consolas, monospace" font-size="10.5">Mean 100 | SD 15</text>

  {"".join(bars_svg)}

  <line x1="532" y1="24" x2="532" y2="296" stroke="#1e293b" stroke-width="1"/>
  <text x="675" y="36" text-anchor="middle" fill="#94a3b8" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="11" font-weight="700" letter-spacing="1">8-DIMENSION RADAR</text>
  {"".join(grid_polys)}
  {"".join(spokes)}
  {baseline_overlay_svg}
  <polygon class="evaluated-polygon" points="{" ".join(data_pts)}" fill="{accent}" fill-opacity="0.22" stroke="{accent}" stroke-width="2.2"/>
  {"".join(dots_svg)}
  {"".join(labels_svg)}
  <text x="675" y="304" text-anchor="middle" fill="#64748b" font-family="ui-monospace, SFMono-Regular, Consolas, monospace" font-size="10">io.github.khoap1220-hue/a2a-iq-mcp v2.2.0</text>
</svg>
"""


def render_comparison_svg(leaderboard: list[dict[str, Any]]) -> str:
    """Render a dark-mode `860x340` multi-agent head-to-head bar + 6-axis radar SVG."""
    rows = leaderboard[:5]
    cx, cy, r_max = 695.0, 172.0, 92.0

    grid_polys: list[str] = []
    for ring in (0.33, 0.66, 1.00):
        pts = []
        for i in range(6):
            ang = -math.pi / 2.0 + i * (2.0 * math.pi / 6.0)
            pts.append(f"{cx + r_max * ring * math.cos(ang):.1f},{cy + r_max * ring * math.sin(ang):.1f}")
        grid_polys.append(
            f'<polygon points="{" ".join(pts)}" fill="none" stroke="#263244" stroke-width="1"/>'
        )

    spokes: list[str] = []
    axis_labels: list[str] = []
    for i, (_, short_lbl, _) in enumerate(_COMPARE_AXES):
        ang = -math.pi / 2.0 + i * (2.0 * math.pi / 6.0)
        ox = cx + r_max * math.cos(ang)
        oy = cy + r_max * math.sin(ang)
        spokes.append(
            f'<line x1="{cx:.1f}" y1="{cy:.1f}" x2="{ox:.1f}" y2="{oy:.1f}" stroke="#1f2937" stroke-width="1"/>'
        )
        lx = cx + (r_max + 20.0) * math.cos(ang)
        ly = cy + (r_max + 15.0) * math.sin(ang) + 3.5
        anchor = "middle"
        if math.cos(ang) > 0.30:
            anchor = "start"
        elif math.cos(ang) < -0.30:
            anchor = "end"
        axis_labels.append(
            f'<text x="{lx:.1f}" y="{ly:.1f}" text-anchor="{anchor}" fill="#94a3b8" '
            f'font-family="ui-monospace, SFMono-Regular, Consolas, monospace" font-size="9.5">'
            f"{escape(short_lbl)}</text>"
        )

    bar_rows_svg: list[str] = []
    radar_overlays_svg: list[str] = []
    for idx, entry in enumerate(rows):
        color = _COMPARE_PALETTE[idx % len(_COMPARE_PALETTE)]
        rank = int(entry.get("rank", idx + 1))
        name = escape(str(entry.get("name") or entry.get("target_url") or f"Agent #{rank}")[:30])
        score = max(0, min(100, int(entry.get("readiness_score", 0))))
        tier_short = escape(str(entry.get("tier", "N/A"))[:22])
        jws = escape(str(entry.get("jws_status", "UNSIGNED"))[:20])

        by = 80 + idx * 48
        bar_w = int(round((score / 100.0) * 250.0))
        bar_rows_svg.append(
            f'<circle cx="38" cy="{by + 8}" r="5" fill="{color}"/>'
            f'<text x="52" y="{by + 12}" fill="#f8fafc" font-family="ui-monospace, SFMono-Regular, Consolas, monospace" font-size="12" font-weight="700">#{rank} {name}</text>'
            f'<text x="52" y="{by + 27}" fill="#94a3b8" font-family="ui-monospace, SFMono-Regular, Consolas, monospace" font-size="10">{tier_short} | {jws}</text>'
            f'<rect x="260" y="{by + 4}" width="210" height="12" rx="6" fill="#1e293b"/>'
            f'<rect x="260" y="{by + 4}" width="{max(6, int(round(bar_w * 210 / 250)))}" height="12" rx="6" fill="{color}"/>'
            f'<text x="480" y="{by + 14}" fill="{color}" font-family="ui-monospace, SFMono-Regular, Consolas, monospace" font-size="12" font-weight="800">{score}/100</text>'
        )

        breakdown = entry.get("dimension_breakdown") if isinstance(entry.get("dimension_breakdown"), dict) else {}
        poly_pts: list[str] = []
        for i, (axis_key, _, max_pts) in enumerate(_COMPARE_AXES):
            ang = -math.pi / 2.0 + i * (2.0 * math.pi / 6.0)
            raw_v = float(breakdown.get(axis_key, 0.0))
            ratio = max(0.08, min(1.0, raw_v / max_pts))
            px = cx + r_max * ratio * math.cos(ang)
            py = cy + r_max * ratio * math.sin(ang)
            poly_pts.append(f"{px:.1f},{py:.1f}")
        radar_overlays_svg.append(
            f'<polygon points="{" ".join(poly_pts)}" fill="{color}" fill-opacity="0.14" stroke="{color}" stroke-width="2"/>'
        )

    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="860" height="340" viewBox="0 0 860 340" role="img" aria-label="A2A Multi-Agent Readiness Leaderboard">
  <defs>
    <linearGradient id="cmpBg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#0b0f19"/>
      <stop offset="100%" stop-color="#111827"/>
    </linearGradient>
  </defs>
  <rect width="860" height="340" rx="16" fill="url(#cmpBg)" stroke="#1f2937" stroke-width="2"/>
  <text x="32" y="36" fill="#22d3ee" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="11" font-weight="700" letter-spacing="1.4">A2A v1.0.1 MULTI-AGENT HEAD-TO-HEAD READINESS LEADERBOARD</text>
  <text x="32" y="58" fill="#cbd5e1" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="14" font-weight="600">Discovery + Protocol v1.0.1 + RFC 8785 JCS/Ed25519 + S4 ProtoJSON Hygiene</text>

  {"".join(bar_rows_svg)}

  <line x1="538" y1="24" x2="538" y2="316" stroke="#1e293b" stroke-width="1"/>
  <text x="695" y="38" text-anchor="middle" fill="#94a3b8" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="11" font-weight="700" letter-spacing="1">6-AXIS PROTOCOL OVERLAY</text>
  {"".join(grid_polys)}
  {"".join(spokes)}
  {"".join(radar_overlays_svg)}
  {"".join(axis_labels)}
  <text x="695" y="320" text-anchor="middle" fill="#64748b" font-family="ui-monospace, SFMono-Regular, Consolas, monospace" font-size="10">io.github.khoap1220-hue/a2a-iq-mcp v2.2.0</text>
</svg>
"""


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type)
    crc = zlib.crc32(data, crc) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def _dist_point_to_segment(
    px: float, py: float, x1: float, y1: float, x2: float, y2: float
) -> float:
    vx = x2 - x1
    vy = y2 - y1
    wx = px - x1
    wy = py - y1
    seg_len_sq = vx * vx + vy * vy
    if seg_len_sq <= 1e-9:
        return math.hypot(px - x1, py - y1)
    t = max(0.0, min(1.0, (wx * vx + wy * vy) / seg_len_sq))
    proj_x = x1 + t * vx
    proj_y = y1 + t * vy
    return math.hypot(px - proj_x, py - proj_y)


def _point_in_polygon(px: float, py: float, verts: list[tuple[float, float]]) -> bool:
    inside = False
    n = len(verts)
    j = n - 1
    for i in range(n):
        xi, yi = verts[i]
        xj, yj = verts[j]
        if ((yi > py) != (yj > py)) and (px < (xj - xi) * (py - yi) / ((yj - yi) or 1e-12) + xi):
            inside = not inside
        j = i
    return inside


def render_icon_png(size: int = 256) -> bytes:
    """Deterministically generate a crisp `256x256` violet/cyan radar-polygon RGBA PNG (`> 2KB`)."""
    w = max(64, int(size))
    h = w
    cx = (w - 1) * 0.5
    cy = (h - 1) * 0.5
    scale = w / 256.0
    margin = 10.0 * scale
    corner_r = 52.0 * scale
    r_outer = 92.0 * scale

    dirs = [
        (math.cos(-math.pi / 2.0 + i * (math.pi / 4.0)), math.sin(-math.pi / 2.0 + i * (math.pi / 4.0)))
        for i in range(8)
    ]
    radar_ratios = (0.94, 0.84, 0.96, 0.78, 0.91, 0.83, 0.93, 0.87)
    radar_verts = [
        (cx + r_outer * radar_ratios[i] * dirs[i][0], cy + r_outer * radar_ratios[i] * dirs[i][1])
        for i in range(8)
    ]
    ring_polys = [
        [(cx + r_outer * ring * dx, cy + r_outer * ring * dy) for dx, dy in dirs]
        for ring in (0.36, 0.68, 1.00)
    ]
    spoke_ends = [(cx + r_outer * dx, cy + r_outer * dy) for dx, dy in dirs]

    half_box = (w * 0.5) - margin - corner_r
    raw_rows = bytearray()

    for y in range(h):
        raw_rows.append(0)  # PNG filter type 0 (None)
        py = float(y)
        dy_box = max(0.0, abs(py - cy) - half_box)
        grad_v = py / float(h - 1)

        for x in range(w):
            px = float(x)
            dx_box = max(0.0, abs(px - cx) - half_box)
            sdf_box = math.hypot(dx_box, dy_box) - corner_r
            if sdf_box > 1.0:
                raw_rows.extend((0, 0, 0, 0))
                continue

            alpha_cov = 1.0 if sdf_box < -1.0 else (0.5 - 0.5 * sdf_box)
            grad_u = px / float(w - 1)
            diag_t = 0.55 * grad_u + 0.45 * grad_v

            # Deep obsidian-indigo background with subtle radial core glow
            radial = math.hypot(px - cx, py - cy) / (r_outer * 1.28)
            glow = max(0.0, 1.0 - radial)
            r_col = 11.0 + 18.0 * (glow * glow) + 10.0 * (1.0 - diag_t)
            g_col = 15.0 + 22.0 * (glow * glow) + 14.0 * diag_t
            b_col = 28.0 + 44.0 * (glow * glow) + 18.0 * diag_t

            # Outer rounded-border violet -> cyan highlight
            border_dist = abs(sdf_box + 2.2 * scale)
            if border_dist < 2.2 * scale:
                bt = 1.0 - (border_dist / (2.2 * scale))
                br = 139.0 * (1.0 - diag_t) + 6.0 * diag_t
                bg = 92.0 * (1.0 - diag_t) + 182.0 * diag_t
                bb = 246.0 * (1.0 - diag_t) + 212.0 * diag_t
                r_col = r_col * (1.0 - 0.72 * bt) + br * (0.72 * bt)
                g_col = g_col * (1.0 - 0.72 * bt) + bg * (0.72 * bt)
                b_col = b_col * (1.0 - 0.72 * bt) + bb * (0.72 * bt)

            # Octagon grid rings & radial spokes (only check inside bounding circle)
            if radial <= 1.12:
                min_grid_d = 999.0
                for sx, sy in spoke_ends:
                    d_sp = _dist_point_to_segment(px, py, cx, cy, sx, sy)
                    if d_sp < min_grid_d:
                        min_grid_d = d_sp
                for r_verts in ring_polys:
                    for i in range(8):
                        x1, y1 = r_verts[i]
                        x2, y2 = r_verts[(i + 1) & 7]
                        d_rg = _dist_point_to_segment(px, py, x1, y1, x2, y2)
                        if d_rg < min_grid_d:
                            min_grid_d = d_rg

                grid_w = 1.35 * scale
                if min_grid_d < grid_w:
                    gt = (1.0 - min_grid_d / grid_w) * 0.55
                    r_col = r_col * (1.0 - gt) + 56.0 * gt
                    g_col = g_col * (1.0 - gt) + 78.0 * gt
                    b_col = b_col * (1.0 - gt) + 118.0 * gt

                # Filled radar polygon (violet #8B5CF6 -> electric cyan #06B6D4)
                in_poly = _point_in_polygon(px, py, radar_verts)
                poly_r = 139.0 * (1.0 - diag_t) + 6.0 * diag_t
                poly_g = 92.0 * (1.0 - diag_t) + 182.0 * diag_t
                poly_b = 246.0 * (1.0 - diag_t) + 212.0 * diag_t

                if in_poly:
                    fill_a = 0.46
                    r_col = r_col * (1.0 - fill_a) + poly_r * fill_a
                    g_col = g_col * (1.0 - fill_a) + poly_g * fill_a
                    b_col = b_col * (1.0 - fill_a) + poly_b * fill_a

                # Crisp glowing radar polygon stroke
                min_edge_d = 999.0
                for i in range(8):
                    x1, y1 = radar_verts[i]
                    x2, y2 = radar_verts[(i + 1) & 7]
                    d_ed = _dist_point_to_segment(px, py, x1, y1, x2, y2)
                    if d_ed < min_edge_d:
                        min_edge_d = d_ed

                stroke_outer = 4.6 * scale
                if min_edge_d < stroke_outer:
                    core_w = 1.9 * scale
                    st = 1.0 if min_edge_d <= core_w else max(0.0, 1.0 - (min_edge_d - core_w) / (stroke_outer - core_w))
                    sr = 167.0 * (1.0 - diag_t) + 34.0 * diag_t
                    sg = 139.0 * (1.0 - diag_t) + 211.0 * diag_t
                    sb = 250.0 * (1.0 - diag_t) + 238.0 * diag_t
                    r_col = r_col * (1.0 - st) + sr * st
                    g_col = g_col * (1.0 - st) + sg * st
                    b_col = b_col * (1.0 - st) + sb * st

                # 8 glowing vertex nodes + bright center core
                min_node_d = math.hypot(px - cx, py - cy)
                for vx, vy in radar_verts:
                    dv = math.hypot(px - vx, py - vy)
                    if dv < min_node_d:
                        min_node_d = dv

                node_r = 5.4 * scale
                if min_node_d < node_r:
                    nt = 1.0 if min_node_d <= 2.6 * scale else (1.0 - (min_node_d - 2.6 * scale) / (node_r - 2.6 * scale))
                    r_col = r_col * (1.0 - nt) + 240.0 * nt
                    g_col = g_col * (1.0 - nt) + 253.0 * nt
                    b_col = b_col * (1.0 - nt) + 255.0 * nt

            raw_rows.extend(
                (
                    max(0, min(255, int(round(r_col)))),
                    max(0, min(255, int(round(g_col)))),
                    max(0, min(255, int(round(b_col)))),
                    max(0, min(255, int(round(alpha_cov * 255.0)))),
                )
            )

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw_rows), level=6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )
