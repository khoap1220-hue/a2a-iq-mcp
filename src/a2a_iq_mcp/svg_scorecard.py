"""Self-contained 840x320 Dark-Mode SVG Radar & A2A IQ Certificate Renderer."""

from __future__ import annotations

import math
from typing import Any
from xml.sax.saxutils import escape

from .dimensions import DIMENSION_SPECS
from .session import resolve_tier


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
) -> str:
    """Render a crisp, valid XML `840x320` dark-mode SVG Radar & IQ Certificate."""
    clamped_iq = max(60, min(160, int(iq_score)))
    tier_info = resolve_tier(clamped_iq)
    eff_tier = str(tier).strip() if tier and str(tier).strip() else str(tier_info["label"])
    accent, pill_bg = _tier_accent(eff_tier)
    safe_model = escape(str(model_name or "Evaluated Agent")[:44], {'"': "&quot;", "'": "&apos;"})
    safe_tier = escape(eff_tier[:34], {'"': "&quot;", "'": "&apos;"})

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

    # Octagon radar geometry centered at (675, 168), outer radius 96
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
  <polygon points="{" ".join(data_pts)}" fill="{accent}" fill-opacity="0.22" stroke="{accent}" stroke-width="2.2"/>
  {"".join(dots_svg)}
  {"".join(labels_svg)}
  <text x="675" y="304" text-anchor="middle" fill="#64748b" font-family="ui-monospace, SFMono-Regular, Consolas, monospace" font-size="10">io.github.khoap1220-hue/a2a-iq-mcp v1.0.0</text>
</svg>
"""
