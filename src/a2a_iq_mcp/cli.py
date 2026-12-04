"""Command-line interface for `a2a-iq-mcp`."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.dont_write_bytecode = True

from . import __version__  # noqa: E402
from .mcp_server import serve_stdio  # noqa: E402
from .prober import probe_live_a2a_agent  # noqa: E402
from .session import run_selftest  # noqa: E402
from .svg_scorecard import render_scorecard_svg  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="a2a-iq-mcp",
        description=(
            "Zero-dependency 8-Dimension A2A v1.0.1 & MCP Agent IQ Benchmark Suite "
            "(60-160 IQ scale, stdio MCP server, live Well-Known prober & SVG scorecard)."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command")

    sub.add_parser("serve", help="Run the spec-compliant stdio MCP server (default).")

    p_self = sub.add_parser(
        "selftest",
        help="Run deterministic Sovereign Reference Agent vs Fragile Baseline IQ benchmark.",
    )
    p_self.add_argument("--mode", choices=["quick", "full"], default="quick")
    p_self.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")

    p_probe = sub.add_parser(
        "probe",
        help="Probe a live public HTTPS A2A agent's /.well-known/agent-card.json & JWKS.",
    )
    p_probe.add_argument("url", help="Public HTTPS origin or AgentCard URL.")
    p_probe.add_argument(
        "--no-strict-v1",
        action="store_true",
        help="Allow legacy v0.3 cards lacking `supportedInterfaces`.",
    )
    p_probe.add_argument("--json", action="store_true", help="Emit JSON report.")

    p_svg = sub.add_parser("render-svg", help="Render an 840x320 dark-mode SVG IQ scorecard.")
    p_svg.add_argument("--model", default="Sovereign Reference Agent v1.0")
    p_svg.add_argument("--iq", type=int, default=155)
    p_svg.add_argument("--out", required=True, help="Output SVG file path.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    cmd = args.command or "serve"

    if cmd == "serve":
        return serve_stdio()

    if cmd == "selftest":
        report = run_selftest(mode=args.mode)
        if args.json:
            sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
        else:
            sov = report["sovereign_reference"]
            base = report["fragile_baseline"]
            sys.stdout.write(
                f"a2a-iq-mcp v{__version__} Selftest ({report['mode']} mode)\n"
                f"  Sovereign Reference : IQ {sov['iq_score']} ({sov['tier']}) | mastery={sov['weighted_mastery_pct']}%\n"
                f"  Fragile Baseline    : IQ {base['iq_score']} ({base['tier']}) | mastery={base['weighted_mastery_pct']}%\n"
                f"  Delta               : +{report['iq_delta']} IQ points\n"
            )
        return 0 if report["ok"] else 1

    if cmd == "probe":
        rep = probe_live_a2a_agent(args.url, strict_v1=not args.no_strict_v1)
        if args.json:
            sys.stdout.write(json.dumps(rep, indent=2, ensure_ascii=False) + "\n")
        else:
            sys.stdout.write(
                f"Target : {rep.get('target_card_url')}\n"
                f"Score  : {rep.get('readiness_score')}/100 (Grade {rep.get('grade')})\n"
            )
            for f in rep.get("findings", []):
                sys.stdout.write(f"  - {f}\n")
        return 0 if rep.get("ok") else 1

    if cmd == "render-svg":
        svg = render_scorecard_svg(model_name=args.model, iq_score=args.iq)
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(svg, encoding="utf-8")
        sys.stdout.write(f"Wrote {out_path} ({len(svg)} bytes)\n")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
