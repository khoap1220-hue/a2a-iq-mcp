"""Command-line interface for `a2a-iq-mcp` (`v2.2.0`)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.dont_write_bytecode = True

from . import __version__  # noqa: E402
from .cloud_arena import run_cloud_arena  # noqa: E402
from .mcp_server import serve_stdio  # noqa: E402
from .prober import compare_a2a_agents, probe_live_a2a_agent  # noqa: E402
from .sarif_gate import _detect_and_evaluate, finalize_ci_gate_evaluations  # noqa: E402
from .session import run_selftest  # noqa: E402
from .svg_scorecard import render_icon_png, render_scorecard_svg  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="a2a-iq-mcp",
        description=(
            "Zero-dependency 8-Dimension A2A v1.0.1 & MCP Agent IQ Benchmark Suite "
            "(60-160 IQ scale, 12-tool stdio MCP server, .mcpb v0.3 auditor, x402 stress-tester & SARIF CI gate)."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command")

    sub.add_parser("serve", help="Run the spec-compliant stdio MCP server (default).")

    p_self = sub.add_parser(
        "selftest",
        help="Run deterministic Sovereign Reference Agent vs Fragile Baseline IQ benchmark.",
    )
    p_self.add_argument("--mode", choices=["quick", "full", "gauntlet"], default="quick")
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

    p_cmp = sub.add_parser(
        "compare",
        help="Compare 2 to 5 live HTTPS A2A agents head-to-head.",
    )
    p_cmp.add_argument("urls", nargs="+", help="2 to 5 public HTTPS A2A agent URLs.")
    p_cmp.add_argument("--no-strict-v1", action="store_true")
    p_cmp.add_argument("--json", action="store_true", help="Emit JSON leaderboard.")

    p_gate = sub.add_parser(
        "ci-gate",
        help="Evaluate AgentCard and/or .mcpb bundle against --min-iq and emit OASIS SARIF v2.1.0.",
    )
    p_gate.add_argument("--card", help="Path or public HTTPS URL to an A2A AgentCard JSON.")
    p_gate.add_argument("--mcpb", help="Path to a .mcpb archive, unpacked folder, or manifest.json.")
    p_gate.add_argument("--min-iq", type=int, default=130, help="Minimum passing IQ (default: 130).")
    p_gate.add_argument("--sarif-out", help="Output path for OASIS SARIF v2.1.0 JSON report.")
    p_gate.add_argument("--summary-out", help="Output path for GitHub Actions Markdown step summary.")
    p_gate.add_argument("--json", action="store_true", help="Emit full JSON evaluation to stdout.")

    p_svg = sub.add_parser("render-svg", help="Render an 840x320 dark-mode SVG IQ scorecard.")
    p_svg.add_argument("--model", default="Sovereign Reference Agent v2.0")
    p_svg.add_argument("--iq", type=int, default=155)
    p_svg.add_argument("--out", required=True, help="Output SVG file path.")

    p_icon = sub.add_parser("render-icon", help="Render deterministic 256x256 RGBA PNG bundle icon.")
    p_icon.add_argument("--size", type=int, default=256)
    p_icon.add_argument("--out", required=True, help="Output PNG file path.")

    p_lb = sub.add_parser("leaderboard", help="Query live Cloudflare D1 zero-PII A2A-IQ leaderboard & D1..D8 stats.")
    p_lb.add_argument("--mode", choices=["all", "quick", "full", "gauntlet"], default="all")
    p_lb.add_argument("--summary", action="store_true", help="Fetch D1..D8 telemetry summary instead of leaderboard.")
    p_lb.add_argument("--agents", action="store_true", help="Fetch the shielded A2A-AGT-* registered agent directory.")
    p_lb.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_reg = sub.add_parser("register", help="Self-register an agent into the A2A-IQ network and mint an A2A-AGT-* ID.")
    p_reg.add_argument("--name", required=True, help="Agent display name (<= 80 chars).")
    p_reg.add_argument("--model-family", default="", help="Optional underlying LLM family.")
    p_reg.add_argument("--framework", default="mcp", help="Agent framework tag (default: mcp).")
    p_reg.add_argument("--start-mode", choices=["", "quick", "full", "gauntlet"], default="quick")
    p_reg.add_argument("--json", action="store_true", help="Emit full registration JSON.")

    return parser


def _run_ci_gate(args: argparse.Namespace) -> int:
    evaluations: list[dict[str, Any]] = []
    try:
        if args.card:
            evaluations.append(_detect_and_evaluate(args.card, target_type="agent_card"))
        if args.mcpb:
            evaluations.append(_detect_and_evaluate(args.mcpb, target_type="mcpb"))
        if not evaluations:
            sys.stderr.write("ci-gate error: specify `--card <path_or_url>` and/or `--mcpb <path>`.\n")
            return 2
        gate_res = finalize_ci_gate_evaluations(evaluations, min_iq=args.min_iq)
    except Exception as exc:
        sys.stderr.write(f"ci-gate error: {exc}\n")
        return 2

    if args.sarif_out:
        sarif_path = Path(args.sarif_out)
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_path.write_text(
            json.dumps(gate_res["sarif"], indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    summary_target = args.summary_out or os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if summary_target:
        sum_path = Path(summary_target)
        sum_path.parent.mkdir(parents=True, exist_ok=True)
        with sum_path.open("a" if not args.summary_out else "w", encoding="utf-8") as fh:
            fh.write(gate_res["step_summary_markdown"])

    if args.json:
        sys.stdout.write(json.dumps(gate_res, indent=2, ensure_ascii=False) + "\n")
    else:
        status_word = "PASS" if gate_res["passed"] else "FAIL"
        sys.stdout.write(
            f"a2a-iq-mcp v{__version__} CI Gate: {status_word} | "
            f"IQ {gate_res['evaluated_iq']}/160 (min {gate_res['min_iq']}) | "
            f"critical={gate_res['critical_count']} | findings={gate_res['findings_count']}\n"
        )
    return int(gate_res["exit_code"])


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

    if cmd == "compare":
        cmp_rep = compare_a2a_agents(args.urls, strict_v1=not args.no_strict_v1)
        if args.json:
            sys.stdout.write(json.dumps(cmp_rep, indent=2, ensure_ascii=False) + "\n")
        else:
            sys.stdout.write(cmp_rep["markdown_leaderboard"] + "\n")
        return 0

    if cmd == "ci-gate":
        return _run_ci_gate(args)

    if cmd == "render-svg":
        svg = render_scorecard_svg(model_name=args.model, iq_score=args.iq)
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(svg, encoding="utf-8")
        sys.stdout.write(f"Wrote {out_path} ({len(svg)} bytes)\n")
        return 0

    if cmd == "render-icon":
        png_bytes = render_icon_png(size=args.size)
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(png_bytes)
        sys.stdout.write(f"Wrote {out_path} ({len(png_bytes)} bytes)\n")
        return 0

    if cmd == "leaderboard":
        act = "directory" if args.agents else ("summary" if args.summary else "leaderboard")
        doc = run_cloud_arena(action=act, mode=args.mode)
        if args.json:
            sys.stdout.write(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
        elif act == "directory":
            sys.stdout.write(
                f"a2a-iq-mcp v{__version__} Agent Network (backend={doc.get('storage_backend')}, "
                f"registered={doc.get('total_registered', 0)}, evaluated={doc.get('total_evaluated', 0)})\n"
            )
            for idx, row in enumerate(doc.get("agents", [])[:10], start=1):
                sys.stdout.write(
                    f"  #{idx} {row.get('agent_id')} {row.get('agent_name')}: "
                    f"Best IQ {row.get('best_iq')}/160 ({row.get('trust_tier')})\n"
                )
        else:
            sys.stdout.write(
                f"a2a-iq-mcp v{__version__} Live Arena ({act}, backend={doc.get('storage_backend')}, "
                f"graded={doc.get('sessions_graded', 0)})\n"
            )
            for idx, row in enumerate(doc.get("leaderboard", [])[:10], start=1):
                sys.stdout.write(f"  #{idx} {row.get('model')}: IQ {row.get('iq')} ({row.get('tier')})\n")
        return 0

    if cmd == "register":
        doc = run_cloud_arena(
            action="register",
            model_name=args.name,
            model_family=args.model_family,
            framework=args.framework,
            start_mode=args.start_mode,
        )
        if args.json:
            sys.stdout.write(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
        else:
            sys.stdout.write(
                f"Registered {doc.get('agent_id')} ({doc.get('agent_name')}) | "
                f"claim_token={doc.get('claim_token')} | profile={doc.get('profile_url')}\n"
            )
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
