"""A2A & MCP Agent IQ Benchmark Suite (`a2a-iq-mcp` v1.1.0).

Zero-dependency deterministic 8-Dimension IQ & Protocol Conformance Benchmark
for LLM Agents, MCP Clients, and A2A v1.0.1 Nodes.
"""

from __future__ import annotations

__version__ = "1.1.0"

from .dimensions import (
    DIMENSION_SPECS,
    get_reference_leaderboard_profiles,
    get_reference_tiers_doc,
    get_rubric_markdown_v1_1,
)
from .prober import (
    audit_mcp_toolset_quality,
    compare_a2a_agents,
    probe_live_a2a_agent,
)
from .remediation import generate_remediation_plan
from .session import IQSessionEngine, get_default_engine
from .svg_scorecard import (
    render_comparison_svg,
    render_icon_png,
    render_scorecard_svg,
)

__all__ = [
    "__version__",
    "DIMENSION_SPECS",
    "IQSessionEngine",
    "audit_mcp_toolset_quality",
    "compare_a2a_agents",
    "generate_remediation_plan",
    "get_default_engine",
    "get_reference_leaderboard_profiles",
    "get_reference_tiers_doc",
    "get_rubric_markdown_v1_1",
    "probe_live_a2a_agent",
    "render_comparison_svg",
    "render_icon_png",
    "render_scorecard_svg",
]
