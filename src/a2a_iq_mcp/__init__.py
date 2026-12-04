"""A2A & MCP Agent IQ Benchmark Suite (`a2a-iq-mcp` v1.0.0).

Zero-dependency deterministic 8-Dimension IQ & Protocol Conformance Benchmark
for LLM Agents, MCP Clients, and A2A v1.0.1 Nodes.
"""

from __future__ import annotations

__version__ = "1.0.0"

from .dimensions import DIMENSION_SPECS, get_reference_tiers_doc
from .prober import audit_mcp_toolset_quality, probe_live_a2a_agent
from .session import IQSessionEngine, get_default_engine
from .svg_scorecard import render_scorecard_svg

__all__ = [
    "__version__",
    "DIMENSION_SPECS",
    "IQSessionEngine",
    "audit_mcp_toolset_quality",
    "get_default_engine",
    "get_reference_tiers_doc",
    "probe_live_a2a_agent",
    "render_scorecard_svg",
]
