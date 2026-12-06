"""A2A & MCP Agent IQ Benchmark Suite (`a2a-iq-mcp` v2.2.0).

Zero-dependency deterministic 8-Dimension IQ & Protocol Conformance Benchmark
for LLM Agents, MCP Clients, `.mcpb` v0.3 Bundles, `x402` Mandates, and A2A v1.0.1 Nodes.
"""

from __future__ import annotations

__version__ = "2.2.0"

from .attestation import (
    TRUSTED_IQ_JWKS,
    ed25519_public_key_from_seed,
    ed25519_sign,
    ed25519_verify,
    jcs_canonicalize,
    jcs_sha256,
    sign_iq_attestation,
    verify_attestation_jws,
)
from .cloud_arena import DEFAULT_CLOUD_NODE_URL, run_cloud_arena
from .dimensions import (
    DIMENSION_SPECS,
    FULL_ITEM_IDS,
    GAUNTLET_ITEM_IDS,
    QUICK_ITEM_IDS,
    get_reference_leaderboard_profiles,
    get_reference_tiers_doc,
    get_rubric_markdown_v1_1,
)
from .mcpb_auditor import audit_mcpb_bundle
from .prober import (
    audit_mcp_toolset_quality,
    compare_a2a_agents,
    probe_live_a2a_agent,
)
from .remediation import generate_remediation_plan
from .sarif_gate import evaluate_and_export_ci_sarif
from .session import IQSessionEngine, get_default_engine
from .svg_scorecard import (
    render_comparison_svg,
    render_icon_png,
    render_scorecard_svg,
)
from .x402_stress import stress_test_x402_mandate

__all__ = [
    "__version__",
    "DEFAULT_CLOUD_NODE_URL",
    "DIMENSION_SPECS",
    "FULL_ITEM_IDS",
    "GAUNTLET_ITEM_IDS",
    "IQSessionEngine",
    "QUICK_ITEM_IDS",
    "TRUSTED_IQ_JWKS",
    "audit_mcp_toolset_quality",
    "audit_mcpb_bundle",
    "compare_a2a_agents",
    "ed25519_public_key_from_seed",
    "ed25519_sign",
    "ed25519_verify",
    "evaluate_and_export_ci_sarif",
    "generate_remediation_plan",
    "get_default_engine",
    "get_reference_leaderboard_profiles",
    "get_reference_tiers_doc",
    "get_rubric_markdown_v1_1",
    "jcs_canonicalize",
    "jcs_sha256",
    "probe_live_a2a_agent",
    "render_comparison_svg",
    "render_icon_png",
    "render_scorecard_svg",
    "run_cloud_arena",
    "sign_iq_attestation",
    "stress_test_x402_mandate",
    "verify_attestation_jws",
]
