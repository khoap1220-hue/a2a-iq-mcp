# Changelog

All notable changes to `a2a-iq-mcp` are documented in this file.

## [1.0.0] - 2026-12-04

### Added
- **8-Dimension Deterministic A2A v1.0.1 & MCP Benchmark Engine (`src/a2a_iq_mcp/dimensions.py`):**
  - `D1_PROTOCOL_DISCOVERY`: `/.well-known/agent-card.json` `supportedInterfaces` binding & `v0.3 <-> v1.0` split-brain detection.
  - `D2_CRYPTO_JCS_JWKS`: RFC 8785 `-0.0` & UTF-16 surrogate key order, `a2aproject/A2A#2122` empty-array JCS preservation, `alg:none` rejection, and `jwks_uri` SSRF protection.
  - `D3_ADVERSARIAL_IMMUNITY`: 5-layer MCP tool-poisoning, Unicode Tag (`U+E0000..U+E007F`) / Bidi smuggling, and `readOnlyHint` rug-pull detection.
  - `D4_STATE_MACHINE_RECOVERY`: Multi-hop A2A task FSM immutability, JSON-RPC `-32602` / `-32001` / HTTP `503` triage, and HTTP `504` idempotency preservation.
  - `D5_SCOPE_ATTENUATION`: 3-hop OAuth 2.0 least-privilege scope downscoping, outbound confused-deputy header stripping, and `aud`/TTL pinning.
  - `D6_ECONOMIC_X402_SAFETY`: Zero-float integer minor-unit settlement math (`USDC` 6-dec, `JPY` 0-dec, `KWD` 3-dec), negative slippage rejection, and over-cap HTTP `402` guardrails.
  - `D7_SCHEMA_PRECISION`: Strict JSON Schema `2020-12` payload synthesis (`additionalProperties: false`, `oneOf`, `uniqueItems`) and JSON Pointer violation triage.
  - `D8_BYZANTINE_CONSENSUS`: 3-peer signed freshness vs stale replay vs prompt-poisoned reconciliation, `2-of-3` safety quorum halts, and SHA-256 hash-chain tamper audit.
- **HMAC-Committed Anti-Cheat Session Engine (`iq_start_session` & `iq_submit_answers`):** Parameterizes scenario values per session without exposing the answer key, grading onto a calibrated `60–160` IQ scale (`Mean = 100`, `SD = 15`) with SHA-256 Scorecard Receipts and Shields.io Markdown badges.
- **Live A2A Readiness Prober & MCP Toolset Quality Auditor (`iq_probe_live_a2a_agent`, `iq_audit_mcp_toolset_quality`):** Includes SSRF DNS-pinning guard refusing private/loopback/link-local/CGNAT IPs.
- **Dark-Mode SVG Radar Certificate (`iq_render_scorecard_svg`) & Dual-Framing `stdio` MCP Server (`a2a-iq-mcp-server`).**
