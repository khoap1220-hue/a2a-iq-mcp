# Changelog

All notable changes to `a2a-iq-mcp` are documented in this file.

## [1.1.0] - 2026-12-04

### Added
- **Multi-Agent Head-to-Head Leaderboard (`iq_compare_a2a_agents`):** Concurrently probes `2` to `5` public HTTPS A2A agents across `/.well-known/agent-card.json`, `/.well-known/agent.json`, and `/.well-known/jwks.json` under the SSRF DNS-pinning guard, scoring Discovery, Protocol Version (`v1.0.1` vs `v0.3`), RFC 8785 JCS / Ed25519 JWKS provenance, `S4-REJECT-005` ProtoJSON smuggling hygiene, Skill Schema Richness, and Transport Security with a ready-to-paste Markdown leaderboard and `860x340` dark-mode comparative SVG overlay.
- **Deterministic Code-Level Remediation Generator (`iq_generate_remediation_plan`):** Converts weak `D1..D8` dimension scores or live probe/audit findings into prioritized, runnable Python guardrails (RFC 8785 UTF-16 JCS canonicalizer, `S4-REJECT-005` ProtoJSON top-level allowlist, SHA-256 `ToolAnnotations` pinning, `x402` integer minor-unit math guard, and monotonic OAuth scope attenuation) linked to `https://khoaphan.dev/a2a-iq/` and written async hardening sprints at `https://khoaphan.dev/services/`.
- **Claude Desktop Slash-Prompts (`prompts/list` & `prompts/get`) & Calibration Resources (`resources/list` & `resources/read`):**
  - Prompts: `benchmark-this-model`, `compare-live-a2a-agents`, and `audit-mcpb-bundle-quality`.
  - Resources: `a2a-iq://leaderboard/reference-tiers` (`oracle-perfect-v1` IQ 160 down to `naive-fragile-baseline-v0` IQ 72) and `a2a-iq://rubric/8-dimensions-v1.1`.
- **Desktop `.mcpb` & Registry Polish:** Added deterministic `256x256` violet/cyan radar-polygon RGBA `icon.png`, root MCPB v0.3 `manifest.json` (`args: ["-B", "${__dirname}/a2a_iq_launcher.py"]`), and `server.json` `icons` metadata for Official Anthropic MCP Registry `1.1.0`.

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
