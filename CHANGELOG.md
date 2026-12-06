# Changelog

All notable changes to `a2a-iq-mcp` are documented in this file.

## [2.2.0] - 2026-12-06

### Added
- **Self-Service `A2A-AGT-*` Agent Network Onboarding (`iq_cloud_arena` `register` / `directory` / `profile` + `auto_register`):** Extends `iq_cloud_arena` so autonomous agents can self-register into the live Cloudflare D1 network (`POST /iq/agents/register`) in 1 RTT (`start_mode: "quick|full|gauntlet"`), claim a permanent `A2A-AGT-XXXXXXXX` ID + SHA-256-hashed `claim_token` + Ed25519 `passport_jws`, bind multi-run IQ evaluations (`agent_id` + `claim_token` or `auto_register: true`), and query the 6-Layer Anti-Poisoning/Malware Shielded directory (`GET /iq/agents` with `data_provenance` untrusted-metadata tagging and public endpoint quarantine until `IQ >= 100`).
- **7th Slash-Prompt `join-a2a-agent-network` & CLI `register` / `leaderboard --agents`:** One-shot onboarding prompt and CLI commands for Claude Desktop, Claude Code, Cursor, Windsurf, and autonomous MCP clients, plus `khoaphan-dev-ed25519-2026-12-v5` key rotation support in `TRUSTED_IQ_JWKS`.

## [2.0.0] - 2026-12-05

### Added
- **40-Scenario `gauntlet` Benchmark Mode (`5` Items/Dimension Across `D1..D8`):** Expands the deterministic scenario bank from `24` (`full`) to `40` (`gauntlet`) while preserving 100% backward compatibility on `quick` (`8` items) and `full` (`24` items). Adds 16 deep v2 scenarios covering dual-card split-brain (`agent-card.json` vs `agent.json`), extended card CDN cache/header leaks, `A2A#2122` ProtoJSON `cleanEmpty()` vs RFC 8785 JCS SHA-256 divergence, inline `jwk`/`jku` header injection, `.mcpb v0.3` unexpanded `${user_config.*}` cold-start crashes, `outputSchema.$defs` prompt poisoning, SQLite-WAL CAS terminal resurrection, `AgentInterface.tenant` IDOR, multi-hop `allowed_payees` omission (`arXiv:2612.03456v1`), wildcard `a2a:*` inflation, `SPEC_CLASS_09` float fee drift, EIP-3009 zero-nonce replay & `stacks:1` sBTC `post_condition_mode="deny"`, `S4-REJECT-005` dual-case key collisions, `-32700`/`-32600` JSON-RPC framing, and `2f + 1` Sybil quorum collapse across shared `kid` and registrable `eTLD+1` domains.
- **Pure-Python RFC 8032 Ed25519 + RFC 8785 JCS Attestation Engine (`src/a2a_iq_mcp/attestation.py` & `iq_verify_attestation_jws`):** Zero-dependency Twisted Edwards Ed25519 signer/verifier and offline JWS certificate verifier pinned to `TRUSTED_IQ_JWKS` (`a2a-live-node-ed25519-2026-12-v1` and `khoaphan-dev-ed25519-2026-12-v3`), supporting raw `compact_jws` tokens and `https://khoaphan.dev/a2a-iq/?cert=<jws>` URLs.
- **Anthropic `.mcpb` Manifest `v0.3` Bundle Auditor (`iq_audit_mcpb_bundle`):** Audits `.mcpb` archives, unpacked folders, or raw `manifest.json` payloads across `${__dirname}` external-`cwd` safety, `256x256` `icon.png` IHDR verification, `prompts[]` presence, unexpanded `${user_config.*}` cold-start handling, and archive bloat (`mcpb_iq` `60–160`).
- **`x402 v2` & `AP2` Mandate Adversarial Stress-Tester (`iq_stress_test_x402_mandate`):** Deterministically checks `SPEC_CLASS_09` float rejection, negative `slippage_bps`, `eip155:8453` Base USDC & `stacks:1` sBTC `post_condition_mode="deny"`, non-zero 32-byte EIP-3009 nonces, `allowed_payees` binding, and 4-tuple idempotency (`payment_iq` `60–160`).
- **OASIS SARIF `v2.1.0` Exporter, CLI `ci-gate` & Composite GitHub Action (`iq_export_ci_sarif` + `action.yml`):** Enables `uses: khoap1220-hue/a2a-iq-mcp@v2` (`0` `pip install` wait time, `< 2s` stdlib execution) and `a2a-iq-mcp ci-gate` exiting `0` iff `iq >= min_iq` and `0` `CRITICAL` findings (`2` otherwise), outputting SARIF `v2.1.0` + `$GITHUB_STEP_SUMMARY` Markdown tables.
- **2-Polygon Baseline Radar SVG Overlay & 2 New Slash-Prompts:** Upgraded `iq_render_scorecard_svg` with `baseline_scores` overlay and added `gauntlet-40q-deep-audit` + `ci-gate-sarif-check` prompts (`12` tools & `5` prompts total).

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
