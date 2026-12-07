# SentinelMesh — Open Agentic Security & Release Audit Network

**Cognizant Open Agentic Web Challenge (`MVP Profile 0.3`) Submission by AlphaRail Studio**

> **Live Hosted Agentic Web Site:** https://jesseforex42-a11y.github.io/sentinel-mesh/  
> **Agentic Web Manifest:** https://jesseforex42-a11y.github.io/sentinel-mesh/agent-manifest.json  
> **Neuro SAN Host Network (4 agents):** https://jesseforex42-a11y.github.io/sentinel-mesh/networks/sentinel_audit.json  
> **Neuro SAN Peer Network (2 agents):** https://jesseforex42-a11y.github.io/sentinel-mesh/networks/compliance_peer.json  
> **A2A Agent Card:** https://jesseforex42-a11y.github.io/sentinel-mesh/.well-known/agent-card.json

## What SentinelMesh Does

SentinelMesh demonstrates all three tenets and all seven Section-6 interoperability checks of Cognizant AI Lab's **Minimum Viable Specification for a Worldwide Agentic Web (`MVP Profile 0.3`)** as a real, zero-backend, static-HTTPS multi-agent security & release-readiness audit network running **100% inside the visitor's browser**.

1. **Portable Multi-Agent Neuro SAN JSON Networks (`sentinel_audit` + `compliance_peer`)**
   - `sentinel_audit` publishes a 4-agent hierarchical mesh (`release_orchestrator` -> `secret_authz_auditor`, `migration_invariant_checker`, `remediation_synthesizer`).
   - `compliance_peer` publishes an independent 2-agent compliance & PII verification peer (`policy_verifier` -> `license_and_privacy_auditor`).
2. **Zero-Key Default Browser Router + Isolated BYOK Router**
   - Visitors can run full multi-agent audits immediately with zero API keys via the built-in deterministic browser router.
   - Visitors may optionally attach any OpenAI-compatible BYOK router stored exclusively in origin `localStorage` with 1-click key deletion. Peer sites **never** receive the BYOK key and **cannot** override the caller's router.
3. **Grounded Local Site Actions with Mandatory Write Confirmation**
   - `run_deterministic_scanner` (read-only): 8-rule static analyzer covering AWS keys, API tokens, PEM keys, auth/RLS bypasses, wildcard CORS, destructive SQL DDL/DML, dynamic eval/exec sinks, and float currency bugs — with automatic secret redaction.
   - `export_signed_audit_receipt` (write): always prompts an explicit confirmation modal displaying destination and arguments before writing a SHA-256 audit receipt to browser storage.
4. **Consent-Gated Peer Federation & Deny-by-Default Private-Context Firewall**
   - Before loading `compliance_peer`, the runtime displays an explicit **Peer Consent Modal** showing peer origin, exact named network, allowlisted context fields (`allowed_release_env`, `audit_ticket_id`), and stripped private secrets (`org_secret_key`).
   - Approved peers are fetched unauthenticated and executed **locally inside the caller's browser**.
5. **Fail-Closed Validation & Safety Guards**
   - Hard fail-closed errors (`AgenticRuntimeError`) on malformed networks, intra-network and cross-network composition cycles (`A -> B -> A`), exceeded `max_peer_hops` / `max_tool_calls` budgets, and denied/unlisted peer origins.

## Run Automated Interoperability Tests Locally

Requires Node.js `>= 20` (zero npm dependencies):

```bash
node --test tests/runtime.test.mjs
```

To preview locally in a browser:

```bash
python3 -m http.server 8795
# Open http://127.0.0.1:8795/
```

## License

MIT — AlphaRail Studio (`jesseforex42@gmail.com`)
