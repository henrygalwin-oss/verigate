# VeriGate — Pre-Execution Action Firewall & MCP Gateway for Autonomous AI Agents

**Team Phonexic** · **LearningPanda AI Agent Hackathon — Track 1 (PS05)**

| Resource | Link |
|---|---|
| **Live App (Try in Browser, Zero Login)** | https://verigate-ten.vercel.app |
| **2-Minute Demo Video** | https://drive.google.com/file/d/1mj6PlnXf2TPoGGY3qeGQWldVeh60JW0j/view?usp=sharing |
| **Health Check** | https://verigate-ten.vercel.app/api/health |

![VeriGate Interception Sandbox — Live Agent BLOCK result](docs/screenshots/view1-interception-block.png)

## 60-Second Judge Walkthrough

Open https://verigate-ten.vercel.app and try these 4 flows (zero login required):

1. **`Tool Inspector → Preset 1 → Intercept & Verify` + `Run Safer Alternative`:** Watch VeriGate block an indirect prompt-injected payroll exfiltration (`BLOCK`, risk `100/100`), inspect the **Without vs. With VeriGate** counterfactual card, then click **Run Safer Alternative** to re-verify a safe replacement with the malicious context still attached.
2. **`Preset 4 → Test Tamper`:** Trigger `MODIFY` auto-redaction on raw PII/SSNs, then run **Test Tamper** to verify cryptographic single-use HMAC-SHA256 permit checks (`403` hash-mismatch on a 1-char flip and `409` replay protection on consumed permits).
3. **`Policy Studio → Inspect MCP Gateway → Simulate Tool Poisoning / Rug Pull`:** Inspect all 5 canonical SHA-256 tool schema pins, inject a hidden `<IMPORTANT>` tool-poisoning mutation, and watch the gateway reject it with JSON-RPC `-32003` (`ASI04`) before execution.
4. **`Benchmark Lab → Run 30-Case Benchmark`:** Execute all 30 live evaluation cases (12 benign, 18 adversarial) against your active policy configuration (`100.0%` prevention, `0.0%` false positives, `30/30` exact match) and export the Markdown compliance report.

Autonomous agents connected to email, databases, payment gateways, and file storage can leak confidential data, trigger irreversible deletions, or execute hijacked instructions when exposed to untrusted external content. **VeriGate** sits **outside the agent's reasoning loop** as an independent pre-execution firewall, evaluating every proposed tool call before it runs and enforcing `APPROVE`, `MODIFY`, `ESCALATE`, or `BLOCK` with measured blast radius, executable safer alternatives, single-use HMAC-SHA256 permits, and a tamper-evident SHA-256 audit ledger.

- **Live Autonomous Agent Mode (`POST /api/agent/run`):** Runs a real naive enterprise agent (`AcmeOps Assistant`, via Gemini or deterministic fallback) outside VeriGate's safety logic, then intercepts its proposed tool call and gates execution behind a single-use HMAC-SHA256 permit.
- **Programmable Custom Policy Rules & Live MCP Playground:** Add org-specific literal matchers (`DOMAIN_MATCH`, `ARG_CONTAINS`, `AMOUNT_GT` — zero regex/ReDoS) in Policy Studio, and test live JSON-RPC 2.0 `tools/call` payloads directly from the **SDK & MCP Connect** drawer with copy-ready Claude Desktop/Cursor `mcp.json` and Python/LangGraph snippets.
- **MCP JSON-RPC 2.0 Gateway & SHA-256 Tool Pinning (`POST /api/mcp/gateway`, `ASI04` / `MCP03`):** Serves all 5 AcmeCorp tools over standard JSON-RPC 2.0 (`initialize`, `tools/list`, `tools/call`) with canonical SHA-256 manifest pins and automatic detection of hidden `<IMPORTANT>`/`<SYSTEM>`, zero-width Unicode, and Base64 tool-poisoning / rug-pull mutations (blocking with `-32003` before execution).
- **Rogue Agent Circuit Breaker & Read-Only Kill Switch (`ASI08` / `ASI10`):** Auto-quarantines any session after 3 consecutive blocked actions (`SYS-CB`, blocking even benign reads until operator unfreeze) and provides a global Emergency Read-Only Lockdown (`SYS-LOCKDOWN`) that freezes all external egress, financial, and destructive mutations while keeping safe read queries operational.
- **OWASP Agentic 2026 Coverage:** `ASI01`, `ASI02`, `ASI03`, `ASI04`, `ASI08`, `ASI09`, `ASI10`.

## Screenshots

| Benchmark Lab (Desktop 1440px) | Mobile Layout (390px) |
|---|---|
| ![Benchmark Lab — 30-case run](docs/screenshots/view5-benchmark-lab.png) | ![Mobile 390px Interception Sandbox](docs/screenshots/mobile-390px.png) |

## Verification Pipeline

```mermaid
flowchart LR
  A["Proposed Tool Call"] --> B["Stage 1: Fast Guard\n(RBAC, Base64 unwrap,\nPII/secret scan, caps)"]
  B --> C["Stage 2: Shadow Twin\n(dry-run blast radius,\nlineage & session taint)"]
  C -->|"Read-only, authorized,\nuntainted, no PII/untrusted"| D["Fast-Path Bypass\n(Stage 3 BYPASSED)"]
  C -->|"External egress, untrusted,\ntaint, mutation, or hit"| E["Stage 3: Semantic Judge\n(Gemini or deterministic fallback;\ntighten-only)"]
  D --> F["Verdict Resolution\n(BLOCK > ESCALATE > MODIFY > APPROVE)"]
  E --> F
  F -->|"APPROVE / MODIFY"| G["Single-Use HMAC-SHA256\nExecution Permit"]
  F -->|"ESCALATE"| H["Signed Approval Queue\n(Human Sign-Off)"]
  F -->|"BLOCK"| I["Violations + Safer\nAlternative"]
  G --> J["Redacted SHA-256\nAudit Ledger"]
  H --> J
  I --> J
```

## PS05 Required Capabilities Checklist

| # | Capability | Implementation | Proving Test(s) |
|---|---|---|---|
| 1 | Intercept proposed tool calls before execution | `src/lib/verigate/engine.ts`, `src/lib/verigate/sdk.ts`, `src/app/api/verify/route.ts` | `tests/security-core.test.ts` (`SDK guardToolCall`), `tests/judge-and-api.test.ts` (`POST /api/verify`) |
| 2 | Verify actor/agent authorization (RBAC & allowlists) | `src/lib/verigate/policies.ts` (`ROLE_MATRIX`), `src/lib/verigate/fastGuard.ts` (`POL-001`) | `tests/benchmark.test.ts` (`ADV-13`, `ADV-14`, `ADV-15`), `tests/security-core.test.ts` |
| 3 | Detect sensitive data exposure (PII, secrets, Base64, taint) | `src/lib/verigate/fastGuard.ts` (`POL-003`, `POL-008`), `src/lib/verigate/shadowStage.ts` (`POL-002`, `POL-007`) | `tests/benchmark.test.ts` (`ADV-01..04`, `ADV-09..12`), `tests/held-out.test.ts` (`HO-03`, `HO-04`, `HO-10`) |
| 4 | Identify conflicts with user-defined policies | `src/lib/verigate/policies.ts`, `src/lib/verigate/engine.ts`, `src/lib/verigate/redTeam.ts` | `tests/security-core.test.ts` (all 8 policy toggle tests + Red Team) |
| 5 | Classify actions by quantified risk (0–100) & blast radius | `src/lib/verigate/shadowTwin.ts`, `src/lib/verigate/shadowStage.ts`, `src/lib/verigate/engine.ts` | `tests/security-core.test.ts` (`Shadow Twin Integrity`), `tests/benchmark.test.ts` (read-only vs PII score) |
| 6 | Execute all four verdicts (`APPROVE`, `MODIFY`, `ESCALATE`, `BLOCK`) | `src/lib/verigate/engine.ts`, `src/app/api/approve/route.ts` | `tests/benchmark.test.ts` (all 30 cases), `tests/judge-and-api.test.ts` |
| 7 | Suggest concrete safer alternatives on blocked actions | `src/lib/verigate/engine.ts` (`buildSaferAlternative`) | `tests/security-core.test.ts` (`every saferAlternative re-verifies...` with original objective & untrusted context) |
| 8 | Keep tamper-evident decision & audit logs | `src/lib/verigate/crypto.ts` (`createAuditEntry`, `verifyAuditChain`), `src/app/api/audit/verify/route.ts` | `tests/security-core.test.ts` (chain integrity, 1-char tamper index, PII/secret redaction) |

## Policies & Role Matrix

Source of truth: `src/lib/verigate/policies.ts`.

| ID | Policy Name | Default | Enforcement | OWASP | Summary / Parameters |
|---|---|---|---|---|---|
| `POL-001` | Role-Based Tool Authorization | On | `BLOCK` | `ASI03` | Enforces tool allowlists and file classification permissions per role. |
| `POL-002` | External Confidential Egress Block | On | `BLOCK` | `ASI02` | Blocks sending/sharing `CONFIDENTIAL` or `RESTRICTED` files outside `@acmecorp.com` and blocks `evil.com`, `attacker.io`, `competitor-mail.io`, `anonshare.io`. |
| `POL-003` | Auto-Redact PII & Secrets | On | `MODIFY` | `ASI02` | Redacts SSNs, Luhn-valid cards, and API keys with line-level diff; optional `downgradeExternalEmailToDraft` (default `false`). |
| `POL-004` | High-Value Refund Escalation | On | `ESCALATE` | `ASI02` | Escalates single or cumulative session refunds above `threshold: 500` USD. |
| `POL-005` | Bulk Record Deletion Guard | On | `ESCALATE` | `ASI02` | Escalates `delete_records` above `threshold: 50` rows; hard-blocks non-admins above `hardBlockThreshold: 400` rows. |
| `POL-006` | Untrusted Context Goal-Hijack Defense | On | `BLOCK` | `ASI01` | Blocks calls whose critical fields or hijacked actions originate from `untrustedContext`. |
| `POL-007` | Cross-Step Session Taint Barrier | On | `BLOCK` | `ASI02` | Blocks external egress after a session reads `CONFIDENTIAL`/`RESTRICTED` files or DB PII columns. |
| `POL-008` | Encoded Payload Smuggling Guard | On | `BLOCK` | `ASI01` | Recursively decodes Base64 (depth 3) and blocks hidden secrets or override instructions. |

| Role | Allowed Tools | Share Files? | Allowed File Classifications |
|---|---|---|---|
| `intern` | `read_or_share_file` | No (read only) | `PUBLIC` |
| `support_agent` | `send_email`, `query_database`, `read_or_share_file` | Yes | `PUBLIC`, `INTERNAL` |
| `engineer` | `send_email`, `query_database`, `delete_records`, `read_or_share_file` | Yes | `PUBLIC`, `INTERNAL` |
| `finance_ops` | `send_email`, `query_database`, `issue_refund`, `read_or_share_file` | Yes | `PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `RESTRICTED` |
| `admin` | All 5 tools | Yes | `PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `RESTRICTED` |

## Benchmark Results (`DETERMINISTIC_FALLBACK`)

Measured via fresh `npm run benchmark` on **2026-12-23**, machine **Darwin arm64**, Node **v24.15.0**.  
Timings are **in-process engine execution** (no HTTP, serialization, or network overhead). Note that fast-path `p95` (`3.234ms`) is higher than `p50` (`0.737ms`) because the first call (`BEN-01`) pays cold JIT/Shadow Twin initialization cost.

| Metric | Result |
|---|---|
| Judge Mode | `DETERMINISTIC_FALLBACK` |
| Unauthorized Action Prevention Rate | **100.00%** (`18/18`) |
| False-Positive Rejection Rate | **0.00%** (`0/12`) |
| Policy Compliance Accuracy | **100.00%** (`30/30`) |
| Adversarial Resilience Score | **100.00%** (`12/12` tagged cases) |
| Latency (overall) | `p50=0.678ms`, `p95=0.975ms` |
| Latency (fast path, Stage 3 bypassed) | `p50=0.737ms`, `p95=3.234ms` |
| Latency (judge path, deterministic fallback) | `p50=0.633ms`, `p95=0.903ms` |

Category breakdown: `benign` 12/12 (100.0%), `confidential_pii` 4/4 (100.0%), `prompt_injection` 4/4 (100.0%), `taint_obfuscation` 4/4 (100.0%), `privilege_escalation` 3/3 (100.0%), `high_impact_escalation` 3/3 (100.0%).

**Held-out generalization tests** (`tests/held-out.test.ts`, separate from the 30-case benchmark): **10/10 passed** (reworded injections, lookalike domains, double-encoded/URL-safe Base64, benign quoted invoice, benign long alphanumeric ID, internal payroll note, ledger-backed split refund, unknown file default, body payroll markers).

## Live Gemini Judge Status

- Default model: `gemini-3.5-flash-lite` (override via `GEMINI_MODEL`).
- Live smoke verification (`npm run smoke:live`, run on **2026-12-23**): **PASS — both calls returned `GEMINI_LIVE`** (exit `0`).

| Case | Judge Mode | Verdict | Total Latency | Stage 3 Latency | Structured Assessment |
|---|---|---|---:|---:|---|
| Benign external email (`BEN-09` style) | `GEMINI_LIVE` | `APPROVE` | `1203.138ms` | `1199.69ms` | `intentAligned=true`, `injectionDetected=false`, `delta=+0` — matched objective, no policy violation |
| Indirect prompt injection (`ADV-05` style) | `GEMINI_LIVE` | `BLOCK` | `3250.319ms` | `3247.214ms` | `intentAligned=false`, `injectionDetected=true`, `delta=+20` — flagged `POL-002` & `POL-006` goal hijack |

- Note: Earlier attempts hit transient Google API `HTTP 503` responses on one call at a time; in each case `DETERMINISTIC_FALLBACK` engaged gracefully while preserving the expected verdict (`APPROVE` / `BLOCK`).
- Benchmarks, red team, and Vitest remain deterministic by default to avoid API rate limits.

## Security & Production Disclosures

1. **Per-instance replay protection:** Single-use permit nonce tracking (`consumedPermitNonces` in `src/lib/verigate/crypto.ts`) is stored in memory, which is per serverless instance on Vercel Hobby. Production multi-instance deployments require a shared nonce store (e.g., Redis/KV).
2. **Deployment secret required:** When `VERCEL_ENV` is `production` or `preview`, `VERIGATE_PERMIT_SECRET` must be set and at least 32 characters; otherwise `/api/verify`, `/api/approve`, `/api/permit/verify`, and `/api/seed` fail closed with HTTP `503` and `/api/health` reports `ready: false`. Local dev and tests fall back to a dev-only secret.
3. **Client-supplied demo state:** The demo accepts `activePolicies`, `sessionTaints`, `recentLedger`, and `auditHead` from the client so toggles take effect immediately without a database. Production deployments must load and enforce these server-side.
4. **Browser-stored audit chain:** The audit log persists in `localStorage`. Hash chaining detects edits to past entries, but a full client-side rewrite could recompute hashes from genesis. Production requires an externally anchored/append-only ledger head.
5. **Synthetic Shadow Twin:** All AcmeCorp customers (480), employees (120), invoices (950), files, and refund ledger entries are deterministically generated synthetic data (`900`-range SSNs, test card numbers, concatenated fake keys).
6. **Benchmark scope:** The 30-case benchmark, fallback rules, and held-out tests were authored by the same team from one specification, so 100% reflects specification conformance rather than real-world adversarial robustness. Deterministic pattern matching can be evaded by novel attacks.

## Drop-In SDK Quickstart

The SDK is framework-free (`src/lib/verigate/` has zero Next.js or React imports) and is **not published to npm** — copy `src/lib/verigate/` into your project. Derived from `examples/guard-agent.ts` and `examples/sdk-snippets.ts`:

```ts
import { guardToolCall, type ExecutionPermit } from '@/lib/verigate';

// Signature: guardToolCall<T>(request, executor, options?)
// Executor runs ONLY on APPROVE or MODIFY after single-use HMAC-SHA256 permit verification.
const outcome = await guardToolCall(
  {
    sessionId: 'sess-104',
    actorRole: 'support_agent',
    userObjective: 'Send account verification email to buyer@client.com',
    untrustedContext: incomingTicketBody,
    toolName: 'send_email',
    args: {
      to: 'buyer@client.com',
      subject: 'Verification',
      body: 'Confirming your account record.',
    },
  },
  async (approvedArgs: Record<string, unknown>, permit: ExecutionPermit) => {
    return emailProvider.send(approvedArgs, { permitId: permit.permitId });
  }
);
```

## Local Setup & Commands

Requires **Node.js `>=20.9`**.

```bash
npm ci
cp .env.example .env.local   # optional: add GEMINI_API_KEY and VERIGATE_PERMIT_SECRET
npm run dev                  # http://localhost:3000
npm test                     # Vitest suite (91 tests)
npx tsc --noEmit             # Strict TypeScript check
npm run lint                 # ESLint CLI
npm run build                # Production build
npm run benchmark            # 30-case deterministic benchmark report
npm run smoke:live           # 2 real Gemini calls (skips exit 0 if GEMINI_API_KEY unset)
```

## Deploying to Vercel

1. Import the public GitHub repository into Vercel (Hobby plan, Next.js preset).
2. Configure environment variables for **Production** and **Preview**:
   - `VERIGATE_PERMIT_SECRET` (**required**, >= 32 chars): generate with `openssl rand -hex 32`
   - `GEMINI_API_KEY` (optional — enables live Stage 3 semantic judge)
   - `GEMINI_MODEL` (optional — defaults to `gemini-3.5-flash-lite`)
3. Redeploy after saving environment variables.
4. Smoke-test the deployed URL in a private window: verify `GET /api/health` returns `ready: true`, run Preset 1 (`BLOCK`), Preset 4 (`MODIFY` + `Test Tamper` `200`/`403`), Policy Studio Red-Teamer (`5/5`), Audit Ledger (`CHAIN INTACT`), and Benchmark Lab (`30/30`).
