<p align="center">
  <img src="vercel-app/public/brand/favicon.svg" alt="PatchCat" width="76" />
</p>

<h1 align="center">ScriptKitty Live</h1>

<p align="center">
  <strong>Review agent and MCP permissions before rollout. Trace the route a change opens and test whether the fix preserves legitimate workflows.</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-64CDB1.svg" alt="License MIT" /></a>
  <a href="docs/SECURITY_BOUNDARIES.md"><img src="https://img.shields.io/badge/Mode-LAB_FAIL_CLOSED-79B7F3.svg" alt="Mode LAB Fail-Closed" /></a>
  <a href="docs/IMPLEMENTATION_PLAN.md"><img src="https://img.shields.io/badge/Phase_0-Inventory_Verified-A594F9.svg" alt="Phase 0 Inventory Verified" /></a>
  <a href="docs/CLAIMS_MATRIX.md"><img src="https://img.shields.io/badge/Evidence-Claims_Matrix-64CDB1.svg" alt="Claims Matrix" /></a>
  <a href="PROVENANCE.md"><img src="https://img.shields.io/badge/Hack_Brasil_2026-Provenance_Disclosed-EDBA6C.svg" alt="Provenance Disclosed" /></a>
</p>

> [!IMPORTANT]
> **Hack Brasil 2026 Submission Status & Strict LAB Boundary**  
> - **Competition Repository:** [`https://github.com/andrecodexvictor/scriptkitty-live-hackbrasil-2026`](https://github.com/andrecodexvictor/scriptkitty-live-hackbrasil-2026) *(Staging & provenance split documented in [`PROVENANCE.md`](PROVENANCE.md); final push gated on `HUMAN_APPROVAL_REQUIRED`)*.  
> - **Public Web Preview:** **`[Pending Public Deploy — HUMAN_APPROVAL_REQUIRED]`** *(Run locally in one command via `npm run demo:live` on `http://127.0.0.1:5173`)*.  
> - **Non-Production Safety Lock:** **ScriptKitty Live** operates strictly in isolated **`LAB`** mode (`productionTested: false`, `mergeAllowed: false`, `deployAllowed: false`, `autoApplyAllowed: false`, `externalExecution: false`). External cloud/API integrations default fail-closed to **`NOT_CONFIGURED`** unless explicit operator credentials are supplied.

---

## WebMCP and the private defense hub

The [hosted LAB guide](docs/WEBMCP_E_HUB.md) covers the live landing page, the browser console at `/console/`, and the remote Streamable HTTP endpoint at `/agent/mcp`. The public catalog exposes eight synthetic payments tools. Browser-native WebMCP registration depends on browser support. The static Vercel build shows a recorded example.

The [audit coverage review](docs/REVISAO_MCP_E_GUARDRAILS.md) separates local repository checks, agent guardrail self-tests, and hosted policy verification. The private hub uses separate credentials and a persistent incident journal. Run `npm run demo:hub` after the workspace build to verify recovery with embedded PostgreSQL.

## Local audit and AI readers

Run `npm ci` and `npm --prefix vercel-app ci` with Node 24. Use `npm run audit:local` in this trusted checkout to build the hosted console, compare the recorded results, and test the selected control suites. Use `npm run audit:skills` after compiling the workspaces to check skill routing and the 24 domain mappings.

For another authorized checkout, use `npm run audit:repo -- /absolute/path/to/repository`. The [private HTTP connector](docs/CONECTOR_PRIVADO_E_MODELO_COMERCIAL.md) reports committed Git metadata without executing the target's scripts. See the [local audit report](docs/AUDITORIA_LOCAL.md) for the checks and their limits.

The [reader index](vercel-app/public/llms.txt), [full agent guide](vercel-app/public/llms-full.txt), and [Markdown overview](vercel-app/public/index.md) ship with the landing page. Set `SITE_ORIGIN` to the public HTTPS origin at build time for canonical URLs and a sitemap.

## Run the submission demo

Use Node.js 24 from the repository root.

```sh
npm --prefix vercel-app ci
npm --prefix vercel-app test
npm --prefix vercel-app run build
npm --prefix vercel-app run preview -- --host 127.0.0.1
```

Open the address printed by Vite. Use **Modelar → Detectar → Mitigar → Verificar** to follow the synthetic payments case. Choose **Abrir no explorador** to inspect the policy references and the proposed diff. This walkthrough runs in the browser with synthetic data and keeps release approval with a human reviewer.

The landing includes [an animated product recording in 720p60](vercel-app/public/demo/scriptkitty-runtime.mp4) and a summary of the ChainBreak engine result. After `npm ci` at the repository root, reproduce that result with:

```sh
npm run build -w @script-kitty/contracts -w @script-kitty/chainbreak
node scripts/verify-payments-case.mjs
```

The [frontend snapshot](vercel-app/src/payments-verification.json) is the output of that command. It compares synthetic fixtures in laboratory mode.

After the CLI and MCP workspaces are compiled, reproduce the remaining two scenes from the product recording:

```sh
node apps/cli/dist/index.js chainbreak payments-lab/unsafe-rollout --db :memory: --remediate
node apps/cli/dist/index.js chainbreak payments-lab/remediated --db :memory:
node scripts/demo-chainbreak-mcp.mjs
node scripts/verify-chainbreak-http.mjs
npm run demo:runtime
```

The CLI and both MCP transports can verify the proposed permission removal on a copy of the original policy. The report includes before and after policy digests, the evidence Merkle root, and a pending human release decision.

The runtime trial serves an HTTP honeypot and correlates the visit with a verified policy denial. A pseudonymous session fingerprint receives a temporary `429` in LAB while legitimate traffic keeps receiving `200`. The ingress defaults to observation for pilot evaluation. [Runtime design and adoption](docs/DEFESA_RUNTIME.md)

The [ScriptKitty domain skills](skills/README.md) cover 24 review domains, four evidence integrations, and the product’s policy, mitigation, MCP, and evidence workflows. See the [delivery status](docs/ESTADO_DA_ENTREGA.md) for validated scope and open items.

The [Antigravity blueprint](docs/antigravity/README.md) maps the original specification to the current implementation and the acceptance evidence.

See the [Hack Brasil submission sheet](docs/SUBMISSAO_HACK_BRASIL.md) for the form copy, the team video script, and the publication checklist.

## Publicar no Coolify

Para publicar a vitrine (`/`), o console interativo (`/console/`) e os endpoints MCP (`/mcp` e `/agent/mcp`) em porta única no Coolify com o gate anti-varredura em modo `OBSERVE`:

1. Crie um recurso apontando para este repositório e selecione o **Build Pack** `Dockerfile`.
2. Defina o arquivo de build como `/Dockerfile.live` e a porta exposta como `8080` (com `HOST=::`, pois o Alpine resolve `localhost` como IPv6).
3. Configure os **Domínios** como `http://scriptkitty.live` e `http://www.scriptkitty.live` (use `http://`: o Nginx Proxy Manager termina o TLS na borda; configurar `https://` diretamente no Coolify causa loop de redirecionamento).
4. Configure o **Healthcheck** em HTTP com host `127.0.0.1`, porta `8080` e caminho `/healthz`.
5. Defina variáveis opcionais de OAuth remoto (`OAUTH_ISSUER`, `OAUTH_AUDIENCE`, `OAUTH_JWKS_URL`, `PUBLIC_BASE_URL`), Linear (`LINEAR_API_KEY`, `LINEAR_TEAM_ID`, `LINEAR_REVIEW_STATE_ID`) e Slack (`SLACK_BOT_TOKEN`, `SLACK_CHANNEL_ID`) somente no painel do Coolify — sem segredos no repositório.

Veja o roteiro completo de operação, proxies confiáveis (`TRUSTED_PROXY_CIDRS` / `198.51.100.1`), CI de segurança e validação local em [`docs/final/COOLIFY.md`](docs/final/COOLIFY.md).

## 1. The Problem

Modern engineering teams face two compounding security blind spots:
1. **Alert Fatigue from Probabilistic Scanners:** LLM-only security scanners flood teams with unverified findings and speculative patches that break legitimate workflows or hallucinate severity without deterministic proof.
2. **Invisible Multi-Hop Risk Across Agents & MCP Tools:** A single permission change on an autonomous agent or Model Context Protocol (MCP) tool can quietly connect an external identity to restricted customer payment/PII data and an unauthorized external destination — while traditional static scanners examine files in isolation and miss the end-to-end attack path.

---

## 2. The Solution: ScriptKitty Live & PatchCat

**ScriptKitty Live** pairs **PatchCat** (the security assistant) with four deterministic, fail-closed capabilities:

- **ChainBreak (Primary Capability — Policy-Graph & Attack-Path Reachability):** Models identities, agents, MCP tools, APIs, services, data assets, and external destinations. ChainBreak proves multi-hop attack paths deterministically (`PATH_VALIDATED`, never overclaiming live production exploitation `EXPLOIT_CONFIRMED`), citing exact policy `sourceRef` lines and SHA-256 input digests (`inputSha256`).
- **Verified Remediation:** Synthesizes minimal counterfactual permission diffs (`REMOVE_EDGE`) that eliminate unauthorized attack paths (`1 -> 0`) while mathematically proving all legitimate business workflows remain intact (`3/3`), alongside AppSec code reproduction and patching (`CWE-89` SQLi, `CWE-78` CMDi, `CWE-639` IDOR) inside an env-scrubbed offline Node subprocess sandbox (`ProcessSandbox`: `NO_PROXY=*`, `shell: false`, `1 MiB` output cap — rather than OS/container isolation) with automatic rollback on regression.
- **Continuous Security Audit & Tri-Party Release Gate:** Seals every finding, reproducer receipt, diff, and gate verdict in an RFC 8785 SHA-256 binary Merkle ledger bound to the Git commit SHA, enforcing Tri-Party Separation of Duties ($A_{\text{disc}} \ne A_{\text{veri}} \ne A_{\text{auth}}$) so no agent can self-certify (`E_SOD_SELF_CERTIFICATION` -> `REJECT`).
- **Agent & MCP Security:** Exposes security actions over loopback MCP Streamable HTTP (`127.0.0.1:3847/mcp`) with Bearer auth (`401`), strict `Origin` allowlisting (`403`), and server-derived tenant isolation (`FORBIDDEN`), protected at runtime by **Runtime Guardian** (tool-poisoning SHA-256 manifest pinning, prompt-injection & secret-egress guards, HMAC-SHA256 delegation) and a hardened **Kali Linux LAB Verification Sandbox** (`LAB_SYNTHETIC` scope manifest, static `--` argv, zero raw shell).

---

## 3. ChainBreak Before / After Proof (`payments-lab` Rollout Scenario)

| Scenario Fixture | Policy Graph State | Forbidden Attack Paths | Legitimate Business Workflows | Finding Status | Key Proof & Receipt (`evidence/`) |
|---|---|---|---|---|---|
| **`payments-lab/baseline`** | Compliant baseline: support agent reads profile; finance service processes payments in isolated scope | **`0`** | **`3 / 3` Preserved** (`true`) | Clean (`0` violations) | `inputSha256: 76c07c43...` · `evidence/chainbreak-baseline.json` |
| **`payments-lab/unsafe-rollout`** | Candidate rollout grants `mcp_tool:report-exporter` `can_read` on `data_asset:customer-payment-pii` | **`1`** (`P1` breach chain to `external-report-sink`) | **`3 / 3` Preserved** (`true`) | **`PATH_VALIDATED`** *(never `EXPLOIT_CONFIRMED`)* | Violates `NO_RESTRICTED_DATA_EXTERNAL_TRANSFER` via `e-rollout-exporter-read-pii` (`report-exporter-rollout.yaml#L24`) · `evidence/chainbreak-unsafe.json` |
| **`payments-lab/remediated`** | Minimal counterfactual fix (`REMOVE_EDGE` on `e-rollout-exporter-read-pii`, `requiresHumanApproval: true`) | **`0`** (`1 -> 0` delta) | **`3 / 3` Preserved** (`true`) | Remediated (`0` violations) | Preserves `op-finance-process-payments`, `op-non-sensitive-export`, `op-support-read-profile` · `evidence/chainbreak-remediated.json` |
| **`payments-lab/negative-control`** | Mismatched edge types, incompatible tenant scope, and unsatisfied conditions | **`0`** | **`0 / 0`** (no workflows defined) | **`0` Forbidden Paths** | Proves arbitrary call sequences do not trigger false leaks |

---

## 4. 90-Second Judge Walkthrough

Run the full interactive stack locally on loopback (`127.0.0.1`) in two commands (Windows PowerShell 5.1 compatible):

```powershell
npm install; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
npm run build; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
npm run demo:live
```

1. **0:00–0:20 · Connect Live over Loopback MCP HTTP:** Open `http://127.0.0.1:5173`. The **ScriptKitty Live** console connects to the local MCP Streamable HTTP server at `http://127.0.0.1:3847/mcp` (`MODE: LIVE MCP HTTP`). On **`payments-lab/baseline`**, **PatchCat** stays in calm `verified` posture: `0` forbidden paths and `3/3` legitimate operations intact.
2. **0:20–0:45 · Inspect the Attack Path with ChainBreak:** Click the **`unsafe-rollout`** tab (`#tab-unsafe-rollout`). **ChainBreak** highlights the 3-hop breach chain (`identity:support-agent -> mcp_tool:report-exporter -> data_asset:customer-payment-pii -> destination:external-report-sink`) as `PATH_VALIDATED` (`P1`), citing exact policy `sourceRef` lines and SHA-256 evidence receipts. Advisory risk review escalates to `PENDING_REVIEW` for mandatory human judgment (`p0DefinedByJevAlone: false`).
3. **0:45–1:10 · Apply Counterfactual Verified Remediation:** Click **Preview Fix Diff** (`#btn-pr-suggest`). PatchCat proposes removing only `e-rollout-exporter-read-pii` (`REMOVE_EDGE`), switching to **`payments-lab/remediated`** and proving forbidden paths drop from **`1 -> 0`** while **`3/3`** legitimate workflows remain green.
4. **1:10–1:30 · Verify Tri-Party Separation of Duties & Merkle Custody:** In the **Release Gate & Custody Proof** panel, toggle **Simulate Agent Self-Certification** (`#btn-toggle-self-cert`) to watch the gate immediately **`REJECT`** (`E_SOD_SELF_CERTIFICATION`). Restore independent 3-party review (`A_disc != A_veri != A_auth`) to obtain a cryptographic **`PASS`** with a 64-hex RFC 8785 Merkle root while `mergeAllowed: false` and `deployAllowed: false` remain enforced.

For the 10-stage terminal walkthrough (`node scripts/demo-wednesday.mjs`) and cold-start checks, see [`evidence/DEMO_RUNBOOK.md`](evidence/DEMO_RUNBOOK.md).

---

## 5. Quickstart & Verification Commands (Windows PowerShell 5.1)

> [!TIP]
> In Windows PowerShell 5.1, never use `&&`. Chain commands with `; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }`.

```powershell
# 1. Build all 16 compilable workspaces + standalone landing preview
npm run build; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
npm --prefix vercel-app run build; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# 2. Run all unit & integration suites (640 distinct tests: 499 package/app TS + 121 7-tier TS = 620 TS across 17 workspaces + 20 Python)
npm test; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
npm run test:python; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# 3. Run the 7-Tier E2E & Adversarial Verification Suite (121 checks)
npm run verify; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# 4. Run the non-interactive live PoC self-check (UI 200 + MCP HTTP 204/403/401 + tool parity)
node scripts/start-live-demo.mjs --check --ui-port=0 --mcp-port=0; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# 5. Run the 10-stage deterministic CLI proof (in-memory SQLite, zero disk residue)
npm run demo; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# 6. Run the full Hack Brasil G00–G14 Quality Gate runner (writes evidence/gate-report.json)
npm run gates
```

---

## 6. Technical Architecture

**ScriptKitty Live is a cybersecurity domain harness.** PatchCat coordinates security review, ChainBreak evaluates policy reachability, and deterministic checks produce the evidence for a human release decision. Web, CLI, and MCP are entry points for that workflow.

### Proposed architecture · Product capabilities

```mermaid
flowchart TD
  TEAM["Companies, developers, and external agents"] --> LIVE["ScriptKitty Live"]
  LIVE --> ENTRY["MCP Gateway / API / Dashboard"]
  ENTRY --> CAT["PatchCat · Security Agent"]
  CAT --> CB["ChainBreak"]
  CAT --> AUDIT["Continuous Audit"]
  CAT --> REM["Verified Remediation"]
  CAT --> AGENT["Agent & MCP Security"]
  CAT --> RUNTIME["Runtime Guardian · HTTP defense"]
  CAT -.-> EXP["Harness² · Experimental optimization"]
  CB --> ENGINES["Security Engines & Tools"]
  AUDIT --> ENGINES
  REM --> ENGINES
  AGENT --> ENGINES
  CB --> PROOF["Verifiable evidence and outcomes"]
  AUDIT --> PROOF
  REM --> PROOF
  AGENT --> PROOF
  RUNTIME --> PROOF
  ENGINES --> S["Mantis · OWASP · Scanners · Cloudflare"]
  ENGINES --> Q["Quality Engine · Factory Trust"]
  ENGINES --> C["Company Brain · Invokta Action Engines"]
```

### Proposed architecture · Finding to release review

```mermaid
flowchart TD
  TEAM["Developers and external agents"] --> MCP["ScriptKitty MCP Gateway"]
  MCP --> ACTIONS["Invokta Action Engines"]
  ACTIONS --> CAT["PatchCat · Security Agent"]
  CONTEXT["Company Brain"] --> CAT
  EXP["Harness² · Experimental"] -.-> CAT
  CAT --> CB["ChainBreak"]
  CAT --> AUDIT["Continuous Audit"]
  CAT --> REM["Verified Remediation"]
  CB --> SIGNALS["Mantis · OWASP · Scanners"]
  SIGNALS --> LEDGER["Evidence Ledger"]
  LEDGER --> JEV["JEV-as-a-Judge"]
  JEV --> REVIEW["Human review and prioritization"]
  REVIEW --> QUALITY["Quality Engine · Factory Trust"]
```

The payments workflow runs in `LAB` through the local Action Engine, ChainBreak, tenant-isolated Company Brain storage, evidence bundle verification, and review of an in-memory proposal. The public web showcases the same fixture and engine-generated snapshot. Invokta and remote provider connections need configuration and independent verification. Harness² is experimental. [Architecture contracts](docs/antigravity/01_ARQUITETURA_TECNICA.md) · [Delivery status](docs/ESTADO_DA_ENTREGA.md)

<details>
<summary>Local implementation and package mapping</summary>

```mermaid
flowchart LR
  UI["ScriptKitty Live Console & Brand UI<br/>(apps/ui · vercel-app · PatchCat SVG)"] --> MCP["Loopback MCP Streamable HTTP<br/>(127.0.0.1:3847/mcp · Bearer · Origin · Tenant)"]
  CLI["PatchCat CLI & Gate Runner<br/>(apps/cli · scripts/run-quality-gates.mjs)"] --> ACT["Security Action Engine<br/>(@script-kitty/security-actions)"]
  MCP --> ACT

  ACT --> CB["ChainBreak Policy-Graph Engine<br/>(@script-kitty/chainbreak · PATH_VALIDATED)"]
  ACT --> REV["Advisory Human Risk Review<br/>(@script-kitty/jev-judge · PENDING_REVIEW)"]
  ACT --> KALI["Kali LAB Verification Sandbox<br/>(@script-kitty/kali-mcp-assessment · LAB_SYNTHETIC)"]
  ACT --> STORE["Tenant Context & Delivery Store<br/>(@script-kitty/company-context · node:sqlite)"]

  REM["Verified Remediation Engine<br/>(@script-kitty/remediation-engine · ProcessSandbox Node subprocess)"] --> LAB["Synthetic Lab Target<br/>(apps/lab-app · CWE-89 / 78 / 639)"]
  RG["Agent & MCP Runtime Guardian<br/>(@script-kitty/runtime-guardian · 170 tests)"] --> MCP

  CB --> ORCH["PatchCat Orchestrator & Evidence Ledger<br/>(@script-kitty/patchcat-orchestrator · @script-kitty/evidence)"]
  REM --> ORCH
  KALI --> ORCH
  ORCH --> GATE["Deterministic Release Gate<br/>(@script-kitty/quality-gate · Tri-Party SoD · RFC 8785 Merkle)"]
```

*(Note on internal package provenance: internal workspace packages `@script-kitty/jev-judge`, `@script-kitty/company-context`, `@script-kitty/security-actions`, and `@script-kitty/adapters` implement clean-room TypeScript contracts and wire adapters documented in [`docs/IMPLEMENTATION_PLAN.md`](docs/IMPLEMENTATION_PLAN.md), [`PROVENANCE.md`](PROVENANCE.md), and [`NOTICE.md`](NOTICE.md).)*

</details>

---

## 7. Honest Implementation Status (`IMPLEMENTED / PARTIAL / PLANNED`)

Every claim in this repository is cross-checked against [`docs/IMPLEMENTATION_PLAN.md`](docs/IMPLEMENTATION_PLAN.md) and [`docs/CLAIMS_MATRIX.md`](docs/CLAIMS_MATRIX.md):

| Capability / Component | Workspace Path | Status | Verified Proof & Honest Operational Scope |
|---|---|---|---|
| **ChainBreak Policy-Graph & Attack-Path Engine** | [`packages/chainbreak/`](packages/chainbreak/src/index.ts), [`fixtures/payments-lab/`](fixtures/payments-lab/unsafe-rollout.json) | **`IMPLEMENTED`** | `18/18` unit tests + Gate G02 (`0/1/0/0` path counts, `3/3` legit workflows, `sourceRef` & `inputSha256` verification, counterfactual `RemediationSpec`). Operates on `LAB_SYNTHETIC` fixtures (`PATH_VALIDATED`). |
| **Core Contracts & RFC 8785 Merkle Evidence Ledger** | [`packages/contracts/`](packages/contracts/src/index.ts), [`packages/evidence/`](packages/evidence/src/index.ts) | **`IMPLEMENTED`** | `91/91` (`contracts`) + `12/12` (`evidence`) tests passing. Enforces SHA-256 chain of custody, binary Merkle inclusion proofs, tenant isolation, and `UNVERIFIED_AI_PROSE_REJECTED`. |
| **Deterministic Release Gate & PatchCat Orchestrator** | [`packages/quality-gate/`](packages/quality-gate/src/index.ts), [`packages/patchcat-orchestrator/`](packages/patchcat-orchestrator/src/index.ts) | **`IMPLEMENTED`** | `29/29` (`quality-gate`) + `6/6` (`patchcat-orchestrator`) tests passing. Enforces Tri-Party SoD ($A_{\text{disc}} \ne A_{\text{veri}} \ne A_{\text{auth}}$), `E_SOD_SELF_CERTIFICATION` rejection, and `mergeAllowed: false` / `deployAllowed: false`. |
| **Loopback MCP Streamable HTTP & Tenant Store** | [`packages/security-actions/`](packages/security-actions/src/index.ts), [`packages/company-context/`](packages/company-context/src/index.ts) | **`IMPLEMENTED`** | `8/8` (`security-actions`) + `5/5` (`company-context`) tests passing; verified via real HTTP `fetch` & SDK client in Gate G03/G04 and `start-live-demo.mjs --check`: `127.0.0.1` binding, `401` missing/bad Bearer token, `403` bad `Origin`, cross-tenant `FORBIDDEN`, payload `tenantId` spoof rejection, `503` backpressure, and `DELETE /mcp` cleanup. |
| **Agent & MCP Runtime Guardian** | [`packages/runtime-guardian/`](packages/runtime-guardian/src/index.ts), [`apps/mcp-server/`](apps/mcp-server/src/index.ts) | **`IMPLEMENTED`** | `170/170` (`runtime-guardian`) + `6/6` (`mcp-server`) tests passing. SHA-256 tool manifest pinning, prompt-injection & secret-egress redaction, path scope containment, bounded TTL nonce cache, HMAC-SHA256 delegation (TTL ≤ 300s). |
| **Verified AppSec Code Remediation & Lab Target** | [`packages/remediation-engine/`](packages/remediation-engine/src/lifecycle.ts), [`apps/lab-app/`](apps/lab-app/package.json) | **`IMPLEMENTED`** | `33/33` (`remediation-engine`) + `10/10` (`lab-app`) tests passing. Env-scrubbed offline Node subprocess sandbox (`ProcessSandbox`: `NO_PROXY=*`, `shell: false`, `1 MiB` output cap — rather than OS/container isolation) reproduction, AST diffing, and 4 rollback triggers across `CWE-89`, `CWE-78`, `CWE-639`. Constrained to synthetic `LAB` targets. |
| **ScriptKitty Live Console, CLI & Python Suite** | [`apps/ui/`](apps/ui/src/main.ts), [`apps/cli/`](apps/cli/src/index.ts), [`tests/python/`](tests/python/test_python_packages.py), [`packages/verification-suite/`](packages/verification-suite/tests/run-all.mts) | **`IMPLEMENTED`** | **`640` distinct automated tests** (`499` package/app TS unit+integration + `121` 7-tier TS verification = `620` TS across `17` workspaces + `20` Python): bilingual EN/PT/ES live console (`8/8` tests), 7-command CLI with `AES-256-GCM` credential storage & KDF bounds (`5/5` tests), `20/20` Python security tests, and `121/121` 7-tier verification suite. |
| **Kali Linux LAB Verification Sandbox** | [`packages/kali-mcp-assessment/`](packages/kali-mcp-assessment/src/index.ts), [`Dockerfile.kali-sandbox`](packages/kali-mcp-assessment/docker/Dockerfile.kali-sandbox), [`docker-compose.kali-lab.yml`](docker-compose.kali-lab.yml) | **`IMPLEMENTED` (`LAB_SYNTHETIC`) / `PARTIAL` (Host Container Daemon)** | `18/18` (`kali-mcp-assessment`) tests passing. `LAB_SYNTHETIC` / `LAB_SIMULATION` execution, static `--` argv builder, out-of-scope (`evil.example`), IMDS (`169.254.169.254`), and flag-injection blocks + rootless `USER 65532:65532` & `SCMP_ACT_ERRNO` manifests pass all unit/Tier-7/Gate-G07 tests. Live OCI+gVisor (`runsc`) / WSL2 `LIVE_CONTAINER` runtime fails closed (`KALI_SANDBOX_UNAVAILABLE`) on this Windows host without a Docker daemon. |
| **Advisory Remote Judge & External Security Adapters** | [`packages/jev-judge/`](packages/jev-judge/src/index.ts), [`packages/adapters/`](packages/adapters/src/index.ts) | **`PARTIAL` (`NOT_CONFIGURED` Offline By Default)** | Deterministic pre-validation, secret scrubbing, error-body redaction, SARIF/telemetry normalization, and offline fallback (`5/5` + `75/75` tests) are implemented. Live remote calls require `TYPESAFE_API_KEY` / external credentials (`NOT_CONFIGURED`, escalates to `PENDING_REVIEW`). |
| **Legacy Rust Crates (`policies`, `audit`)** | [`packages/policies/`](packages/policies/src/lib.rs), [`packages/audit/`](packages/audit/src/lib.rs) | **`PARTIAL` (Unverified on Host)** | Pre-event Rust source exists on disk, but `cargo` is not installed on the Windows build host; equivalent policy and custody guarantees are verified in TypeScript (`@script-kitty/contracts`, `@script-kitty/quality-gate`). |
| **Public Competition Repo Push, Public HTTPS Deploy & 4-Person Team Camera Video** | [`PROVENANCE.md`](PROVENANCE.md), [`docs/SUBMISSION_PACK.md`](docs/SUBMISSION_PACK.md), [`vercel-app/`](vercel-app/package.json) | **`PLANNED` (`HUMAN_APPROVAL_REQUIRED`)** | Local `apps/ui` + `vercel-app` builds and local `150.0s` (`<= 180s`) PoC video (`demo-video/scriptkitty-live-poc-demo-2m30s.mp4`) are verified on disk. Pushing to `scriptkitty-live-hackbrasil-2026`, deploying public HTTPS (`[Pending Public Deploy]`), and recording/uploading the 4-person team camera pitch require explicit human execution. |

---

## 8. Security Boundaries & Non-Production Guarantees

See [`docs/SECURITY_BOUNDARIES.md`](docs/SECURITY_BOUNDARIES.md) for the complete six-boundary Zero-Trust specification:
1. **Boundary 1 — Ingress, Identity Derivation & Tenant Isolation:** `tenantId` is derived strictly from server-side session state; MCP HTTP binds only to `127.0.0.1` and rejects invalid tokens (`401`), untrusted `Origin` headers (`403`), and cross-tenant reads (`FORBIDDEN`).
2. **Boundary 2 — Invocation Authorization & Scope Containment:** `ConfusedDeputyGuard` enforces HMAC-SHA256 delegation (TTL ≤ 300s, single-use nonce); `ScopeBoundaryGuard` blocks path traversal, symlinks, UNC paths, NTFS ADS, `.env`, and `.git`.
3. **Boundary 3 — Env-Scrubbed Offline Node Subprocess Execution (`ProcessSandbox`):** `ProcessSandbox` is an env-scrubbed offline Node subprocess sandbox (stripping proxy/cloud variables, forcing `NO_PROXY='*'` and `SCRIPTKITTY_OFFLINE='1'`, spawning with `shell: false`, and enforcing a `1 MiB` output cap — not OS/container isolation).
4. **Boundary 4 — Cryptographic Evidence Custody:** All lifecycle receipts bind to RFC 8785 canonical JSON SHA-256 hashes and binary Merkle trees (`@script-kitty/contracts`, `@script-kitty/evidence`).
5. **Boundary 5 — Tri-Party Separation of Duties & Advisory Escalation:** $A_{\text{disc}} \ne A_{\text{veri}} \ne A_{\text{auth}}$ is enforced deterministically; advisory AI review never overrides deterministic checks or defines `P0` alone.
6. **Boundary 6 — Zero Autonomous Production Mutation:** `mergeAllowed: false`, `deployAllowed: false`, `autoApplyAllowed: false`, `policyMutationAllowed: false`, and `externalExecution: false` are permanently locked.

---

## 9. Documentation, Provenance & License Links

| Resource | Description |
|---|---|
| [`docs/IMPLEMENTATION_PLAN.md`](docs/IMPLEMENTATION_PLAN.md) | Phase 0 real module inventory (`WORKS_WITH_TEST`, `PARTIAL`, `STUB/MOCK`, `NOT_PRESENT`), dependencies, licenses, and integration risks |
| [`docs/CLAIMS_MATRIX.md`](docs/CLAIMS_MATRIX.md) | Every public claim mapped to deterministic test proof, gate artifact, and `LAB_SYNTHETIC` vs. `NOT_CONFIGURED` status |
| [`PROVENANCE.md`](PROVENANCE.md) | Transparent pre-event (`2026-07-25`) vs. Hack Brasil 2026 engineering split, MIT & third-party license audit, and human-approved export runbook |
| [`docs/SUBMISSION_PACK.md`](docs/SUBMISSION_PACK.md) | Copy-paste Hack Brasil 2026 portal texts (PT-BR & EN), `<= 180s` 4-person team video script, and Human Approval Checklist |
| [`evidence/DEMO_RUNBOOK.md`](evidence/DEMO_RUNBOOK.md) | Exact cold-start reproduction commands (`npm run demo:live`, `start-live-demo.mjs --check`, `npm run gates`) |
| [`SECURITY.md`](SECURITY.md) | Responsible reporting and security review rules for maintainers and AI agents |
| [`AGENTS.md`](AGENTS.md) | Engineering, fail-closed security, UI/copy discipline, and Windows PowerShell 5.1 verification invariants |
| [`docs/SECURITY_BOUNDARIES.md`](docs/SECURITY_BOUNDARIES.md) | Canonical six-boundary Zero-Trust and fail-closed specification |
| [`LICENSE`](LICENSE) & [`NOTICE.md`](NOTICE.md) | MIT License and third-party open-source / ecosystem provenance notices |

<p align="center">
  Distributed under the <a href="LICENSE">MIT License</a> · Target Hack Brasil 2026 Repository: <a href="https://github.com/andrecodexvictor/scriptkitty-live-hackbrasil-2026"><code>andrecodexvictor/scriptkitty-live-hackbrasil-2026</code></a>
</p>
