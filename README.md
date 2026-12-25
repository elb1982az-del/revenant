# Revenant

**16 real bugs. 16 reproduced. Strict two-run proof.**

Revenant is a zero-dependency web security assessment CLI that only calls a finding
verified when two independent raw requests prove it — no noisy scanner claims.

![Revenant demo](docs/demo.gif)

<details>
<summary>Text transcript of the demo (no GIF support)</summary>

```text
REVENANT DEMO // AUTHORIZED LAB TESTING ONLY
Engagement : Local lab demo
Target     : http://127.0.0.1:<port>/
Scope      : http://127.0.0.1:<port>, 127.0.0.1, example.test
Status     : completed (lab stopped)

Proof chain
-----------
Verified facts: 16 / 16 reproduced
#01 [critical] Error-based SQL injection
    GET http://127.0.0.1:<port>/search?q=1'
    first ✓ / second ✓ / proof ✓ · first:1d3e0d402a · second:1d3e0d402a
...
Evidence exports
----------------
  SARIF : <cwd>/demo-out/revenant.sarif
  JSON  : <cwd>/demo-out/evidence.json
  HTML  : <cwd>/demo-out/report.html
  Verified: 16 finding(s)

16 real bugs · 16 reproduced · strict two-run proof · <N>s
```

Full transcript: [`docs/demo-output.txt`](docs/demo-output.txt).

</details>

---

# ⚠️ WARNING — AUTHORIZED USE ONLY

> **Revenant is intended exclusively for authorized security testing on systems you own or have explicit written permission to test.**
>
> Unauthorized scanning, probing, or exploitation may be illegal and can cause damage. You are solely responsible for obtaining proper authorization and complying with all applicable laws before using this tool. The author assumes no responsibility or liability for misuse or any damage caused by this software. **Do not use Revenant against any system you do not own or have written permission to test.**

---

## Quickstart

Requires Node.js 22 or newer. Zero npm dependencies. `openssl` is used only by the local HTTPS test fixture.

```sh
# One command: install the launcher and run the bundled 16/16 demo lab
./scripts/install.sh --demo

# Or run the demo directly (no install, no API key, no arguments)
npm run demo                 # node bin/revenant.js demo
./scripts/demo.sh

# Or via Docker (no npm install; lab binds 127.0.0.1 only)
docker compose up --build
```

The demo starts the bundled `127.0.0.1` lab on a free port, sends two fresh raw
requests for each of 16 real bugs, verifies strictly, prints the dashboard, writes
evidence exports, stops the lab, and exits 0 in a few seconds (under 120 s).

Normal usage after install:

```sh
# Preview and approve an assessment plan (no manual CLI setup)
revenant https://example.test

# Operator guidance hints plus parallel graph workers
revenant ai https://example.test --hint "focus on admin" --hint "check session cookies" --workers 2

# Explicit engagement goal proven with verified Facts via prove_goal
revenant ai https://example.test --goal "Prove admin access to the reporting module."

# Example scan against a placeholder target
revenant scan https://example.test --state /tmp/revenant-scan.json
```

Ordinary `./scripts/install.sh` keeps its existing install behavior; it adds
`--demo` to also run `revenant demo`.

Every run prints a ten-step plan preview (target, hints, goal, worker count) and asks `Approve this plan? [y/N]`. Nothing is dispatched until you answer `y` or `yes`: construction and execution of the AI engine, any LLM call, HTTP request, `which`/binary probe, or tool run all happen only after approval. Denial or EOF performs no network, LLM, or `execFile` activity and exits `1`.

The ten plan steps are the hardcoded kill chain: `recon` → `auth` → `exploit` → `authz` → `proof` → `persistence` → `privesc` → `lateral` → `exfil` → `c2`. Each step depends on the previous one (`recon` has no dependencies), and the dispatcher computes readiness from that dependency graph and runs ready steps in parallel up to `--concurrency`.

## Strict two-run proof vs noisy scanners

Revenant is built around a strict two-run proof model:

- Every finding needs a **first raw request** and a **second fresh raw request** (or two matching tool runs) with the same method and URL.
- The **same proof descriptor** must match **both** raw responses.
- Model claims and bare `verified: true` labels are rejected; only the existing strict verification code (`computeStrictVerification` / `findingStrictlyVerified`) decides verified facts.
- A finding whose second run does not match is not verified and not counted.
- Evidence exports: SARIF 2.1.0 (`revenant.sarif`) and structured JSON (`evidence.json`), both redacted, plus the HTML report.

## Bundled demo lab: 16 real bugs, 16 reproduced

`revenant demo` (wrapped by `npm run demo` and `scripts/demo.sh`) starts
[`examples/demo-lab.mjs`](examples/demo-lab.mjs) on `127.0.0.1` and runs 16 real,
distinct, locally testable web bugs:

1. Error-based SQL injection
2. Reflected XSS
3. OS command injection (safe local echo proof)
4. Path traversal / local file read
5. Open redirect
6. Missing Content-Security-Policy
7. Missing X-Content-Type-Options
8. Missing clickjacking protection
9. Permissive CORS with credentials
10. Cookie missing HttpOnly
11. Cookie missing SameSite
12. Exposed `.env` secret (fake placeholder value)
13. Exposed `/server-status` directory listing
14. TRACE method enabled
15. JWT `alg:none` accepted
16. IDOR / admin endpoint without auth

It writes `demo-out/revenant.sarif`, `demo-out/evidence.json`, and
`demo-out/report.html`, then prints the final dashboard with the measured
summary: `16 real bugs · 16 reproduced · strict two-run proof · <N>s`.

`Dockerfile` + `compose.yaml` build from `node:22-bookworm-slim` (no npm install
needed) and run `node bin/revenant.js demo`; runtime needs no external network
and the lab binds `127.0.0.1` only.

## Engagement framing: scope file + authorization line + evidence report

Use an opt-in scope file to frame an engagement. It is validated **before** any
approval prompt, network request, LLM call, or tool execution.

```json
{
  "engagement": "Local lab demo",
  "authorizedBy": "Lab owner",
  "authorizationNote": "Authorized lab testing only - local loopback demo target.",
  "targets": ["http://127.0.0.1:PORT", "127.0.0.1", "example.test"]
}
```

Hosts may be bare hosts, URL origins, or CIDR ranges. Example file:
[`examples/scope.demo.json`](examples/scope.demo.json).

```sh
revenant --scope examples/scope.demo.json https://example.test
revenant demo --scope examples/scope.demo.json
```

An out-of-scope target exits `2` with
`Error: target ... is outside the engagement scope file ...` and performs no
network/LLM/tool activity. In-scope targets print the authorization line in the
plan preview. Scope (engagement, authorizedBy, authorizationNote, targets) is
recorded in saved state, the dashboard, the HTML report, SARIF run properties,
and evidence JSON. `revenant demo` resolves the actual free port into the
loopback scope automatically.

## What Revenant is not

- It is **not** a multi-agent platform or an AI agent framework — no agent bloat.
- It does **not** fake verification or trust model claims / `verified: true` labels.
- It does **not** require any dependency install (zero npm dependencies, Node >=22 ESM).
- Deterministic engines do the proving; the optional AI Fact-Intent Graph is an
  add-on, not a requirement.

## Evidence exports

```sh
# From any saved state JSON
revenant export state/revenant-state.json --sarif out.sarif --json evidence.json
revenant export state/revenant-state.json --out-dir demo-out
# defaults in the out dir: revenant.sarif and evidence.json
```

- **SARIF 2.1.0** (`toSarif`): `version: "2.1.0"`, `tool.driver.name = "Revenant"`, rules with `shortDescription`, results with `ruleId`, severity-based `level` (critical/high → `error`, medium → `warning`, low/info → `note`), message, `locations` (target endpoint URI), and redacted `properties: { verified, proof: { firstHash, secondHash, matched } }`. Run properties carry `scope`, `authorizationNote`, `generatedAt`, `strictTwoRunProof: true`.
- **JSON evidence** (`toEvidenceJson`): schema `revenant.evidence.v1` with engagement, scope, authorization line, target, generatedAt, summary `{ findings, verified, reproduced }`, facts with two-run proof metadata (hashes, matched, timestamps; no raw secrets), and the verification list.
- Invalid state exits `2`; `revenant demo` writes to `demo-out/revenant.sarif`, `demo-out/evidence.json`, and `demo-out/report.html`.

---

## Screenshots & evidence

### Management dashboard (desktop)

![Revenant management dashboard](docs/images/dashboard-desktop.png)

### Management dashboard (phone / narrow terminal)

![Revenant dashboard mobile layout](docs/images/dashboard-mobile.png)

### Live assessment evidence

![Live assessment output](docs/images/live-scan-output.png)

Authorized AI assessment of a public intentionally vulnerable demo app (host and
credentials redacted): 9 confirmed findings, 9/9 verified reproducible — including path
traversal, broken access control, IDOR, reflected XSS, and sensitive data exposure.
Full write-up with evidence: [docs/evidence-live.md](docs/evidence-live.md).

Bundled demo (`revenant demo`, `examples/demo-lab.mjs`): **16 real bugs · 16
reproduced · strict two-run proof** — see [`docs/demo-output.txt`](docs/demo-output.txt)
and `demo-out/`.

The dashboard renders findings directly from the saved state JSON — severity badges,
verified flag, URL/method/HTTP status, full description and full evidence — plus a
proof-chain block listing each verified fact (`first ✓ / second ✓ / proof ✓` with
short first/second hashes) and an evidence-exports block with exact SARIF/JSON/HTML
paths and verified count when present. It auto-adapts to terminal width (compact
under 72 columns, wrapped URLs and evidence, no horizontal scrolling).

## Kill chain and persistence rule

The corrected ten-stage chain is encoded in the plan, the stage state machine (`src/web/stage-chain.js`), the AI system prompt, the engine's stop logic, and the worker tools:

1. **Recon — attack surface**: find the surface (endpoints, APIs, login).
2. **Auth — get in**: bypass login, attack JWT/session weaknesses, default/weak creds.
3. **Exploitation — prove impact**: actually exploit what you found (SQLi, XSS, RCE, SSTI, command injection, file upload/traversal) to prove impact and get further access.
4. **Authz escalation — reach higher privilege**: use exploit results to reach higher privilege (IDOR, admin endpoints, role escalation).
5. **Proof of goal — verify the objective with evidence, then stop**: demonstrate the objective with a verified Fact and call `prove_goal`.
6. **Persistence — maintain access**: webshell/backdoor checks, cron/startup/service persistence, account creation, SSH keys, token/session persistence.
7. **Privilege escalation — host and OS root**: SUID/sudo checks, kernel and service misconfigurations, credential reuse, token stealing.
8. **Lateral movement — pivoting**: discover internal ports and routes, pivot via a ligolo-ng tunnel, and reuse credentials across hosts.
9. **Exfiltration — bounded data extraction**: extract bounded data through verified access, confirm blind/out-of-band channels, and exfiltrate over the tunnel.
10. **Command & control — ligolo-ng**: establish command and control with a ligolo-ng proxy/agent tunnel, a listener, and session control.

The chain is enforced in code, not prompt guidance: every Intent carries a `stage` field from `STAGE_ORDER`, the engine tracks `activeStage` (persisted in state and `telemetry.activeStage` / `telemetry.stages` / `telemetry.stageHistory`), and workers may only claim Intents whose stage equals the active stage (untagged legacy intents are treated as the active stage). The active stage advances deterministically and is never skipped: `recon` exits when its intents are closed/done, `auth` when auth doors are exhausted or an auth Fact closes it, `exploit` when an impact Fact is verified or all exploit doors are tried, `authz` when an escalation Fact is verified or all authz doors are tried, `proof` and the post-exploitation stages when their doors are exhausted or their objective is verified, and the final `c2` stage keeps generating new doors/variations until `goal_reached` or `token_budget`.

Persistence rule (included verbatim in the system prompt, follow-up intents, and "another door" intents):

> If the path is permanently closed, look for another door — do not stop, do not ask. Only stop when the goal is proven or the budget runs out.

Dead ends never stop a run. When no open/claimed Intent exists in the active stage (a dead end), the engine deterministically creates "another door" Intents for the SAME stage (`createdBy: engine-door`, tagged with that stage) from a per-stage door playbook (`STAGE_DOORS` in `src/web/stage-chain.js`): recon (redundant surface doors), auth (login bypass, default/weak creds, JWT none/weak secret, session fixation, CSRF login, password reset flow), exploit (SQLi, XSS, SSTI, command injection, path traversal, file upload, RCE, SSRF, XXE), authz (IDOR, admin endpoint, role escalation, forced browsing, method override), proof (goal-proof assembly), persistence (webshell/backdoor check, cron/startup/service persistence, account creation, SSH keys, token/session persistence), privesc (SUID/sudo checks, kernel/service misconfig, credential reuse, token stealing), lateral (internal port/route discovery, pivot via ligolo-ng tunnel, credential reuse across hosts), exfil (bounded data extraction via verified access, blind/OOB check, exfil over tunnel), and c2 (ligolo-ng proxy/agent tunnel, listener, session control). Doors are deduped per stage by door key + target and rotate to new payload/parameter/role/vector variation cycles when exhausted, so the loop never skips a stage, never stops on a dead end, and never asks the operator.

The only stop reasons are `goal_reached` (verified `prove_goal`), `token_budget`, and `stopped_by_operator`.

## Fact-Intent Graph and parallel workers

The AI engine (`ai` / `deepseek`, and the AI pass used by `web`, `exploit`, and `scan`) is built on a shared Fact-Intent Graph:

- **Facts** are strictly verified findings. A Fact is added only when code re-checks real raw evidence: two real requests or tool runs with the same method and URL and a proof descriptor that matches BOTH raw responses. Model-provided `verified: true` labels, summaries, or claims are never trusted.
- **Intents** are exploration directions. Workers claim open intents atomically, read the latest shared graph on every model turn, and can propose new intents for other workers.
- **Evidence-ranked intents (advisory only)**: open intents are ordered by how strongly they connect to existing verified Facts and raw evidence — explicit `parentFactId` links, URL/path overlap, shared evidence terms, mentioned Fact IDs/URLs/matched proof snippets, and `retryOf` links to evidence-producing intents. Each intent carries `evidenceScore`, `linkedFactIds`, and `evidenceReasons` in the graph snapshot and worker context. Ranking never hard-blocks a retry: zero-score intents stay open and claimable, workers still choose tools freely, and finished/blocked intents can be re-opened or retried via `retryOf`.
- **Hints** are operator guidance supplied with the repeatable `--hint` option (for example `--hint "focus on admin"`). Hints are attached to the graph and included in every worker's model context.
- **Workers** run in parallel. `--workers <n>` configures `1..8` graph workers (default: `--concurrency` if set, otherwise `3`). Each worker reads the shared graph, follows hints, and dynamically chooses the next action and tool from the runtime available tool schema. Verified Facts and new Intents are written back to the same graph immediately.
- **Runtime Kali arsenal discovery**: workers never receive a hardcoded tool list or fixed sequence. Installed Kali adapters are discovered at runtime from the adapter registry and the host's binaries (`listKaliAdapters({ checkAvailability: true })`); only installed adapters appear in the worker's dynamic tool schema and context, and the static system prompt contains no tool list.
- **Strict verification tools**: HTTP exploration (`http_request`) does not create Facts. Both `http_request` and `verify_finding` share the per-run cookie jar, and the `session` tool lets workers inspect, seed, or clear it. HTTP-derived findings must be verified by code with two fresh raw requests (`verify_finding`), and Kali adapter findings are re-checked with `findingStrictlyVerified` after the adapter's own two identical runs before being added as Facts.
- **Context and loop guards**: worker tool results are compacted before entering chat history — large HTTP bodies become a truncated preview plus proof-relevant snippets (`proofSnippets`) and metadata (`bodyLength`, `bodyTruncated`); Kali output is similarly trimmed. History is windowed by character and message caps. Identical `http_request`/`kali_tool`/`verify_finding` calls are blocked after the repeat limit for that intent. There is no hard iteration cap: the chain runs until the goal is proven, the budget runs out, or the operator stops it. Each run has a finite token budget (`REVENANT_AI_TOKEN_BUDGET`, default `1500000` tokens across all workers; `Infinity`/invalid values fall back to the default). A run stops only when the goal is proven by a verified `prove_goal` call, the token budget is hit, or the operator stops it (`signal` abort / Ctrl+C); dead ends never stop the run. The stop reason is reported in `telemetry.stopReason` (`goal_reached`, `token_budget`, `stopped_by_operator`). When the provider returns an error status, the raw API error body is saved in the intent summary and in the `worker_error` trace entry (`apiStatus`, `apiErrorBody`).
- **Goal and `prove_goal` tool**: every worker context includes the engagement goal — `--goal "<objective>"` (default: `Prove a concrete, code-verified security impact against the target.`) — and the state JSON records `state.goal`. The worker tool `prove_goal` takes `{ goal, summary, factIds }` (all required, at least one Fact ID). It succeeds only when at least one supplied ID is an existing strictly verified Fact in the graph; unknown/unverified/empty IDs are rejected as a tool error and the run continues (the model cannot fake proof). On success it records `state.goalProof = { goal, summary, factIds, at }`, emits a `goal_proven` trace event, closes the current intent with the summary, and stops all workers with stop reason `goal_reached`.
- **`ligolo` tool (post-exploitation tunneling)**: workers have a first-class `ligolo` tool for the persistence/privesc/lateral/exfil/c2 stages backed by the `/usr/bin/ligolo-ng` wrapper (`agent|proxy`). Actions: `start_proxy` spawns `ligolo-ng proxy -daemon -nobanner -selfcert -laddr <addr>` (default `127.0.0.1:11601`, configurable via `addr`), `stop_proxy` stops the tracked proxy, `status` reports running state, pids and bounded last log lines, `start_agent` spawns `ligolo-ng agent -connect <host:port>` (default: the tracked proxy address; `ignoreCert: true` adds `-ignore-cert`), `stop_agent` stops the tracked agent, and `command` returns/records the exact proxy and agent commands for a manual pivot without executing anything. Addresses must be strict `<host>:<port>` or `[IPv6]:<port>` (no shell metacharacters or credentials); processes are spawned detached via `execFile`/argv (never a shell), recorded with pid and log file under a per-run `ligolo/` directory, never block the tool call, and every tracked child is killed on run stop. The `ligolo-ng` adapter is registered in the runtime arsenal so workers know it is installed and how to call it.
- **Chain rule (verify → close → move on)**: the moment a verified Fact is added (via `verify_finding` or `kali_tool`), that Intent is closed immediately (`status: done`, `closed: true`, `closedByFactId`) and the worker stops that intent loop. The engine records the verified request under `blockedRequests` and blocks any retry of the same method + endpoint + payload (HTTP and tool targets). A follow-up Intent (`createdBy: engine-chain`, linked via `parentFactId`) is created when the verified raw evidence contains a concrete lead — a real endpoint/path (same-origin URL or path-like string) or token (JWT, Bearer value, or labelled token/key value); the follow-up names those leads and targets the first revealed endpoint. When a verified Fact is a fingerprint/technology finding with no direct lead, the engine instead creates a **Fingerprint probe** Intent (`createdBy: engine-chain-probe`) instructing the worker to probe discovered/known routes, API endpoints, `/robots.txt`, `/sitemap.xml`, and OpenAPI/Swagger/GraphQL paths before concluding no concrete lead remains. A dead end is never a stop: when no open or claimed Intents remain in the active stage and the goal is not proven, the engine creates "another door" Intents for that stage (`createdBy: engine-door`) and exploration continues until the goal is proven or the token budget runs out.

Each graph run returns the snapshot (`facts`, `intents`, `hints`, `workers`), verification records, redacted trace, and aggregate telemetry.

## Real-target workflow

Revenant is tuned to work against real, authenticated web targets, not only toy fixtures:

- **Cookie / session jar**: every run keeps a per-run in-memory cookie jar used by the AI engine's `http_request`/`verify_finding` requests (both verification exchanges) and by deterministic recon seeding. `Set-Cookie` headers (including multiple cookies per response) are parsed and stored with name, value, domain, path, secure flag, and expiry/max-age. Matching cookies are sent automatically on later requests using domain/path/scheme rules while expired cookies are ignored; an explicit `Cookie` header in a call overrides names it sets. Raw cookie values never appear in worker-visible tool results, traces, reports, or state — only redacted metadata is stored.
- **`session` tool**: workers can call `session` with `action: "set"` (plus `cookie: "name=value; name2=value2"` and optional `url` scope), `action: "list"` (cookie names/domains/paths only, values redacted), or `action: "clear"`. Sessions persist automatically, so after logging in the authenticated session is reused; for CSRF-protected forms the worker reads the token with a GET (capturing its cookie) and sends it back in the POST body or header.
- **Deterministic recon seeding**: before the worker loop starts (only after the y/N approval gate, and only with the default HTTP transport), a bounded baseline recon runs: target root (honouring redirects), `/robots.txt` Disallow paths, `/sitemap.xml` `<loc>` paths, common OpenAPI/Swagger/docs paths, and up to 12 same-origin script bundles (512 KB each). It also notes login/auth forms and hidden CSRF inputs, mines JS endpoint strings, and seeds `createdBy: engine-recon` intents (capped at 30, skipping static assets, the root, and duplicates). The whole pass is bounded (about 30 s and a capped request count); failures are logged as a `recon_seed_note` trace/telemetry note and never break the run. When no route is seeded, the generic `Initial exploration` intent is used; recon requests are counted in `telemetry.recon`.
- **JS endpoint mining**: raw HTML attributes (`href`, `action`, `src`, `data-url`), inline JS calls (`fetch`, `axios.*`, `XMLHttpRequest.open`, `location.href`, `router.push`), JSON path strings, and template-literal prefixes such as `/api/users/${id}` → `/api/users/` become concrete leads; the fingerprint probe path list includes `/swagger-ui.html`, `/swagger-ui/`, `/api/docs`, `/v2/api-docs`, `/v3/api-docs`, `/api/v1`, `/api/graphql`, `/actuator`, `/actuator/health`, `/.well-known/security.txt`, `/server-status`, and `/.well-known/openid-configuration`.
- **OpenAPI/Swagger and GraphQL driven seeding**: during deterministic recon seeding, JSON OpenAPI/Swagger specs are parsed into `createdBy: engine-openapi` intents (one per path + method, with a bounded body synthesized from required JSON schema properties and a relative `servers[0].url` base path honoured; capped at 40, duplicates skipped). Common GraphQL endpoints are probed with a bounded introspection query and seed one `createdBy: engine-graphql` intent per query field with a sample `{ <field> }` query (capped at 30, duplicates skipped). Errors and timeouts are recorded as notes and never break the run.
- **Deterministic auth / web-checks suite**: after recon seeding, `runWebChecks` runs bounded deterministic checks — missing security headers (CSP, `X-Content-Type-Options`, clickjacking protection, HSTS on HTTPS), insecure cookie flags, permissive CORS with credentials, open redirects (`next`/`redirect`/`url`/`return`), HTTP method/TRACE exposure, and offline JWT analysis (`alg: none`, missing/expired `exp`, weak HMAC secrets). Candidates are verified through the same strict two-run `verify_finding` path; only verified candidates become Facts (`createdBy: engine-webcheck`), unverified ones become short notes. Total checks are capped at 12 and requests at 40, and failures never throw.
- **Differential access-control seeding (auth diff)**: after recon seeding, GET-safe recon routes (skipping logout-like and state-changing paths, capped at 25 URLs) are requested both with the current cookie jar and anonymously. Endpoints returning the same 2xx content to both are seeded as `createdBy: engine-authdiff` intents stating "anonymous == authenticated for <url>"; protected and invalid-cookie endpoints become notes only. Seeding is capped at 15 intents and 60 requests, skips empty cookie jars, and never creates Facts.
- **Real-target token budget**: the default per-run token budget is `1500000` across all workers (`REVENANT_AI_TOKEN_BUDGET` still overrides; invalid or `Infinity` values fall back to the default). There is no hard iteration cap: the chain runs until the goal is proven, the token budget runs out, or the operator stops it.

## Commands

Subcommands are friendly aliases for `--engine <name>`. Flags can appear before or after the subcommand.

| Command | Flags | Meaning |
| ------- | ----- | ------- |
| `revenant <url>` | `[options]` | Default `ai` engine |
| `revenant ai <url>` | `[options]` | Parallel Fact-Intent Graph DeepSeek agent (default) |
| `revenant deepseek <url>` | `[options]` | Alias for the `ai` engine |
| `revenant web <url>` | `[options]` | Route discovery and analysis |
| `revenant exploit <url>` | `[options]` | Deterministic probes with proof and verification |
| `revenant scan <url>` | `[options]` | Adaptive crawl, checks, and verification |
| `revenant dummy <url>` | `[options]` | Explicit offline stub with synthetic findings |
| `revenant menu` | `[--width <n>]` | Interactive management console: Start New Operation, View Status, Stop Operation, Exit |
| `revenant dashboard` | `[--once] [--width <n>]` | Alias for `menu`; `--once` prints the one-shot dashboard |
| `revenant status` | `[--state <path>] [--width <n>]` | Print the one-shot management dashboard from saved state |
| `revenant test-live <url>` | `[--insecure]` | Run the live HTTPS test suite against an authorized URL |
| `revenant tools <target>` | `[--tool a,b] [--timeout ms]` | Plan preview + y/N gate, then run locally installed Kali tool adapters twice with strict raw-output verification |
| `revenant report <state.json>` | `[--out <file.html>]` | Render a standalone HTML report from saved state |
| `revenant demo` | `[--scope <file>] [--out-dir <dir>] [--width <n>]` | Run the bundled 127.0.0.1 demo lab end-to-end (16 strict checks) and write `demo-out/` |
| `revenant export <state.json>` | `[--sarif <path>] [--json <path>] [--out-dir <dir>]` | Write SARIF 2.1.0 + JSON evidence exports (default `revenant.sarif` / `evidence.json`) |
| `revenant install` | `[--dry-run]` | Install a launcher symlink in `~/.local/bin` |
| `revenant help` | | Alias for `--help` |
| `revenant version` | | Alias for `--version` |

### Options

| Option | Default | Meaning |
| ------ | ------- | ------- |
| `--engine <name>` | `ai` | `ai`, `deepseek`, `dummy`, `web`, `exploit`, or `scan` |
| `--state <path>` | `/opt/revenant/state/run-<timestamp>.json` | Preferred path when you answer yes to the end-of-run save prompt; existing files are never overwritten (a unique sibling is used) |
| `--concurrency <n>` | `3` | Maximum parallel dispatcher steps, integer `1..8` |
| `--workers <n>` | concurrency, else `3` | Parallel AI Fact-Intent Graph workers, integer `1..8` |
| `--hint <text>` | none | Operator guidance stored in the graph (repeatable; also `--hint=<text>`) |
| `--goal <objective>` | `Prove a concrete, code-verified security impact against the target.` | Engagement goal shown in the preview, stored in state, and given to workers for `prove_goal` (also `--goal=<objective>`) |
| `--insecure` | off | Allow self-signed TLS for `ai`, `deepseek`, `web`, `exploit`, or `scan` |
| `--scope <file>` | none (opt-in) | Engagement scope JSON file, validated before approval/network/LLM/tool; out-of-scope exits `2` with no activity |
| `--out <file.html>` | `revenant-report.html` | Output path for `report`; flags may appear before or after the subcommand/state |
| `--sarif <path>` | `revenant.sarif` | SARIF 2.1.0 output path for `export` |
| `--json <path>` | `evidence.json` | JSON evidence output path for `export` |
| `--out-dir <dir>` | current dir | Output directory for `export` (default names `revenant.sarif` / `evidence.json`) and `demo` (`demo-out`) |
| `--width <n>` | auto | Dashboard width override for `status`, `dashboard`, `menu` |
| `--tool <a,b>` | all registered adapters | Comma-separated adapter names for `revenant tools` |
| `--timeout <ms>` | per-adapter default | Bounded per-run timeout override for `revenant tools` |
| `--help` | | Show help and exit `0` |
| `--version` | | Show version and exit `0` |

`--workers` sets the AI graph worker count; `--concurrency` sets dispatcher step concurrency. If only `--concurrency` is given it is also used for AI workers; if only `--workers` is given, dispatcher concurrency stays at its default `3`.

Targets may be `http://` or `https://` URLs without embedded credentials, or bare hostnames, IPv4/IPv6 addresses, optional `:port`, and CIDR ranges. Every engine accepts any target; there is no built-in loopback or host allowlist. Host targets run DNS + nmap recon on the routes step and need no AI key.

### Management console

```sh
revenant menu          # Start New Operation / View Status / Stop Operation / Exit
revenant status --state /tmp/revenant-state.json
revenant status --state /tmp/revenant-state.json --width 40   # compact phone layout
```

The dashboard shows the operation summary, an **Operators** table (Recon, Scanner,
Exploiter, Infiltrator, Exfiltrator, Ghost, Coordinator, Analyst — phase, status,
progress), a **Findings by severity** table with distribution bars and verified count,
the full observed findings with descriptions and evidence, graph stats when a Fact-Intent Graph exists, and recent step states.
Start New Operation always shows the plan preview and waits for `y` before anything runs.

## Kali tool arsenal (`revenant tools`)

Revenant exposes real local Kali tool adapters in addition to dig/nmap/http. The adapter registry lives in `src/tools/kali-adapters.js`; installed binaries are discovered at runtime with `which` checks only after approval. Run a subset by name:

```bash
revenant tools https://example.test --tool <adapter-name> --timeout 20000
```

- `revenant tools` prints a plan preview with registered adapters (including the first-class `ligolo-ng` proxy/agent wrapper, which the AI engine also calls through the `ligolo` tool) and waits for **y/N** before any tool or availability probe runs; declining sends nothing and performs no `which`/binary probe or `execFile` activity.
- The AI graph workers discover the same registry at runtime and expose only the installed adapters in their dynamic tool schema; there is no hardcoded tool list in the AI engine or system prompt.
- Adapters use `execFile` with bounded arguments/timeouts and no shell.
- Every adapter runs the tool **twice**; a finding is recorded only when the proof snippet matched the raw tool output on **both** runs, with raw output, command args, exit codes and the second run saved in `verification.raw`.
- Missing binaries are reported as skipped; credential-testing adapters require explicit credential options and are never brute-forced automatically. Passwords/cookies/tokens are redacted from serialized evidence.
- The AI engine can call installed adapters through the runtime-discovered `kali_tool` tool after approval, and re-checks every tool finding with `findingStrictlyVerified` before adding a Fact.

## Engines

| Engine | What it does |
| ------ | ------------ |
| `ai` / `deepseek` | Runs parallel Fact-Intent Graph workers with DeepSeek tool calling. After approval a bounded deterministic recon seeds intents first. Workers read shared facts/intents/hints, choose dynamically from HTTP exploration, the shared cookie jar (`session` tool), strict two-request verification, installed Kali adapters discovered at runtime, and graph intent tools. Only strictly verified findings become Facts. Requires `DEEPSEEK_API_KEY` for web targets. |
| `web` | Discovers routes/endpoints (OpenAPI/REST, GraphQL, WebSocket handshake, login) and produces an analysis summary plus AI graph findings when a key is present. |
| `exploit` | Runs deterministic probes (REST authz, SQLi, reflected XSS, GraphQL, WebSocket origin, synthetic credential check, cookie flags, security headers) with proof and independent second-request verification. Runs the AI graph loop too when a key is present. |
| `scan` | Crawls same-origin pages, forms, query parameters, and script links, then checks reflected XSS, error-based SQLi, open redirects, security headers/cookie flags, and exposed sensitive files with verification. Runs the AI graph loop too when a key is present. |
| `dummy` | Offline stub for exercising the dispatcher DAG; performs no network activity and returns explicit synthetic findings. |

The AI engine has no default tool-call, timeout, response-size, request-body-size, or redirect cap. Optional environment caps are listed below. Deterministic engines use their own bounded request budgets for discovery and probes.

## Output and state

The CLI prints:

- A short banner, target/origin summary, and the ten-step kill-chain plan preview.
- Hints (count and text), the engagement goal, and AI worker count before approval.
- The single approval prompt: `Approve this plan? [y/N]`
- Step progress lines and a results summary with final step counts.
- Findings grouped by severity as a bullet list, a Fact-Intent Graph summary (verified facts, intent states, hints), plain-English exploit results.
- At the end of every run: `Save this run? [y/N]`. Answer yes to save a brand-new state file; no or EOF discards the run state.
- A short "Next steps" hint after each completed run.

The `menu`, `dashboard`, and `status` dashboards auto-adapt to the terminal width. Wide terminals keep the boxed tables; narrow terminals (under 72 columns) switch to a compact key:value layout with wrapped URLs and evidence. Override the detected width with `REVENANT_WIDTH` (clamped to 32..120) or the `--width <n>` flag on `status`/`dashboard`/`menu`.

Runs are never auto-saved to the shared `/opt/revenant/state/revenant-state.json` file. During execution the dispatcher writes only to a private temporary working file. At the end of each run the CLI asks `Save this run? [y/N]`:

- **yes**: the state is written to a brand-new file. Default runs use `/opt/revenant/state/run-<timestamp>.json`. If `--state <path>` was given and that file does not exist, that path is used; if it already exists, a unique sibling such as `state-run-<timestamp>.json` is used. Writes use exclusive create (`wx`), so previous state files are never overwritten or appended to.
- **no / EOF**: the state is discarded and no state file is written.

The saved JSON has schema `revenant.state.v1`. It records target, engine, concurrency, the engagement `goal`, plan steps, step statuses/summaries/findings, the optional `graph` snapshot (hints, facts, intents, workers, blockedRequests), optional `goalProof` (recorded when `prove_goal` succeeds), aggregated findings/verifications, and ordered events. The state file contains no API keys. Findings are marked verified only when `verification.raw` contains real first + second request/response (or tool-run) evidence and the proof descriptor matches both raw responses; bare `verified: true` labels and model claims are rejected. Passwords, session cookie values, API keys, and tokens are redacted from serialized evidence.

Exit codes: `0` help/version or successful completed run; `1` plan denied/EOF or dispatch failure/blocked steps; `2` usage, target, engine configuration, or report state errors. Errors are concise and prefixed `Error:`.

## Beautiful HTML reports

Turn any saved state file into a polished, self-contained report with the `report` subcommand:

![Revenant HTML report](docs/images/report-ui.png)

```sh
# Generate from the default/state file into a chosen path
revenant report state/revenant-state.json --out report.html

# Flags also work before the subcommand or after the state file
revenant --out report.html report state/revenant-state.json
revenant report state/revenant-state.json --out=report.html

# Omit --out to write ./revenant-report.html
revenant report /tmp/revenant-scan.json
```

The report is a single HTML file with inline CSS and minimal inline JavaScript. It makes no external network requests and uses no external fonts, CDNs, or images. It includes:

- A branded hero header with target URL, engine, date, run status, and one-line summary.
- Overview dashboard cards for severity counts, total findings, verified findings, and completed steps, plus a pure CSS/SVG severity distribution visualization.
- Severity filter buttons and full-text search for findings.
- Finding cards with severity and verification badges, method/URL/status metadata, and copyable monospace evidence.
- Verification results, an optional Fact-Intent Graph section (verified facts, intents, operator hints) when `state.graph` exists, and a collapsible step timeline.
- Responsive layout, keyboard/focus styles, print-friendly styling, and an authorized-use warning footer.

All state content is HTML-escaped before rendering. Missing state files and invalid JSON/state documents exit `2` with an `Error:` message.

A full sample report generated from a real local scan of `examples/demo-server.mjs` is committed at [`docs/sample-report.html`](docs/sample-report.html). Regenerate it with:

```sh
npm run report-demo
```


## Configuration

Copy `.env.example` to `.env` and add your key locally. Never commit `.env`.

```sh
cp .env.example .env
# Edit .env and set DEEPSEEK_API_KEY=...
```

| Variable | Purpose |
| -------- | ------- |
| `DEEPSEEK_API_KEY` | Required for `ai`/`deepseek` on web targets; optional for `web`/`exploit`/`scan`, which run the AI graph loop when set |
| `DEEPSEEK_MODEL` / `REVENANT_MODEL` | Override the model (default `deepseek-chat`) |
| `REVENANT_AI_WORKERS` | Optional default parallel graph worker count (`1..8`, default `3`) |
| `REVENANT_AI_TOKEN_BUDGET` | Optional per-run token budget across all workers (default `1500000`; must be finite; `Infinity`/invalid values fall back to the default) |
| `REVENANT_AI_MAX_REPEATED_CALLS` | Optional max executions of an identical tool call per intent (default `3`) |
| `REVENANT_AI_MAX_HISTORY_CHARS` / `REVENANT_AI_MAX_HISTORY_MESSAGES` | Optional worker history window (default `32000` chars / `36` messages) |
| `REVENANT_AI_MAX_TOOLS` | Optional maximum tool calls per AI scan (default unlimited) |
| `REVENANT_AI_TIMEOUT_MS` | Optional request timeout in ms (`0` means none) |
| `REVENANT_AI_MAX_RESPONSE_BYTES` | Optional response-size cap in bytes |
| `REVENANT_AI_MAX_REQUEST_BODY_BYTES` / `REVENANT_AI_MAX_BODY_BYTES` | Optional request-body-size cap in bytes |
| `REVENANT_AI_MAX_REDIRECTS` | Optional redirect-count cap |
| `REVENANT_WIDTH` | Override dashboard width (auto-detected terminal width, clamped to 32..120) |

Environment values already set in the shell win over `.env` values.

## Tests and proofs

```sh
npm test
node --test
node --test --test-concurrency=1   # low-memory hosts (one test file at a time)
node --test test/fact-intent-graph.test.js test/ai-graph-engine.test.js
node scripts/web-proof.mjs
node scripts/exploit-proof.mjs
node scripts/report-proof.mjs
sh -n scripts/install.sh
bash -n scripts/demo.sh
npm run demo
```

Tests use the built-in `node:test` runner and are offline by default. `npm test` uses injectable fake `fetch` implementations, injectable fake `execFile` implementations for the Kali adapters, dummy agents, and a temporary local HTTPS fixture on `127.0.0.1`; it never contacts external networks or the real DeepSeek API despite a local `.env` file. Proof scripts exercise the deterministic web/exploit pipelines against that fixture. All documentation examples use placeholder hosts such as `https://example.test` and `127.0.0.1`.

The suite includes `test/fact-intent-graph.test.js` (hints, atomic intent claim/complete, evidence ranking with zero-evidence and retry paths still claimable, blocked endpoint/payload registry, closeIntent, strict Fact acceptance and dedupe, snapshot isolation), `test/ai-graph-engine.test.js` (parallel workers, runtime arsenal discovery and dynamic tool schema, two-request/host verification, flaky server rejection, model-claim rejection, two-run Kali verification, evidence-ranked intent claiming in the worker loop, trimmed/windowed worker history, repeat-call guard and token-budget stop with no iteration cap, per-run token budget, concrete-lead-only follow-up chain, fingerprint-probe intents (probe known routes/robots/OpenAPI/GraphQL before stopping; continue when a probe finds a lead), dead-end "another door" intents tagged to the active stage with dedupe and variation rotation, `prove_goal` rejection and success (`goal_reached` + `goalProof` + `goal_proven` trace), `--goal` default/custom in preview, context, and state, operator-abort stop reason, raw API error body capture, verify → close → follow-up chain and blocked retries, intent tools, CLI approval gate and state graph wiring), `test/stage-chain.test.js` (ten-stage `STAGE_ORDER`, per-stage door playbooks, stage exhaustion and door-key helpers, and engine enforcement: recon → auth one step at a time, stage-tagged Intents, doors tagged to the active stage, dead-end door rotation without stage skipping, `ligolo` tool wiring and cleanup on stop, `prove_goal` stop), `test/ligolo.test.js` (the `ligolo` tool controller with a fake spawner: detached proxy/agent start, pid/log bookkeeping, status, stop, `command` action without execution, strict address validation, cleanup on run stop, spawn failure handling), `test/cli-stage2.test.js` (end-of-run save prompt: yes creates a unique run-<timestamp>.json, existing --state files are never overwritten, no/EOF discards with no file), and `test/kali-adapters.test.js` (adapter registry, raw-output parsing, missing-binary handling, credential redaction rules, strict two-run verification, and the `revenant tools` preview + y/N gate) — all with fakes, no real tool execution or external calls. Current suite: 221 tests, 217 pass, 4 skipped (opt-in live tests), 0 fail. Real Kali tools run only when you explicitly approve `revenant tools` or an AI worker's runtime-discovered `kali_tool` call.

### Live-target mode (opt-in)

`npm test` always stays offline; the live tests are skipped unless `REVENANT_LIVE_URL` is set. Point live mode only at a URL you own or have explicit written permission to test. Live mode runs the deterministic `web` pipeline and the adaptive `scan` checks (including verification requests) against that URL, with `DEEPSEEK_API_KEY` empty so no AI or external model requests are made.

Simplest way to run the live suite against a target:

```sh
revenant test-live https://example.test
# with self-signed/expired TLS:
revenant test-live https://example.test --insecure
```

This spawns `node --test test/live.test.js` with `REVENANT_LIVE_URL` set to the URL (and `REVENANT_LIVE_INSECURE=1` when `--insecure` is given), inherits standard I/O, and forwards the test runner's exit code. You can also invoke the suite directly through npm:

```sh
REVENANT_LIVE_URL=https://example.test npm run test:live
# with self-signed/expired TLS:
REVENANT_LIVE_URL=https://example.test REVENANT_LIVE_INSECURE=1 npm run test:live
```

The live suite validates the target URL, performs a bounded read-only GET/HEAD check, runs the `web` CLI end-to-end, and runs the adaptive `scan` CLI end-to-end. It asserts that the pipeline completed correctly, not that any vulnerabilities were found. The live suite does not invoke the Kali tool adapters (those are real local tools run only through the approved `revenant tools` command or an approved AI worker call). Only use live mode against an authorized target.

## License

MIT. See [LICENSE](LICENSE).
