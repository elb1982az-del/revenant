# Revenant

Autonomous web application security CLI with real tool calling, adaptive scanning, verification loop, and plain-English results.

---

# ⚠️ WARNING — AUTHORIZED USE ONLY

> **Revenant is intended exclusively for authorized security testing on systems you own or have explicit written permission to test.**
>
> Unauthorized scanning, probing, or exploitation may be illegal and can cause damage. You are solely responsible for obtaining proper authorization and complying with all applicable laws before using this tool. The author assumes no responsibility or liability for misuse or any damage caused by this software. **Do not use Revenant against any system you do not own or have written permission to test.**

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

Reproducible local demo (bundled `examples/demo-server.mjs`): 8/8 steps, 9 confirmed
findings, 9/9 verified — [docs/evidence.md](docs/evidence.md).

The dashboard renders findings directly from the saved state JSON — severity badges,
verified flag, URL/method/HTTP status, full description and full evidence — not a
summary. It auto-adapts to terminal width (compact under 72 columns, wrapped URLs and
evidence, no horizontal scrolling).

---

## Quick start

Requires Node.js 22 or newer. There are no external runtime dependencies. `openssl` is used only by the local HTTPS test fixture.

```sh
# Install the `revenant` command (no root required)
./scripts/install.sh # npm link when available, else a ~/.local/bin symlink
# Or create a ~/.local/bin launcher directly:
revenant install     # no npm link required; add to PATH if prompted

# Preview and approve an assessment plan
revenant https://example.test

# Example scan against a placeholder target
revenant scan https://example.test --state /tmp/revenant-scan.json
```

Every run prints an eight-step plan preview and asks `Approve this plan? [y/N]`. Nothing is dispatched until you answer `y` or `yes`. Approvals are confirmed in the terminal; denial or EOF sends no requests and exits `1`.

The eight plan steps are `scope`, `baseline`, `routes`, `transport`, `auth`, `authz`, `input`, and `report`. The dispatcher computes readiness from their dependency graph and runs independent branches in parallel up to `--concurrency`.

## Commands

Subcommands are friendly aliases for `--engine <name>`. Flags can appear before or after the subcommand.

| Command | Flags | Meaning |
| ------- | ----- | ------- |
| `revenant <url>` | `[options]` | Default `ai` engine |
| `revenant ai <url>` | `[options]` | Autonomous DeepSeek agent (default) |
| `revenant deepseek <url>` | `[options]` | Alias for the `ai` engine |
| `revenant web <url>` | `[options]` | Route discovery and playbook analysis |
| `revenant exploit <url>` | `[options]` | Deterministic probes with proof and verification |
| `revenant scan <url>` | `[options]` | Adaptive crawl, checks, and verification |
| `revenant dummy <url>` | `[options]` | Explicit offline stub with synthetic findings |
| `revenant menu` | `[--width <n>]` | Interactive management console: Start New Operation, View Status, Stop Operation, Exit |
| `revenant dashboard` | `[--once] [--width <n>]` | Alias for `menu`; `--once` prints the one-shot dashboard |
| `revenant status` | `[--state <path>] [--width <n>]` | Print the one-shot management dashboard from saved state |
| `revenant test-live <url>` | `[--insecure]` | Run the live HTTPS test suite against an authorized URL |
| `revenant tools <target>` | `[--tool a,b] [--timeout ms]` | Plan preview + y/N gate, then run Kali tool adapters twice with strict raw-output verification |
| `revenant report <state.json>` | `[--out <file.html>]` | Render a standalone HTML report from saved state |
| `revenant install` | `[--dry-run]` | Install a launcher symlink in `~/.local/bin` |
| `revenant help` | | Alias for `--help` |
| `revenant version` | | Alias for `--version` |

### Options

| Option | Default | Meaning |
| ------ | ------- | ------- |
| `--engine <name>` | `ai` | `ai`, `deepseek`, `dummy`, `web`, `exploit`, or `scan` |
| `--state <path>` | `/opt/revenant/state/revenant-state.json` | Shared JSON state file path |
| `--concurrency <n>` | `3` | Maximum parallel steps, integer `1..8` |
| `--insecure` | off | Allow self-signed TLS for `ai`, `deepseek`, `web`, `exploit`, or `scan` |
| `--out <file.html>` | `revenant-report.html` | Output path for `report`; flags may appear before or after the subcommand/state |
| `--width <n>` | auto | Dashboard width override for `status`, `dashboard`, `menu` |
| `--tool <a,b>` | all adapters | Comma-separated Kali adapter names for `revenant tools` |
| `--timeout <ms>` | per-adapter default | Bounded per-run timeout override for `revenant tools` |
| `--help` | | Show help and exit `0` |
| `--version` | | Show version and exit `0` |

Targets may be `http://` or `https://` URLs without embedded credentials, or bare hostnames, IPv4/IPv6 addresses, optional `:port`, and CIDR ranges. Every engine accepts any target; there is no built-in loopback or host allowlist. Host targets run DNS + nmap recon on the routes step.

### Management console

```sh
revenant menu          # Start New Operation / View Status / Stop Operation / Exit
revenant status --state /tmp/revenant-state.json
revenant status --state /tmp/revenant-state.json --width 40   # compact phone layout
```

The dashboard shows the operation summary, an **Operators** table (Recon, Scanner,
Exploiter, Infiltrator, Exfiltrator, Ghost, Coordinator, Analyst — phase, status,
progress), a **Findings by severity** table with distribution bars and verified count,
the full observed findings with descriptions and evidence, and recent step states.
Start New Operation always shows the plan preview and waits for `y` before anything runs.

## Kali tool arsenal (`revenant tools`)

Revenant also exposes real local Kali tool adapters in addition to dig/nmap/http:

```bash
revenant tools https://example.test --tool nikto,whatweb,httpx,ffuf,nuclei
revenant tools https://example.test --tool sqlmap,katana,searchsploit --timeout 20000
```

Adapters: `nikto`, `sqlmap`, `whatweb`, `wpscan`, `ffuf`, `gobuster`, `dirb`, `hydra`, `nuclei`, `subfinder`, `httpx`, `katana`, `dnsx`, `tlsx`, `amass`, `masscan`, `searchsploit`, `msfconsole`.

- `revenant tools` prints a plan preview with adapter availability and waits for **y/N** before any tool runs; declining sends nothing.
- Adapters use `execFile` with bounded arguments/timeouts and no shell.
- Every adapter runs the tool **twice**; a finding is recorded only when the proof snippet matched the raw tool output on **both** runs, with raw output, command args, exit codes and the second run saved in `verification.raw`.
- Missing binaries are reported as skipped; hydra requires explicit credential options and is never brute-forced automatically. Passwords/cookies/tokens are redacted from serialized evidence.
- The AI engine can also call the same adapters through the `kali_tool` tool after approval.

## Engines

| Engine | What it does |
| ------ | ------------ |
| `ai` / `deepseek` | Runs a multi-turn DeepSeek tool loop with real `http_request` calls to any `http(s)` host and method, plus `network_scan`, `dns_lookup`, and `kali_tool` adapters (nikto, sqlmap, whatweb, wpscan, ffuf, gobuster, dirb, hydra, nuclei, subfinder, httpx, katana, dnsx, tlsx, amass, masscan, searchsploit, msfconsole). Findings are observed, non-synthetic, and stored with their evidence. AI findings stay unverified unless strict raw two-request/two-run proof is attached. Requires `DEEPSEEK_API_KEY`. |
| `web` | Discovers routes/endpoints (OpenAPI/REST, GraphQL, WebSocket handshake, login) and selects assessment playbooks. Runs the AI loop too when a key is present. |
| `exploit` | Runs deterministic probes (REST authz, SQLi, reflected XSS, GraphQL, WebSocket origin, synthetic credential check, cookie flags, security headers) with proof and independent second-request verification. Runs the AI loop too when a key is present. |
| `scan` | Crawls same-origin pages, forms, query parameters, and script links, then checks reflected XSS, error-based SQLi, open redirects, security headers/cookie flags, and exposed sensitive files with verification. Runs the AI loop too when a key is present. |
| `dummy` | Offline stub for exercising the dispatcher DAG; performs no network activity and returns explicit synthetic findings. |

The AI engine has no default tool-call, timeout, response-size, request-body-size, or redirect cap. Optional environment caps are listed below. Deterministic engines use their own bounded request budgets for discovery and probes.

## Output and state

The CLI prints:

- A short banner, target/origin summary, and the eight-step plan preview.
- The single approval prompt: `Approve this plan? [y/N]`
- Step progress lines and a results summary with final step counts.
- Findings grouped by severity as a bullet list, selected playbooks, plain-English exploit results, and the saved state path.
- A short "Next steps" hint after each completed run.

The `menu`, `dashboard`, and `status` dashboards auto-adapt to the terminal width. Wide terminals keep the boxed tables; narrow terminals (under 72 columns) switch to a compact key:value layout with wrapped URLs and evidence. Override the detected width with `REVENANT_WIDTH` (clamped to 32..120) or the `--width <n>` flag on `status`/`dashboard`/`menu`.

State is written atomically as JSON with schema `revenant.state.v1` to `--state` (default `/opt/revenant/state/revenant-state.json`). It records target, engine, concurrency, plan steps, step statuses/summaries/findings, aggregated findings/playbooks/verifications, and ordered events. The state file contains no API keys. Findings are marked verified only when `verification.raw` contains real first + second request/response (or tool-run) evidence and the proof descriptor matches both raw responses; bare `verified: true` labels and model claims are rejected. Passwords, session cookie values, API keys, and tokens are redacted from serialized evidence.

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
- Verification results, selected playbook chips, and a collapsible step timeline.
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
| `DEEPSEEK_API_KEY` | Required for `ai`/`deepseek`; optional for `web`/`exploit`/`scan`, which run the AI loop when set |
| `DEEPSEEK_MODEL` / `REVENANT_MODEL` | Override the model (default `deepseek-chat`) |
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
node scripts/web-proof.mjs
node scripts/exploit-proof.mjs
node scripts/report-proof.mjs
bash -n scripts/install.sh
```

Tests use the built-in `node:test` runner and are offline by default. `npm test` uses injectable fake `fetch` implementations, injectable fake `execFile` implementations for the Kali adapters, dummy agents, and a temporary local HTTPS fixture on `127.0.0.1`; it never contacts external networks. Proof scripts exercise the deterministic web/exploit pipelines against that fixture. All documentation examples use placeholder hosts such as `https://example.test`.

The suite includes `test/kali-adapters.test.js`, which covers all 18 adapter registrations, raw-output parsing, missing-binary handling, hydra credential/redaction rules, strict two-run verification (a finding is dropped when the second run does not reproduce the proof), the `revenant tools` plan preview + y/N gate, and AI `kali_tool` integration — all with fake `execFile` output, no real tool execution. Current suite: 145 tests, 141 pass, 4 skipped (opt-in live tests), 0 fail. Real Kali tools run only when you explicitly approve `revenant tools` or an AI `kali_tool` call.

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

The live suite validates the target URL, performs a bounded read-only GET/HEAD check, runs the `web` CLI end-to-end, and runs the adaptive `scan` CLI end-to-end. It asserts that the pipeline completed correctly, not that any vulnerabilities were found. The live suite does not invoke the Kali tool adapters (those are real local tools run only through the approved `revenant tools` command or AI `kali_tool` call). Only use live mode against an authorized target.

## License

MIT. See [LICENSE](LICENSE).
