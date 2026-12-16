# Evidence — Revenant in action

This is a real, reproducible run against the local intentionally-vulnerable demo
server bundled in `examples/demo-server.mjs`. It binds `127.0.0.1` only; no external
target is involved.

![Revenant scan output](images/scan-output.png)

## Reproduce it

```sh
# terminal 1 — start the local demo app
node examples/demo-server.mjs 8765

# terminal 2 — scan it with the deterministic engine
revenant scan http://127.0.0.1:8765/
# type y at the approval prompt
```

## What the run found

- 8/8 plan steps completed, 0 failed, 0 blocked
- 9 confirmed findings, 9 reproduced on an independent second request
- Highlights:
  - **HIGH** Reflected XSS in parameter `q` — payload reflected verbatim in HTML
  - **HIGH** SQL injection in parameter `q` — quote triggers a database error response
  - **HIGH** Exposed `.env` file — KEY=VALUE configuration publicly readable
  - **MEDIUM** Cookie missing `Secure`, `HttpOnly`, and `SameSite` flags
  - **MEDIUM/LOW** Missing security headers (CSP, HSTS on HTTPS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy)

The complete captured terminal output is in
[`evidence-scan-output.txt`](evidence-scan-output.txt).

## Environment

- Node.js 22+
- Revenant v1.0.1
- Engine: `scan` (deterministic adaptive scanner; no API key required)
- Target: local demo fixture `http://127.0.0.1:8765/`
