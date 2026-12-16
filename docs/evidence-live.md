# Live assessment evidence

![Live assessment output](images/live-scan-output.png)

This capture comes from an authorized autonomous (`ai`) assessment of a publicly
available, intentionally vulnerable demo banking application. The target hostname and
all credential values were redacted before publication.

## Results

- 8/8 plan steps completed, 0 failed, 0 blocked
- 9 confirmed findings, 9/9 reproduced on an independent second request
- The AI agent made real HTTP requests, discovered endpoints and parameters on its own,
  and reported only evidence-backed results

| Severity | Finding | Evidence |
| --- | --- | --- |
| critical | Broken access control: non-admin can create users and change passwords via admin API | regular-user token accepted by admin endpoints (HTTP 200) |
| critical | Path traversal / arbitrary file read via `content` parameter | `GET /index.jsp?content=../WEB-INF/web.xml` returned the full deployment descriptor |
| high | Reflected XSS in search query parameter | `GET /search.jsp?query=<script>alert(1)</script>` reflected raw in HTML |
| high | Reflected XSS in feedback name field | `name` POST field echoed unescaped in confirmation page |
| high | IDOR: any authenticated user can read arbitrary account details | `GET /api/account/800002` returned another account's balance/transactions |
| high | Sensitive data exposure: plaintext credentials in account names | account listing exposed credential strings (redacted) |
| medium | DOM XSS in server status service | `HostName` reflected into JSON and inserted via `innerHTML` |
| medium | Verbose error handling leaks stack traces | malformed requests returned Tomcat 500 stack traces with class names |
| low | Missing security headers and insecure session cookie attributes | no CSP/HSTS/X-Frame-Options/X-Content-Type-Options; cookie missing `Secure` |

## Note

The target's real hostname and all credentials are omitted from this repository. The
bundled [local demo](../examples/demo-server.mjs) provides a reproducible, self-contained
version of the same workflow (see [evidence.md](evidence.md)).
