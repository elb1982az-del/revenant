/**
 * Bundled demo runner.
 *
 * Starts the local 127.0.0.1 demo lab, sends two fresh raw requests per check,
 * and decides verify status strictly through the existing strict verification
 * code (`computeStrictVerification` / `findingStrictlyVerified`). Nothing is
 * hardcoded as verified: a finding is a verified fact only when both raw
 * responses match the same proof descriptor.
 */
import { randomUUID } from 'node:crypto';
import { rawRequest } from './http.js';
import {
  computeStrictVerification,
  findingStrictlyVerified,
  redactText
} from './strict-evidence.js';
import { DEMO_BUGS } from '../../examples/demo-lab.mjs';

export const DEMO_CHECK_COUNT = 16;
export const DEFAULT_DEMO_SCOPE = Object.freeze({
  schema: 'revenant.scope.v1',
  engagement: 'Local lab demo',
  authorizedBy: 'Lab owner',
  authorizationNote:
    'Authorized lab testing only - local loopback demo target.',
  targets: ['http://127.0.0.1', '127.0.0.1', 'example.test']
});

function demoChecks(baseUrl) {
  const sqlPayload = "1'";
  const xssPayload = '<script>alert(1)</script>';
  const cmdPayload = '127.0.0.1;id;echo INJECTED-ECHO-PROOF';
  const traversalPayload = '../../../../etc/passwd';
  const redirectTarget = 'https://evil.example/';
  const jwtHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString(
    'base64url'
  );
  const jwtToken = `${jwtHeader}.eyJzdWIiOiJkZW1vIn0.`;

  return [
    {
      id: 'demo-sqli',
      bug: 'sqli',
      title: 'Error-based SQL injection',
      severity: 'critical',
      description: 'SQL syntax error leakage from the search parameter.',
      method: 'GET',
      url: `${baseUrl}/search?q=${encodeURIComponent(sqlPayload)}`,
      proof: { type: 'body-includes', snippet: 'SQL syntax' }
    },
    {
      id: 'demo-xss',
      bug: 'xss',
      title: 'Reflected XSS',
      severity: 'high',
      description: 'Unescaped user input reflected into the HTML response.',
      method: 'GET',
      url: `${baseUrl}/greet?name=${encodeURIComponent(xssPayload)}`,
      proof: { type: 'body-includes', snippet: xssPayload }
    },
    {
      id: 'demo-cmd',
      bug: 'cmd',
      title: 'OS command injection (safe echo proof)',
      severity: 'critical',
      description: 'Shell metacharacters reach a command execution sink.',
      method: 'GET',
      url: `${baseUrl}/ping?host=${encodeURIComponent(cmdPayload)}`,
      proof: { type: 'body-includes', snippet: 'INJECTED-ECHO-PROOF' }
    },
    {
      id: 'demo-traversal',
      bug: 'traversal',
      title: 'Path traversal / local file read',
      severity: 'high',
      description: 'File parameter allows reading outside the web root.',
      method: 'GET',
      url: `${baseUrl}/files?file=${encodeURIComponent(traversalPayload)}`,
      proof: { type: 'body-includes', snippet: 'root:x:0:0' }
    },
    {
      id: 'demo-redirect',
      bug: 'redirect',
      title: 'Open redirect',
      severity: 'medium',
      description: 'next parameter redirects to an arbitrary external origin.',
      method: 'GET',
      url: `${baseUrl}/redirect?next=${encodeURIComponent(redirectTarget)}`,
      proof: { type: 'header-value-includes', name: 'location', valueIncludes: 'evil.example' }
    },
    {
      id: 'demo-csp',
      bug: 'csp',
      title: 'Missing Content-Security-Policy',
      severity: 'low',
      description: 'Responses omit a Content-Security-Policy header.',
      method: 'GET',
      url: `${baseUrl}/`,
      proof: { type: 'header-missing', name: 'content-security-policy' }
    },
    {
      id: 'demo-xcto',
      bug: 'xcto',
      title: 'Missing X-Content-Type-Options',
      severity: 'low',
      description: 'Responses omit the X-Content-Type-Options: nosniff header.',
      method: 'GET',
      url: `${baseUrl}/`,
      proof: { type: 'header-missing', name: 'x-content-type-options' }
    },
    {
      id: 'demo-clickjack',
      bug: 'clickjack',
      title: 'Missing clickjacking protection',
      severity: 'medium',
      description: 'Responses omit both X-Frame-Options and frame-ancestors CSP.',
      method: 'GET',
      url: `${baseUrl}/`,
      proof: { type: 'header-missing', name: 'x-frame-options' }
    },
    {
      id: 'demo-cors',
      bug: 'cors',
      title: 'Permissive CORS with credentials',
      severity: 'medium',
      description: 'Arbitrary Origin is reflected with credentials allowed.',
      method: 'GET',
      url: `${baseUrl}/api/profile`,
      headers: { origin: 'https://evil.example' },
      proof: {
        type: 'header-value-includes',
        name: 'access-control-allow-origin',
        valueIncludes: 'evil.example'
      }
    },
    {
      id: 'demo-cookie-httponly',
      bug: 'cookie-httponly',
      title: 'Session cookie missing HttpOnly',
      severity: 'medium',
      description: 'Session cookie is set without the HttpOnly flag.',
      method: 'GET',
      url: `${baseUrl}/login`,
      proof: { type: 'cookie-flags-missing', flags: ['HttpOnly'] }
    },
    {
      id: 'demo-cookie-samesite',
      bug: 'cookie-samesite',
      title: 'Session cookie missing SameSite',
      severity: 'low',
      description: 'Session cookie is set without the SameSite attribute.',
      method: 'GET',
      url: `${baseUrl}/login`,
      proof: { type: 'cookie-flags-missing', flags: ['SameSite'] }
    },
    {
      id: 'demo-env',
      bug: 'env',
      title: 'Exposed .env secret file',
      severity: 'high',
      description: 'The .env configuration file is publicly readable.',
      method: 'GET',
      url: `${baseUrl}/.env`,
      proof: { type: 'body-includes', snippet: 'DEMO_API_KEY' }
    },
    {
      id: 'demo-listing',
      bug: 'listing',
      title: 'Exposed server-status directory listing',
      severity: 'medium',
      description: '/server-status exposes a directory listing.',
      method: 'GET',
      url: `${baseUrl}/server-status`,
      proof: { type: 'body-includes', snippet: 'Directory listing' }
    },
    {
      id: 'demo-trace',
      bug: 'trace',
      title: 'TRACE method enabled',
      severity: 'medium',
      description: 'The server answers TRACE requests by echoing them.',
      method: 'TRACE',
      url: `${baseUrl}/`,
      proof: { type: 'body-includes', snippet: 'TRACE-EVIL-OK' }
    },
    {
      id: 'demo-jwt',
      bug: 'jwt',
      title: 'JWT alg:none accepted',
      severity: 'critical',
      description: 'A JWT with alg:none and an empty signature is accepted.',
      method: 'GET',
      url: `${baseUrl}/api/auth?token=${encodeURIComponent(jwtToken)}`,
      proof: { type: 'body-includes', snippet: '"alg":"none"' }
    },
    {
      id: 'demo-idor',
      bug: 'idor',
      title: 'Admin endpoint missing authentication (IDOR)',
      severity: 'high',
      description: 'The /api/admin endpoint returns admin data without auth.',
      method: 'GET',
      url: `${baseUrl}/api/admin`,
      proof: { type: 'body-includes', snippet: '"admin":true' }
    }
  ];
}

async function performExchange(check, transport) {
  const request = {
    method: check.method,
    url: check.url,
    headers: {
      'user-agent': 'Revenant-Demo/4.2',
      ...(check.headers || {})
    }
  };
  try {
    const response = await transport(check.url, {
      method: check.method,
      headers: request.headers,
      timeoutMs: 5000,
      maxBytes: 256 * 1024,
      maxRedirects: 0
    });
    return {
      request,
      response: {
        status: response.status,
        headers: response.headers || {},
        body: typeof response.body === 'string' ? response.body : ''
      }
    };
  } catch {
    return { request, response: { status: 0, headers: {}, body: '' } };
  }
}

/**
 * Run the 16 checks against a lab base URL using two fresh raw requests each.
 * Returns findings (only verified ones become facts), verifications, and
 * summary counts. If `secondResponseOverride` is supplied (used by tests to
 * simulate a flaky second run), it is applied to the second raw exchange.
 */
export async function runDemoChecks(
  baseUrl,
  { transport = rawRequest, secondResponseOverride = null } = {}
) {
  const checks = demoChecks(baseUrl);
  const startedAt = Date.now();

  async function runOne(check) {
    const first = await performExchange(check, transport);
    let second = await performExchange(check, transport);
    if (typeof secondResponseOverride === 'function') {
      second = await secondResponseOverride(second, check);
    }
    const verification = computeStrictVerification({
      first,
      second,
      proof: check.proof
    });
    const finding = {
      id: check.id,
      bug: check.bug,
      title: check.title,
      severity: check.severity,
      description: check.description,
      evidence: redactText(
        verification.proof?.matched_snippet ||
          verification.evidence?.join(' ') ||
          check.title
      ),
      method: check.method,
      url: check.url,
      status: first.response.status,
      endpoint: check.url,
      synthetic: false,
      verified: verification.reproduced === true,
      verification
    };
    return { check, finding, verification };
  }

  const results = [];
  for (let index = 0; index < checks.length; index += 4) {
    const batch = checks.slice(index, index + 4);
    const settled = await Promise.all(batch.map((check) => runOne(check)));
    results.push(...settled);
  }

  const findings = results.map((entry) => entry.finding);
  const verifications = results.map((entry, index) => ({
    ...entry.verification,
    id: `verify-${entry.finding.id}`,
    findingId: entry.finding.id,
    ...(entry.finding.verification?.reason
      ? { reason: entry.finding.verification.reason }
      : {})
  }));
  const verifiedFacts = findings.filter((finding) => findingStrictlyVerified(finding));

  return {
    findings,
    verifications,
    verifiedFacts,
    summary: {
      findings: findings.length,
      verified: verifiedFacts.length,
      reproduced: verifications.filter((v) => v.reproduced === true).length
    },
    elapsedMs: Date.now() - startedAt
  };
}
