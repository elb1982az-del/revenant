/**
 * Deterministic web-checks suite.
 *
 * Runs a bounded set of low-risk checks against the target URL using the same
 * HTTP transport + cookie-jar plumbing as the AI engine, and returns candidate
 * findings shaped like engine findings:
 *   { title, severity, description, evidence,
 *     request: { method, url, headers, body? }, proof: { type, ... } }
 *
 * Every candidate carries a serializable `proof` descriptor that can be verified
 * through the strict two-run verification path (two identical requests, proof
 * matched against both raw responses). Checks are tolerant to 404s, timeouts,
 * and network errors: they never throw, they simply stop producing candidates.
 *
 * JWT checks are offline: JWT-shaped strings in the main HTML response body and
 * in Set-Cookie values are decoded without verification. `alg: none`, missing
 * or expired `exp`, and HMAC signatures computed with a small built-in list of
 * weak secrets are flagged. The proof value never contains the full token: only
 * the encoded header segment (or the literal "alg":"none" substring) is used, so
 * proof checks still match both raw responses without leaking credentials.
 */

import { createHash, createHmac } from 'node:crypto';
import { rawRequest as defaultRawRequest } from './http.js';
import { getSetCookieValues } from './cookie-jar.js';

export const WEB_CHECKS_MAX_REQUESTS = 40;
export const WEB_CHECKS_MAX_CHECKS = 12;

const DEFAULT_TIMEOUT_MS = 2000;
const DEFAULT_REDIRECT_CAP = 5;
// Shared response bodies are cached in this many dict entries (1 MB budget) by
// the engine's HTTP wrapper, so the per-request byte cap only bounds the wire
// read; 1 MB covers typical HTML pages for header/cookie/JWT checks.
const DEFAULT_MAX_BYTES = 1024 * 1024;
const MAX_BODY_FOR_JWT = 512 * 1024;

const EVIL_ORIGIN = 'https://evil.example';
const REDIRECT_PARAMS = ['next', 'redirect', 'url', 'return'];

const JWT_SHAPE = /\beyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*\b/g;

export const WEAK_HMAC_SECRETS = Object.freeze([
  'secret',
  'password',
  '123456',
  'changeme',
  'jwtsecret',
  'supersecret',
  'your-256-bit-secret',
  'test',
  'admin',
  'letmein',
  'qwerty',
  'default'
]);

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function headerValue(headers, name) {
  if (!isPlainObject(headers)) return '';
  const wanted = String(name).toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (String(key).toLowerCase() !== wanted) continue;
    if (Array.isArray(value)) return value.map(String).join(', ');
    if (value === undefined || value === null) return '';
    return String(value);
  }
  return '';
}

function headerValues(headers, name) {
  if (!isPlainObject(headers)) return [];
  const wanted = String(name).toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (String(key).toLowerCase() !== wanted) continue;
    if (Array.isArray(value)) return value.map(String);
    if (value === undefined || value === null) return [];
    return [String(value)];
  }
  return [];
}

function isRedirectStatus(status) {
  return status === 301 || status === 302 || status === 303 || status === 307 || status === 308;
}

function normalizeRequestUrl(url, origin) {
  try {
    const parsed = new URL(String(url));
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    if (origin && parsed.origin !== origin) return null;
    return parsed.href;
  } catch {
    return null;
  }
}

function withRedirectParam(baseUrl, param, value) {
  try {
    const url = new URL(baseUrl);
    url.searchParams.set(param, value);
    return url.href;
  } catch {
    return null;
  }
}

function base64urlDecode(segment) {
  const normalized = String(segment).replace(/-/g, '+').replace(/_/g, '/');
  const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
  return Buffer.from(normalized + pad, 'base64').toString('utf8');
}

function safeJsonDecode(segment) {
  try {
    const decoded = JSON.parse(base64urlDecode(segment));
    return isPlainObject(decoded) ? decoded : null;
  } catch {
    return null;
  }
}

function hmacMatches(headerSegment, payloadSegment, signatureSegment, secret) {
  let expected;
  try {
    expected = createHmac('sha256', secret)
      .update(`${headerSegment}.${payloadSegment}`)
      .digest('base64url');
  } catch {
    return false;
  }
  const provided = String(signatureSegment || '').replace(/=+$/, '');
  if (provided.length !== expected.length) return false;
  let diff = 0;
  for (let index = 0; index < expected.length; index += 1) {
    diff |= expected.charCodeAt(index) ^ provided.charCodeAt(index);
  }
  return diff === 0;
}

function evaluateJwt(token, { nowMs = Date.now() } = {}) {
  const parts = String(token).split('.');
  if (parts.length !== 3) return [];
  const [headerSegment, payloadSegment, signatureSegment] = parts;
  const header = safeJsonDecode(headerSegment);
  const payload = safeJsonDecode(payloadSegment);
  if (!header) return [];
  const issues = [];
  const alg = typeof header.alg === 'string' ? header.alg : '';
  const isNone = alg.toLowerCase() === 'none';
  if (isNone) {
    issues.push({
      kind: 'alg-none',
      severity: 'high',
      title: 'JWT uses "alg": "none"',
      description:
        'A JWT-shaped token with "alg": "none" was found. Tokens that accept the "none" algorithm can be forged without a valid signature.',
      proofValue: headerSegment,
      proofType: 'body-includes'
    });
  }
  if (payload) {
    if (payload.exp === undefined || payload.exp === null) {
      issues.push({
        kind: 'missing-exp',
        severity: 'low',
        title: 'JWT has no expiration (missing exp)',
        description:
          'A JWT-shaped token without an exp claim was found; such tokens never expire server-side.',
        proofValue: headerSegment,
        proofType: 'body-includes'
      });
    } else if (typeof payload.exp === 'number' && payload.exp * 1000 < nowMs) {
      issues.push({
        kind: 'expired',
        severity: 'low',
        title: 'Expired JWT exposed',
        description:
          'A JWT-shaped token whose exp claim is in the past was found in the response.',
        proofValue: headerSegment,
        proofType: 'body-includes'
      });
    }
  }
  if (!isNone && alg.toUpperCase() === 'HS256' && signatureSegment) {
    for (const secret of WEAK_HMAC_SECRETS) {
      if (hmacMatches(headerSegment, payloadSegment, signatureSegment, secret)) {
        issues.push({
          kind: 'weak-secret',
          severity: 'high',
          title: 'JWT signed with a weak HMAC secret',
          description:
            'A JWT-shaped token was found whose HS256 signature matches a common weak secret from a small built-in list (offline HMAC-SHA256 check). Tokens signed with guessable secrets can be forged.',
          proofValue: headerSegment,
          proofType: 'body-includes'
        });
        break;
      }
    }
  }
  return issues;
}

function collectJwtTokens(response) {
  const tokens = [];
  const body = typeof response?.body === 'string' ? response.body.slice(0, MAX_BODY_FOR_JWT) : '';
  let match;
  const re = new RegExp(JWT_SHAPE.source, 'g');
  while ((match = re.exec(body)) !== null) {
    if (tokens.length >= 10) break;
    if (!tokens.includes(match[0])) tokens.push(match[0]);
  }
  for (const line of getSetCookieValues(response?.headers || {})) {
    const pair = String(line).split(';')[0] || '';
    const eq = pair.indexOf('=');
    if (eq <= 0) continue;
    const value = pair.slice(eq + 1).trim();
    if (!value.includes('.')) continue;
    const token = value.match(JWT_SHAPE)?.[0];
    if (token && !tokens.includes(token)) tokens.push(token);
  }
  return tokens;
}

function cookieNameFromLine(line) {
  const pair = String(line ?? '').split(';')[0] ?? '';
  const eq = pair.indexOf('=');
  return eq > 0 ? pair.slice(0, eq).trim() : '';
}

/**
 * Run the deterministic web-checks suite.
 *
 * @param {object} options
 * @param {string} options.targetUrl
 * @param {string} [options.targetOrigin]
 * @param {object} [options.cookieJar]
 * @param {Function} [options.httpRequest]
 * @param {Function} [options.now]
 * @param {number} [options.timeoutMs]
 * @param {number} [options.maxBytes]
 * @param {number} [options.maxRedirects]
 * @param {boolean} [options.insecureTls]
 * @param {number} [options.maxRequests]
 * @param {number} [options.maxChecks]
 * @returns {Promise<Array<object>>} candidate findings
 */
export async function runWebChecks({
  targetUrl,
  targetOrigin,
  cookieJar = null,
  httpRequest,
  now = Date.now,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxBytes = DEFAULT_MAX_BYTES,
  maxRedirects = DEFAULT_REDIRECT_CAP,
  insecureTls = false,
  maxRequests = WEB_CHECKS_MAX_REQUESTS,
  maxChecks = WEB_CHECKS_MAX_CHECKS
} = {}) {
  const candidates = [];
  let origin;
  try {
    const parsed = new URL(String(targetOrigin || targetUrl));
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return candidates;
    origin = parsed.origin;
  } catch {
    return candidates;
  }
  const mainUrl = normalizeRequestUrl(targetUrl, origin) ?? `${origin}/`;
  const requestImpl = typeof httpRequest === 'function' ? httpRequest : defaultRawRequest;
  const requestCap = Number.isFinite(maxRequests)
    ? Math.max(0, Math.floor(maxRequests))
    : WEB_CHECKS_MAX_REQUESTS;
  const checkCap = Number.isFinite(maxChecks)
    ? Math.max(0, Math.floor(maxChecks))
    : WEB_CHECKS_MAX_CHECKS;
  const effectiveTimeout =
    Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : DEFAULT_TIMEOUT_MS;
  const effectiveMaxBytes =
    Number.isFinite(maxBytes) && maxBytes > 0 ? Math.floor(maxBytes) : DEFAULT_MAX_BYTES;
  const effectiveRedirects = Number.isFinite(maxRedirects) && maxRedirects >= 0
    ? Math.floor(maxRedirects)
    : DEFAULT_REDIRECT_CAP;
  const deadlineMs = Date.now() + 30000;
  let requestsUsed = 0;
  let checksUsed = 0;

  function pickNow() {
    try {
      const value = typeof now === 'function' ? now() : Date.now();
      if (typeof value === 'number' && Number.isFinite(value)) return value;
      if (value instanceof Date) return value.getTime();
      if (typeof value === 'string') {
        const parsed = Date.parse(value);
        return Number.isNaN(parsed) ? Date.now() : parsed;
      }
    } catch {
      // fall through
    }
    return Date.now();
  }

  function canRequest() {
    return requestsUsed < requestCap && Date.now() < deadlineMs;
  }

  function canCheck() {
    if (checksUsed >= checkCap) return false;
    checksUsed += 1;
    return true;
  }

  async function send(url, { method = 'GET', headers = {} } = {}) {
    if (!canRequest()) return null;
    const resolved = normalizeRequestUrl(url, origin);
    if (!resolved) return null;
    const baseHeaders = {};
    for (const [key, value] of Object.entries(headers || {})) {
      if (value === undefined || value === null) continue;
      baseHeaders[String(key).toLowerCase()] = value;
    }
    let finalHeaders = baseHeaders;
    if (cookieJar && typeof cookieJar.applyToHeaders === 'function') {
      try {
        finalHeaders = cookieJar.applyToHeaders(resolved, baseHeaders);
      } catch {
        finalHeaders = baseHeaders;
      }
    }
    requestsUsed += 1;
    let response;
    try {
      // Never auto-follow redirects in web-checks: 3xx responses (e.g. open
      // redirect Location headers) must stay inspectable and must not reach
      // third-party hosts. effectiveRedirects is still capped as a contract.
      response = await requestImpl(resolved, {
        method,
        headers: finalHeaders,
        timeoutMs: effectiveTimeout,
        maxBytes: effectiveMaxBytes,
        insecureTls: insecureTls === true,
        maxRedirects: 0
      });
    } catch {
      return null;
    }
    if (!isPlainObject(response)) return null;
    if (cookieJar && typeof cookieJar.storeFromResponse === 'function') {
      try {
        const storeUrl = (() => {
          try {
            return response.url ? new URL(response.url).href : resolved;
          } catch {
            return resolved;
          }
        })();
        cookieJar.storeFromResponse(storeUrl, response.headers || {});
      } catch {
        // ignore cookie parse errors during checks
      }
    }
    const status = Number.isInteger(response.status) ? response.status : 0;
    if (status <= 0) return null;
    return {
      status,
      headers: isPlainObject(response.headers) ? response.headers : {},
      body:
        typeof response.body === 'string'
          ? response.body
          : response.body === undefined || response.body === null
            ? ''
            : String(response.body),
      url: typeof response.url === 'string' && response.url ? response.url : resolved,
      request: { method, url: resolved, headers: finalHeaders }
    };
  }

  function pushCandidate(candidate) {
    candidates.push(candidate);
    return candidate;
  }

  const isHttps = new URL(mainUrl).protocol === 'https:';

  // 1. Baseline GET on the main target URL (used by header, cookie, and JWT checks).
  let mainResponse = null;
  if (canRequest()) {
    mainResponse = await send(mainUrl, { method: 'GET' });
  }

  // --- Check 1: missing security headers on the main HTML response.
  if (isPlainObject(mainResponse) && canCheck()) {
    const contentType = headerValue(mainResponse.headers, 'content-type');
    const looksHtml =
      /text\/html|application\/xhtml\+xml/i.test(contentType) ||
      /<!doctype\s+html|<html[\s>]|<body[\s>]/i.test(mainResponse.body.slice(0, 4096));
    if (looksHtml && canCheck()) {
      // The four header findings are produced by one check invocation of the
      // check cap: each finding is ordered, and checkCap caps how many header
      // findings may be emitted (capped at checkCap - checksUsed).
      for (const spec of [
        [
          'Missing Content-Security-Policy header',
          'content-security-policy',
          'medium',
          'The main HTML response does not set a Content-Security-Policy header, weakening defense-in-depth against script injection.'
        ],
        [
          'Missing X-Content-Type-Options header',
          'x-content-type-options',
          'medium',
          'The main HTML response does not set X-Content-Type-Options: nosniff, allowing MIME-type sniffing in older browsers.'
        ]
      ]) {
        if (candidates.length >= checkCap) break;
        const [title, name, severity, description] = spec;
        if (headerValue(mainResponse.headers, name).trim() === '') {
          pushCandidate({
            title,
            severity,
            description,
            evidence: `HTTP ${mainResponse.status} ${mainUrl}: ${name} header is missing.`,
            request: {
              method: 'GET',
              url: mainUrl,
              headers: mainResponse.request.headers
            },
            proof: { type: 'header-missing', name }
          });
        }
      }
      if (candidates.length < checkCap) {
        const xFrame = headerValue(mainResponse.headers, 'x-frame-options').trim();
        const csp = headerValue(mainResponse.headers, 'content-security-policy').toLowerCase();
        const hasFrameAncestors = csp.includes('frame-ancestors');
        if (xFrame === '' && !hasFrameAncestors) {
          pushCandidate({
            title: 'Missing clickjacking protection (X-Frame-Options / CSP frame-ancestors)',
            severity: 'medium',
            description:
              'The main HTML response sets neither X-Frame-Options nor CSP frame-ancestors, so the page may be framed by third-party sites.',
            evidence: `HTTP ${mainResponse.status} ${mainUrl}: X-Frame-Options and CSP frame-ancestors are both missing.`,
            request: {
              method: 'GET',
              url: mainUrl,
              headers: mainResponse.request.headers
            },
            // Both X-Frame-Options and CSP frame-ancestors are absent; the proof
            // uses a body-regex so verification asserts neither header appeared.
            proof: {
              type: 'body-regex',
              source: '(?is)^(?=.*(?:<!doctype\\s+html|<html[\\s>]))(?!.*frame-ancestors)(?!.*x-frame-options)'
            }
          });
        }
      }
      if (isHttps && candidates.length < checkCap) {
        if (headerValue(mainResponse.headers, 'strict-transport-security').trim() === '') {
          pushCandidate({
            title: 'Missing Strict-Transport-Security header',
            severity: 'low',
            description:
              'The HTTPS response does not set Strict-Transport-Security, so browsers may be downgraded to plaintext on future visits.',
            evidence: `HTTP ${mainResponse.status} ${mainUrl}: strict-transport-security header is missing.`,
            request: {
              method: 'GET',
              url: mainUrl,
              headers: mainResponse.request.headers
            },
            proof: { type: 'header-missing', name: 'strict-transport-security' }
          });
        }
      }
    }
  }

  // --- Check 2: cookie flags on Set-Cookie headers of the main response.
  if (isPlainObject(mainResponse) && canCheck()) {
    const setCookies = getSetCookieValues(mainResponse.headers);
    const missingByCookie = new Map();
    for (const line of setCookies) {
      const name = cookieNameFromLine(line);
      if (!name) continue;
      const flags = [];
      const flagRe = (flag) => new RegExp(`;\\s*${flag}(?:\\s*=|\\s*;|\\s*$)`, 'i');
      if (!flagRe('HttpOnly').test(line)) flags.push('HttpOnly');
      if (!flagRe('SameSite').test(line)) flags.push('SameSite');
      if (isHttps && !flagRe('Secure').test(line)) flags.push('Secure');
      if (flags.length > 0) {
        const existing = missingByCookie.get(name) ?? [];
        for (const flag of flags) {
          if (!existing.includes(flag)) existing.push(flag);
        }
        missingByCookie.set(name, existing);
      }
    }
    for (const [name, flags] of missingByCookie) {
      pushCandidate({
        title: `Cookie "${name}" is missing security flags`,
        severity: 'medium',
        description:
          `Cookie "${name}" is set without: ${flags.join(', ')}. Missing HttpOnly exposes it to script access; missing SameSite permits cross-site sending; missing Secure on HTTPS allows plaintext leakage.`,
        evidence: `HTTP ${mainResponse.status} ${mainUrl}: Set-Cookie "${name}" is missing ${flags.join(', ')}.`,
        request: {
          method: 'GET',
          url: mainUrl,
          headers: mainResponse.request.headers
        },
        proof: {
          type: 'cookie-flags-missing',
          name,
          flags
        }
      });
    }
  }

  // --- Check 3: permissive CORS with credentials.
  if (canCheck()) {
    const corsHeaders = { Origin: EVIL_ORIGIN };
    const response = await send(mainUrl, { method: 'GET', headers: corsHeaders });
    if (response) {
      const acao = headerValue(response.headers, 'access-control-allow-origin').trim();
      const acac = headerValue(response.headers, 'access-control-allow-credentials').trim().toLowerCase();
      const reflects = acao === '*' || acao === EVIL_ORIGIN;
      if (reflects && acac === 'true') {
        const originValue = acao === '*' ? EVIL_ORIGIN : acao;
        pushCandidate({
          title: 'Permissive CORS allows credentialed cross-origin access',
          severity: 'high',
          description:
            `The server reflects the Origin "${EVIL_ORIGIN}" (or "*") in Access-Control-Allow-Origin together with Access-Control-Allow-Credentials: true, allowing malicious sites to read authenticated responses.`,
          evidence: `HTTP ${response.status} GET ${mainUrl} with Origin: ${EVIL_ORIGIN} returned Access-Control-Allow-Origin: ${acao} and Access-Control-Allow-Credentials: true.`,
          request: {
            method: 'GET',
            url: mainUrl,
            headers: response.request.headers
          },
          proof: {
            type: 'header-value-includes',
            name: 'access-control-allow-origin',
            valueIncludes: originValue,
            caseInsensitive: true
          }
        });
      }
    }
  }

  // --- Check 4: open redirect via common redirect parameters. Each probe is
  // one request and counts as its own check against maxChecks.
  if (canCheck()) {
    for (const param of REDIRECT_PARAMS) {
      if (checksUsed >= checkCap) break;
      canCheck();
      if (!canRequest()) break;
      const probeUrl = withRedirectParam(mainUrl, param, EVIL_ORIGIN);
      if (!probeUrl) continue;
      const response = await send(probeUrl, { method: 'GET' });
      if (!response) continue;
      if (!isRedirectStatus(response.status)) continue;
      const location = headerValue(response.headers, 'location').trim();
      if (location === '') continue;
      let resolvedLocation = location;
      try {
        resolvedLocation = new URL(location, probeUrl).href;
      } catch {
        resolvedLocation = location;
      }
      if (resolvedLocation.toLowerCase().includes('evil.example')) {
        pushCandidate({
          title: `Open redirect via "${param}" parameter`,
          severity: 'medium',
          description:
            `The "${param}" query parameter is reflected into a redirect Location pointing at an external host (${EVIL_ORIGIN}), enabling phishing redirects.`,
          evidence: `HTTP ${response.status} GET ${probeUrl} returned Location: ${location}.`,
          request: {
            method: 'GET',
            url: probeUrl,
            headers: response.request.headers
          },
          proof: {
            type: 'header-value-includes',
            name: 'location',
            valueIncludes: 'evil.example',
            caseInsensitive: true
          }
        });
        break;
      }
    }
  }

  // --- Check 5: HTTP method audit (OPTIONS Allow/Public, TRACE).
  if (canCheck()) {
    const optionsResponse = await send(mainUrl, { method: 'OPTIONS' });
    if (optionsResponse) {
      const allow = `${headerValue(optionsResponse.headers, 'allow')} ${headerValue(optionsResponse.headers, 'public')}`;
      const methods = allow
        .split(/[,\s]+/)
        .map((item) => item.trim().toUpperCase())
        .filter(Boolean);
      const dangerous = ['TRACE', 'PUT', 'DELETE'].filter((method) => methods.includes(method));
      if (dangerous.length > 0) {
        const marker = dangerous[0];
        pushCandidate({
          title: `HTTP methods advertised by OPTIONS include ${dangerous.join(', ')}`,
          severity: dangerous.includes('TRACE') ? 'medium' : 'low',
          description:
            `OPTIONS ${mainUrl} advertises ${dangerous.join(', ')} in Allow/Public headers. Unexpected state-changing or debugging methods widen the attack surface.`,
          evidence: `HTTP ${optionsResponse.status} OPTIONS ${mainUrl} advertises: ${dangerous.join(', ')}.`,
          request: {
            method: 'OPTIONS',
            url: mainUrl,
            headers: optionsResponse.request.headers
          },
          proof: {
            type: 'header-value-includes',
            name: headerValue(optionsResponse.headers, 'allow').toUpperCase().includes(marker)
              ? 'allow'
              : 'public',
            valueIncludes: marker,
            caseInsensitive: true
          }
        });
      }
      if (dangerous.includes('TRACE') && canCheck() && canRequest()) {
        const traceResponse = await send(mainUrl, { method: 'TRACE' });
        if (traceResponse && traceResponse.status === 200) {
          pushCandidate({
            title: 'HTTP TRACE method enabled',
            severity: 'medium',
            description:
              'A direct TRACE request to the target returned HTTP 200. TRACE can enable cross-site tracing (XST) and leak cookies or headers.',
            evidence: `HTTP ${traceResponse.status} TRACE ${mainUrl}: TRACE method is enabled.`,
            request: {
              method: 'TRACE',
              url: mainUrl,
              headers: traceResponse.request.headers
            },
            proof: {
              type: 'status',
              status: 200
            }
          });
        }
      }
    }
  }

  // --- Check 6: offline JWT checks on the main HTML response and cookies.
  if (isPlainObject(mainResponse) && canCheck()) {
    const tokens = collectJwtTokens(mainResponse);
    const seenIssues = new Set();
    for (const token of tokens) {
      if (candidates.length >= 16) break;
      const issues = evaluateJwt(token, { nowMs: pickNow() });
      for (const issue of issues) {
        const key = `${issue.kind}:${issue.proofValue}`;
        if (seenIssues.has(key)) continue;
        seenIssues.add(key);
        // Proof value is only the encoded header segment (or its decoded
        // "alg":"none" JSON fragment), never the full token. It appears in the
        // raw response body (or Set-Cookie header) in both verification runs.
        const proof = { type: issue.proofType, snippet: issue.proofValue };
        pushCandidate({
          title: issue.title,
          severity: issue.severity,
          description: issue.description,
          evidence: `HTTP ${mainResponse.status} ${mainUrl}: ${issue.kind} detected in a JWT-shaped token (header segment only, token value redacted).`,
          request: {
            method: 'GET',
            url: mainUrl,
            headers: mainResponse.request.headers
          },
          proof
        });
      }
    }
  }

  return candidates;
}

export default runWebChecks;
