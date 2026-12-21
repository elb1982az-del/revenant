import { createHash } from 'node:crypto';
import { createDummyAgent } from '../agents.js';
import { scanRequest as defaultScanRequest } from './http.js';
import {
  createDiscoveryAgent,
  normalizeHeaders,
  headerValue,
  extractCookieFlags
} from './scanner.js';
import { computeStrictVerification } from './strict-evidence.js';
import {
  isDuplicateFinding,
  isPlainObject,
  normalizeAiFinding
} from './ai-merge.js';
import { createNetworkReconAgent, createNetworkReportAgent } from '../net/recon.js';

const DEFAULT_TIMEOUT_MS = 5000;
const DEFAULT_MAX_BYTES = 1024 * 1024;
const DEFAULT_REPORT_MAX_REQUESTS = 120;

const XSS_MARKER = 'rvn9271"><svg/onload=1>';
const SQLI_PAYLOADS = ["'", '"'];
const BENIGN_VALUE = 'rvn-baseline';
const REDIRECT_TARGET = 'https://example.invalid/rvn-redirect';
const REDIRECT_HOST = 'example.invalid';
const REDIRECT_PARAMS = new Set([
  'next',
  'url',
  'redirect',
  'return',
  'returnurl',
  'dest',
  'target'
]);
const SENSITIVE_PATHS = ['/.env', '/.git/HEAD', '/config.json', '/backup.zip'];

const SQL_ERROR_SIGNATURES = [
  {
    name: 'mysql',
    pattern:
      /You have an error in your SQL syntax|check the manual that corresponds to your (?:MySQL|MariaDB) server version|Warning:\s*mysql|mysqli?_|SQLSTATE\[42000\]/i
  },
  {
    name: 'postgresql',
    pattern:
      /PostgreSQL.*ERROR|PSQLException|syntax error at or near|unterminated quoted string at or near|pg_query|ERROR:\s+syntax error/i
  },
  {
    name: 'sqlite',
    pattern:
      /SQLite|sqlite3|SQLITE_ERROR|unrecognized token:|near\s+"[^"]*":\s*syntax error/i
  },
  {
    name: 'mssql',
    pattern:
      /Microsoft OLE DB Provider for SQL Server|Unclosed quotation mark after the character string|System\.Data\.SqlClient|SqlClient|Incorrect syntax near/i
  },
  {
    name: 'oracle',
    pattern: /ORA-\d{5}|Oracle error|quoted string not properly terminated/i
  },
  {
    name: 'generic-sql',
    pattern: /SQL\s+(?:syntax\s+)?error|database\s+error|sqlite3?\.OperationalError/i
  }
];

function shortHash(value) {
  return createHash('sha256').update(String(value)).digest('hex').slice(0, 12);
}

function shortText(value, max = 200) {
  const text = String(value ?? '')
    .replace(/\s+/g, ' ')
    .trim();
  if (text.length <= max) {
    return text;
  }
  return `${text.slice(0, max - 3)}...`;
}

function normalizeResponse(response) {
  const status = Number.isInteger(response?.status) ? response.status : 0;
  const headers = normalizeHeaders(response?.headers);
  const body =
    typeof response?.body === 'string'
      ? response.body
      : response?.body === undefined || response?.body === null
        ? ''
        : String(response.body);
  return { status, headers, body };
}

function sanitizeError(error) {
  const message = error instanceof Error ? error.message : String(error);
  return shortText(message, 200);
}

function isHtmlOrJs(headers, body) {
  const contentType = headerValue(headers, 'content-type');
  if (
    /text\/html|application\/xhtml\+xml|(?:application|text)\/(?:x-)?(?:java|ecma)script/i.test(
      contentType
    )
  ) {
    return true;
  }
  if (contentType.trim() === '') {
    return /<!doctype\s+html|<html[\s>]|<head[\s>]|<body[\s>]|<div[\s>]|<form[\s>]|<script[\s>]/i.test(
      body
    );
  }
  return false;
}

function detectSqlError(body) {
  const text = typeof body === 'string' ? body : '';
  for (const signature of SQL_ERROR_SIGNATURES) {
    const match = signature.pattern.exec(text);
    if (match) {
      return {
        name: signature.name,
        text: shortText(match[0], 160)
      };
    }
  }
  return null;
}

function findReflectedSnippet(body, marker) {
  const index = body.indexOf(marker);
  if (index < 0) {
    return '';
  }
  const start = Math.max(0, index - 60);
  const end = Math.min(body.length, index + marker.length + 60);
  return shortText(body.slice(start, end), 200);
}

function detectOpenRedirect({ status, headers, body }) {
  const location = headerValue(headers, 'location');
  if (status >= 300 && status < 400 && location !== '') {
    try {
      const resolved = new URL(location, 'https://placeholder.invalid');
      if (
        resolved.hostname === REDIRECT_HOST &&
        resolved.pathname.includes('rvn-redirect')
      ) {
        return {
          kind: 'location',
          snippet: `HTTP ${status} Location: ${shortText(location, 160)}`
        };
      }
    } catch {
      if (location.includes(`${REDIRECT_HOST}/rvn-redirect`)) {
        return {
          kind: 'location',
          snippet: `HTTP ${status} Location: ${shortText(location, 160)}`
        };
      }
    }
  }

  const refresh = headerValue(headers, 'refresh');
  if (refresh.includes(`${REDIRECT_HOST}/rvn-redirect`)) {
    return {
      kind: 'refresh-header',
      snippet: `HTTP ${status} Refresh: ${shortText(refresh, 160)}`
    };
  }

  for (const tag of body.match(/<meta\b[^>]*>/gi) ?? []) {
    if (
      /http-equiv\s*=\s*["']?refresh/i.test(tag) &&
      tag.includes(`${REDIRECT_HOST}/rvn-redirect`)
    ) {
      return {
        kind: 'meta-refresh',
        snippet: shortText(tag, 200)
      };
    }
  }

  const locationAssignment = new RegExp(
    `(?:window\\.|document\\.)?location(?:\\.href)?\\s*=\\s*["'][^"']*${REDIRECT_HOST.replace(
      '.',
      '\\.'
    )}\\/rvn-redirect`,
    'i'
  ).exec(body);
  if (locationAssignment) {
    return {
      kind: 'js-location',
      snippet: shortText(locationAssignment[0], 200)
    };
  }

  return null;
}

function detectSensitiveFile(pathname, response) {
  const { status, headers, body } = response;
  if (status !== 200) {
    return null;
  }
  const contentType = headerValue(headers, 'content-type');

  if (pathname === '/.env') {
    const looksHtml = /^\s*<(?:!doctype|html|head|body)/i.test(body);
    const hasAssignment = /^[ \t]*(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*\S+/m.test(
      body
    );
    if (!looksHtml && hasAssignment) {
      return {
        signature: 'exposed-env:key-value-lines',
        title: 'Exposed .env file',
        severity: 'high',
        description:
          'The environment configuration file /.env is publicly accessible and contains KEY=VALUE assignment lines.'
      };
    }
    return null;
  }

  if (pathname === '/.git/HEAD') {
    if (/^ref:\s+\S+/m.test(body) || /\bref:\s*refs\//i.test(body)) {
      return {
        signature: 'exposed-git-head:ref-line',
        title: 'Exposed Git HEAD file',
        severity: 'high',
        description:
          'The Git metadata file /.git/HEAD is publicly accessible and contains a ref pointer.'
      };
    }
    return null;
  }

  if (pathname === '/backup.zip') {
    if (body.startsWith('PK\u0003\u0004') || body.includes('PK\u0003\u0004')) {
      return {
        signature: 'exposed-backup:zip-magic',
        title: 'Exposed backup archive',
        severity: 'high',
        description:
          'The backup archive /backup.zip is publicly accessible and starts with a ZIP file signature.'
      };
    }
    return null;
  }

  if (pathname === '/config.json') {
    let parsed;
    try {
      parsed = JSON.parse(body.trim());
    } catch {
      return null;
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return null;
    }
    const sensitiveKey =
      /(?:password|passwd|secret|api[_-]?key|token|private[_-]?key|credential)/i;
    const stack = [parsed];
    let found = false;
    while (stack.length > 0 && !found) {
      const current = stack.pop();
      if (!current || typeof current !== 'object') {
        continue;
      }
      for (const [key, value] of Object.entries(current)) {
        if (sensitiveKey.test(key) && value !== null && value !== undefined && value !== '') {
          found = true;
          break;
        }
        if (value && typeof value === 'object') {
          stack.push(value);
        }
      }
    }
    if (found) {
      return {
        signature: 'exposed-config:sensitive-keys',
        title: 'Exposed configuration file',
        severity: 'medium',
        description:
          'The configuration file /config.json is publicly accessible and contains sensitive configuration key names.'
      };
    }
    return null;
  }

  if (contentType === '') {
    return null;
  }
  return null;
}

function missingHeaderDescriptor({
  url,
  status,
  header,
  displayName,
  severity,
  description,
  headers,
  cspHasFrameAncestors
}) {
  if (header === 'x-frame-options') {
    const hasXfo = headerValue(headers, 'x-frame-options').trim() !== '';
    if (hasXfo || cspHasFrameAncestors) {
      return null;
    }
  } else if (headerValue(headers, header).trim() !== '') {
    return null;
  }
  return {
    type: 'header',
    signature: `header:${header}`,
    header,
    displayName,
    title: `Missing ${displayName} header`,
    severity,
    description,
    evidence: `HTTP ${status}; GET ${url}; response omitted the ${displayName} security header.`,
    url,
    method: 'GET',
    status
  };
}

function checkHeadersAndCookies(url, observation) {
  const headers = normalizeHeaders(observation.headers);
  const status = Number.isInteger(observation.status) ? observation.status : 0;
  let isHttps = false;
  try {
    isHttps = new URL(url).protocol === 'https:';
  } catch {
    isHttps = false;
  }
  const csp = headerValue(headers, 'content-security-policy');
  const cspHasFrameAncestors = /frame-ancestors\b/i.test(csp);
  const descriptors = [];

  const addDescriptor = (descriptor) => {
    if (descriptor) {
      descriptors.push(descriptor);
    }
  };

  addDescriptor(
    missingHeaderDescriptor({
      url,
      status,
      header: 'content-security-policy',
      displayName: 'Content-Security-Policy',
      severity: 'medium',
      description:
        'The response does not define a Content-Security-Policy header, reducing browser-side mitigation against script injection and framing.',
      headers,
      cspHasFrameAncestors
    })
  );

  if (isHttps) {
    addDescriptor(
      missingHeaderDescriptor({
        url,
        status,
        header: 'strict-transport-security',
        displayName: 'Strict-Transport-Security',
        severity: 'medium',
        description:
          'The HTTPS response does not define Strict-Transport-Security, so browsers are not instructed to enforce HTTPS for future requests.',
        headers,
        cspHasFrameAncestors
      })
    );
  }

  addDescriptor(
    missingHeaderDescriptor({
      url,
      status,
      header: 'x-content-type-options',
      displayName: 'X-Content-Type-Options',
      severity: 'low',
      description:
        'The response does not set X-Content-Type-Options: nosniff, allowing some browsers to MIME-sniff responses.',
      headers,
      cspHasFrameAncestors
    })
  );

  addDescriptor(
    missingHeaderDescriptor({
      url,
      status,
      header: 'x-frame-options',
      displayName: 'X-Frame-Options',
      severity: 'low',
      description:
        'The response does not set X-Frame-Options and its Content-Security-Policy does not define frame-ancestors.',
      headers,
      cspHasFrameAncestors
    })
  );

  addDescriptor(
    missingHeaderDescriptor({
      url,
      status,
      header: 'referrer-policy',
      displayName: 'Referrer-Policy',
      severity: 'low',
      description:
        'The response does not define a Referrer-Policy header, so referrer disclosure behavior is left to browser defaults.',
      headers,
      cspHasFrameAncestors
    })
  );

  addDescriptor(
    missingHeaderDescriptor({
      url,
      status,
      header: 'permissions-policy',
      displayName: 'Permissions-Policy',
      severity: 'low',
      description:
        'The response does not define a Permissions-Policy header to restrict browser feature access.',
      headers,
      cspHasFrameAncestors
    })
  );

  let cookieFlags;
  if (Array.isArray(observation.cookies)) {
    cookieFlags = observation.cookies
      .filter((entry) => entry && typeof entry === 'object')
      .map((entry) => ({
        httpOnly: entry.httpOnly === true,
        secure: entry.secure === true,
        sameSite: entry.sameSite === true
      }));
  } else {
    cookieFlags = extractCookieFlags(headers);
  }

  cookieFlags.forEach((flags, index) => {
    const missing = [];
    if (!flags.secure) {
      missing.push('Secure');
    }
    if (!flags.httpOnly) {
      missing.push('HttpOnly');
    }
    if (!flags.sameSite) {
      missing.push('SameSite');
    }
    if (missing.length === 0) {
      return;
    }
    descriptors.push({
      type: 'cookie',
      signature: `cookie:${missing.join('|')}`,
      title: 'Cookie missing security flags',
      severity: 'medium',
      description:
        'A Set-Cookie response header is missing one or more recommended cookie security attributes.',
      evidence: `HTTP ${status}; GET ${url}; Set-Cookie #${
        index + 1
      } missing flags: ${missing.join(', ')}; cookie value redacted.`,
      url,
      method: 'GET',
      status,
      cookieIndex: index,
      missingFlags: missing
    });
  });

  return descriptors;
}

function buildSurfaceRequest(surface, paramValues) {
  const base = new URL(surface.base);
  base.hash = '';
  base.search = '';
  if (surface.method === 'POST') {
    const body = new URLSearchParams();
    for (const param of surface.params) {
      body.set(param, paramValues[param] ?? BENIGN_VALUE);
    }
    return {
      method: 'POST',
      url: base.href,
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString()
    };
  }
  const search = new URLSearchParams();
  for (const param of surface.params) {
    search.set(param, paramValues[param] ?? BENIGN_VALUE);
  }
  base.search = search.toString();
  return {
    method: 'GET',
    url: base.href,
    headers: {},
    body: undefined
  };
}

function createFindingRecord({
  id,
  title,
  severity,
  description,
  url,
  method,
  status,
  evidence,
  rawExchange = null,
  extra = {}
}) {
  return {
    id,
    category: 'exploit',
    kind: 'confirmed',
    title,
    severity,
    description,
    url,
    method: method || 'GET',
    status: Number.isInteger(status) ? status : 0,
    evidence,
    synthetic: false,
    source: 'scan',
    confirmed: true,
    verified: null,
    verification: null,
    raw_evidence: rawExchange,
    ...extra
  };
}

function applyVerification({
  finding,
  reproduced,
  secondEvidence,
  reason,
  firstExchange,
  secondExchange,
  proof,
  checkedAt
}) {
  const timestamp = checkedAt || new Date().toISOString();
  let verification;
  if (firstExchange && secondExchange && proof) {
    verification = computeStrictVerification({
      first: firstExchange,
      second: secondExchange,
      proof,
      checkedAt: timestamp
    });
    // A caller-side failed recheck must never be upgraded by the proof helper.
    if (reproduced === false) {
      verification.reproduced = false;
      verification.verified = false;
      if (reason) verification.reason = reason;
    }
  } else {
    verification = {
      attempts: 2,
      reproduced: false,
      verified: false,
      evidence: [finding.evidence, secondEvidence],
      checkedAt: timestamp,
      raw: null,
      proof: proof || null,
      reason: reason || 'Raw request/response verification evidence is missing.'
    };
  }
  verification.evidence = [finding.evidence, secondEvidence || verification.evidence?.[1] || ''];
  if (!verification.reproduced && reason && !verification.reason) {
    verification.reason = reason;
  }
  finding.verified = verification.verified === true;
  finding.verification = verification;
  if (verification.raw) finding.raw_evidence = verification.raw.first;

  const record = {
    id: `verify-${finding.id}`,
    findingId: finding.id,
    attempts: 2,
    reproduced: verification.reproduced,
    verified: verification.verified,
    evidence: [...verification.evidence],
    checkedAt: timestamp,
    raw: verification.raw,
    proof: verification.proof
  };
  if (!verification.reproduced && verification.reason) {
    record.reason = verification.reason;
  }
  return record;
}

function collectSurfacesFromFindings(findings, targetUrl, targetOrigin) {
  const surfaces = [];
  const seen = new Set();

  const addSurface = ({
    url,
    formAction,
    method,
    params,
    contentType,
    rawParams
  }) => {
    const baseCandidate = formAction || url;
    if (typeof baseCandidate !== 'string' || baseCandidate.trim() === '') {
      return;
    }
    let parsedBase;
    try {
      parsedBase = new URL(baseCandidate, targetUrl);
    } catch {
      return;
    }
    if (parsedBase.origin !== targetOrigin) {
      return;
    }
    parsedBase.search = '';
    parsedBase.hash = '';
    const normalizedMethod =
      typeof method === 'string' && method.toUpperCase() === 'POST'
        ? 'POST'
        : 'GET';
    let names = Array.isArray(params)
      ? params.filter((name) => typeof name === 'string' && name !== '')
      : [];
    if (names.length === 0 && Array.isArray(rawParams)) {
      names = rawParams.filter((name) => typeof name === 'string' && name !== '');
    }
    if (names.length === 0 && typeof url === 'string') {
      try {
        names = [...new Set(new URL(url, targetUrl).searchParams.keys())];
      } catch {
        names = [];
      }
    }
    names = [...new Set(names)];
    const key = `${normalizedMethod}|${parsedBase.href}|${[...names]
      .sort()
      .join(',')}`;
    if (seen.has(key)) {
      return;
    }
    seen.add(key);
    surfaces.push({
      base: parsedBase.href,
      method: normalizedMethod,
      params: names,
      contentType: typeof contentType === 'string' ? contentType : '',
      sourceUrl: typeof url === 'string' ? url : parsedBase.href
    });
  };

  for (const finding of findings) {
    if (!finding || typeof finding !== 'object') {
      continue;
    }
    if (finding.kind !== 'input-surface') {
      continue;
    }
    addSurface({
      url: finding.url,
      formAction: finding.formAction,
      method: finding.method,
      params: finding.params,
      contentType: finding.contentType
    });
  }

  // The target root URL is always a surface.
  try {
    const root = new URL(targetUrl);
    root.hash = '';
    const rootParams = [...new Set(root.searchParams.keys())];
    addSurface({
      url: root.href,
      formAction: `${root.origin}${root.pathname}`,
      method: 'GET',
      params: rootParams,
      contentType: ''
    });
  } catch {
    // Ignore invalid root; target validation happens elsewhere.
  }

  return surfaces;
}

function collectPagesFromFindings(findings, targetUrl) {
  const pages = new Map();
  const addPage = (url, metadata) => {
    if (typeof url !== 'string' || url.trim() === '') {
      return;
    }
    let parsed;
    try {
      parsed = new URL(url, targetUrl);
    } catch {
      return;
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return;
    }
    parsed.hash = '';
    const href = parsed.href;
    if (!pages.has(href) || (metadata && metadata.headers && !pages.get(href).headers)) {
      pages.set(href, metadata || { url: href });
    }
  };

  for (const finding of findings) {
    if (!finding || typeof finding !== 'object') {
      continue;
    }
    if (
      finding.kind === 'page' ||
      (finding.category === 'surface' &&
        finding.source === 'scan' &&
        finding.headers &&
        typeof finding.headers === 'object')
    ) {
      addPage(finding.url, {
        url: finding.url,
        status: Number.isInteger(finding.status) ? finding.status : 0,
        headers: finding.headers,
        cookies: Array.isArray(finding.cookies) ? finding.cookies : undefined
      });
    }
  }

  if (!pages.has(targetUrl)) {
    addPage(targetUrl, { url: targetUrl });
  }
  return pages;
}

export function createScanReportAgent({
  scanRequestImpl,
  insecureTls = false,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxBytes = DEFAULT_MAX_BYTES,
  maxRequests = DEFAULT_REPORT_MAX_REQUESTS,
  verify = true,
  aiAgent
} = {}) {
  const scanRequest =
    typeof scanRequestImpl === 'function' ? scanRequestImpl : defaultScanRequest;
  const effectiveTimeout =
    Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : DEFAULT_TIMEOUT_MS;
  const effectiveMaxBytes =
    Number.isFinite(maxBytes) && maxBytes > 0
      ? Math.floor(maxBytes)
      : DEFAULT_MAX_BYTES;
  const effectiveMaxRequests = Number.isFinite(maxRequests)
    ? Math.max(0, Math.floor(maxRequests))
    : DEFAULT_REPORT_MAX_REQUESTS;
  const shouldVerify = verify !== false;

  return async function scanReportAgent(context) {
    const rawTarget = context?.target ?? {};
    let targetUrl;
    let targetOrigin;
    try {
      const candidate =
        typeof rawTarget.url === 'string' && rawTarget.url.trim() !== ''
          ? rawTarget.url.trim()
          : typeof rawTarget.origin === 'string' && rawTarget.origin.trim() !== ''
            ? rawTarget.origin.trim()
            : '';
      const parsed = new URL(candidate);
      targetOrigin = parsed.origin;
      targetUrl = parsed.href;
    } catch {
      throw new Error('Scan report agent requires a valid target URL or origin.');
    }

    const prerequisiteFindings = [];
    for (const prerequisite of Array.isArray(context?.prerequisites)
      ? context.prerequisites
      : []) {
      if (!prerequisite || !Array.isArray(prerequisite.findings)) {
        continue;
      }
      for (const finding of prerequisite.findings) {
        if (finding && typeof finding === 'object') {
          prerequisiteFindings.push(finding);
        }
      }
    }

    let budgetRemaining = effectiveMaxRequests;
    let requestsUsed = 0;

    const sendRequest = async (requestSpec) => {
      if (budgetRemaining <= 0) {
        const error = new Error('Scan request budget exhausted.');
        error.code = 'BUDGET_EXHAUSTED';
        throw error;
      }
      budgetRemaining -= 1;
      requestsUsed += 1;
      const response = await scanRequest(requestSpec.url, {
        method: requestSpec.method,
        headers: requestSpec.headers,
        ...(requestSpec.body !== undefined ? { body: requestSpec.body } : {}),
        timeoutMs: effectiveTimeout,
        maxBytes: effectiveMaxBytes,
        insecureTls: insecureTls === true
      });
      const normalized = normalizeResponse(response);
      normalized.rawExchange = {
        request: {
          method: String(requestSpec.method || 'GET').toUpperCase(),
          url: requestSpec.url,
          headers: requestSpec.headers || {},
          ...(requestSpec.body !== undefined ? { body: requestSpec.body } : {})
        },
        response: {
          status: normalized.status,
          headers: normalized.headers,
          body: normalized.body
        }
      };
      return normalized;
    };

    const findings = [];
    const verifications = [];
    const activeCandidates = [];
    const headerCandidatesByPage = new Map();
    const seenFindingIds = new Set();

    const addFinding = (finding) => {
      if (seenFindingIds.has(finding.id)) {
        return false;
      }
      seenFindingIds.add(finding.id);
      findings.push(finding);
      return true;
    };

    // 1) Header and cookie checks for the root and every discovered page.
    const pages = collectPagesFromFindings(prerequisiteFindings, targetUrl);
    const headerAggregates = new Map();
    const firstExchangeByPage = new Map();
    for (const [pageUrl, metadata] of pages) {
      let observation = null;
      let firstExchange = null;
      if (budgetRemaining > 0) {
        try {
          const response = await sendRequest({ url: pageUrl, method: 'GET' });
          observation = {
            status: response.status,
            headers: response.headers
          };
          firstExchange = response.rawExchange;
        } catch {
          observation = null;
        }
      }
      if (!observation && metadata && metadata.headers && typeof metadata.headers === 'object') {
        // Metadata fallback has no raw HTTP response, so verification will
        // correctly stay unverified unless a real first exchange is captured.
        observation = {
          status: metadata.status,
          headers: metadata.headers,
          ...(Array.isArray(metadata.cookies)
            ? { cookies: metadata.cookies }
            : {})
        };
      }
      if (!observation) {
        continue;
      }
      firstExchangeByPage.set(pageUrl, firstExchange);
      const descriptors = checkHeadersAndCookies(pageUrl, observation);
      for (const descriptor of descriptors) {
        let aggregate = headerAggregates.get(descriptor.signature);
        if (!aggregate) {
          aggregate = {
            descriptor,
            pages: new Set(),
            firstExchange: firstExchangeByPage.get(pageUrl) || null
          };
          headerAggregates.set(descriptor.signature, aggregate);
        }
        aggregate.pages.add(pageUrl);
      }
    }

    for (const { descriptor, pages: affectedPages, firstExchange } of headerAggregates.values()) {
      const pageCount = affectedPages.size;
      const pageLabel = pageCount === 1 ? 'page' : 'pages';
      const evidence =
        descriptor.type === 'cookie'
          ? `HTTP ${descriptor.status}; first affected URL: GET ${
              descriptor.url
            }; Set-Cookie #${
              descriptor.cookieIndex + 1
            } missing flags: ${descriptor.missingFlags.join(
              ', '
            )}; observed on ${pageCount} ${pageLabel}; cookie value redacted.`
          : `HTTP ${descriptor.status}; first affected URL: GET ${
              descriptor.url
            }; response omitted the ${
              descriptor.displayName
            } security header; observed on ${pageCount} ${pageLabel}.`;
      const id = `scan-${descriptor.type}-${shortHash(descriptor.signature)}`;
      const finding = createFindingRecord({
        id,
        title: descriptor.title,
        severity: descriptor.severity,
        description: descriptor.description,
        url: descriptor.url,
        method: descriptor.method,
        status: descriptor.status,
        evidence,
        rawExchange: firstExchange,
        extra: {
          signature: descriptor.signature,
          ...(descriptor.missingFlags
            ? { missingFlags: [...descriptor.missingFlags] }
            : {})
        }
      });
      if (addFinding(finding)) {
        const entries = headerCandidatesByPage.get(descriptor.url) ?? [];
        entries.push({ finding, descriptor, firstExchange });
        headerCandidatesByPage.set(descriptor.url, entries);
      }
    }

    // 2) Adaptive active checks on discovered input surfaces.
    const surfaces = collectSurfacesFromFindings(
      prerequisiteFindings,
      targetUrl,
      targetOrigin
    );

    for (const surface of surfaces) {
      if (surface.params.length === 0) {
        continue;
      }
      if (budgetRemaining <= 0) {
        break;
      }

      const benignValues = {};
      for (const param of surface.params) {
        benignValues[param] = BENIGN_VALUE;
      }

      let baseline = null;
      const getBaseline = async () => {
        if (baseline) {
          return baseline;
        }
        if (budgetRemaining <= 0) {
          return null;
        }
        try {
          const requestSpec = buildSurfaceRequest(surface, benignValues);
          const response = await sendRequest(requestSpec);
          baseline = { requestSpec, response };
        } catch {
          baseline = null;
        }
        return baseline;
      };

      for (const param of surface.params) {
        if (budgetRemaining <= 0) {
          break;
        }

        // Reflected XSS
        {
          const values = { ...benignValues, [param]: XSS_MARKER };
          const requestSpec = buildSurfaceRequest(surface, values);
          try {
            const response = await sendRequest(requestSpec);
            if (
              isHtmlOrJs(response.headers, response.body) &&
              response.body.includes(XSS_MARKER)
            ) {
              const snippet = findReflectedSnippet(response.body, XSS_MARKER);
              const signature = `xss:${param}:raw-marker`;
              const id = `scan-xss-${shortHash(`${requestSpec.url}|${param}`)}`;
              const finding = createFindingRecord({
                id,
                title: `Reflected XSS in parameter ${param}`,
                severity: 'high',
                description:
                  'The parameter value was reflected verbatim, without HTML output encoding, in an HTML/JavaScript response. The payload was never executed in a browser.',
                url: requestSpec.url,
                method: requestSpec.method,
                status: response.status,
                rawExchange: response.rawExchange,
                evidence: `Reflected XSS confirmed: HTTP ${response.status}; ${
                  requestSpec.method
                } ${requestSpec.url}; parameter "${param}" reflected the raw marker without encoding; snippet: ${snippet}`,
                extra: {
                  param,
                  signature,
                  reflectedSnippet: snippet
                }
              });
              if (addFinding(finding)) {
                activeCandidates.push({
                  finding,
                  signature,
                  firstExchange: response.rawExchange,
                  proof: { type: 'body-includes', snippet: XSS_MARKER, status: 200 },
                  recheck: async () => {
                    const secondResponse = await sendRequest(
                      buildSurfaceRequest(surface, values)
                    );
                    const reproduced =
                      isHtmlOrJs(secondResponse.headers, secondResponse.body) &&
                      secondResponse.body.includes(XSS_MARKER);
                    if (!reproduced) {
                      return {
                        reproduced: false,
                        evidence: `HTTP ${secondResponse.status}; raw marker was not reflected unescaped on the independent second request.`,
                        rawExchange: secondResponse.rawExchange,
                        reason:
                          'Second independent request did not reproduce the reflected XSS marker.'
                      };
                    }
                    return {
                      reproduced: true,
                      evidence: `HTTP ${secondResponse.status}; raw marker still reflected unescaped on the independent second request.`,
                      rawExchange: secondResponse.rawExchange
                    };
                  }
                });
              }
            }
          } catch {
            // Continue with remaining checks.
          }
        }

        // Error-based SQL injection
        {
          const baselineResult = await getBaseline();
          if (baselineResult && budgetRemaining > 0) {
            const baselineError = detectSqlError(baselineResult.response.body);
            for (const payload of SQLI_PAYLOADS) {
              if (budgetRemaining <= 0) {
                break;
              }
              const values = { ...benignValues, [param]: payload };
              const requestSpec = buildSurfaceRequest(surface, values);
              try {
                const response = await sendRequest(requestSpec);
                const sqlError = detectSqlError(response.body);
                if (!sqlError) {
                  continue;
                }
                const baselineContains =
                  baselineResult.response.body.includes(sqlError.text) ||
                  baselineError?.name === sqlError.name;
                if (baselineContains) {
                  continue;
                }
                const signature = `sqli:${param}:${sqlError.name}`;
                const id = `scan-sqli-${shortHash(
                  `${requestSpec.url}|${param}|${payload}`
                )}`;
                const finding = createFindingRecord({
                  id,
                  title: `SQL injection in parameter ${param}`,
                  severity: 'high',
                  description:
                    'A quote character in the parameter triggered a database error response that was not present in the benign baseline response.',
                  url: requestSpec.url,
                  method: requestSpec.method,
                  status: response.status,
                  rawExchange: response.rawExchange,
                  evidence: `Error-based SQL injection confirmed: HTTP ${response.status}; ${
                    requestSpec.method
                  } ${requestSpec.url}; parameter "${param}"; matched database error signature (${sqlError.name}): ${sqlError.text}`,
                  extra: {
                    param,
                    sqlErrorSignature: sqlError.name,
                    signature
                  }
                });
                if (addFinding(finding)) {
                  activeCandidates.push({
                    finding,
                    signature,
                    firstExchange: response.rawExchange,
                    proof: { type: 'body-includes', snippet: sqlError.text, status: response.status },
                    recheck: async () => {
                      const secondResponse = await sendRequest(
                        buildSurfaceRequest(surface, values)
                      );
                      const secondError = detectSqlError(secondResponse.body);
                      const reproduced =
                        secondError !== null &&
                        secondError.name === sqlError.name;
                      if (!reproduced) {
                        return {
                          reproduced: false,
                          evidence: `HTTP ${secondResponse.status}; matching SQL error signature was not reproduced on the independent second request.`,
                          rawExchange: secondResponse.rawExchange,
                          reason:
                            'Second independent request did not reproduce the same SQL error signature.'
                        };
                      }
                      return {
                        reproduced: true,
                        evidence: `HTTP ${secondResponse.status}; matching SQL error signature (${secondError.name}) reproduced: ${secondError.text}`,
                        rawExchange: secondResponse.rawExchange
                      };
                    }
                  });
                }
                break;
              } catch {
                // Continue with next payload/check.
              }
            }
          }
        }

        // Open redirect
        if (
          REDIRECT_PARAMS.has(String(param).toLowerCase()) &&
          budgetRemaining > 0
        ) {
          const values = { ...benignValues, [param]: REDIRECT_TARGET };
          const requestSpec = buildSurfaceRequest(surface, values);
          try {
            const response = await sendRequest(requestSpec);
            const redirectSignal = detectOpenRedirect(response);
            if (redirectSignal) {
              const signature = `open-redirect:${param}:${redirectSignal.kind}:${REDIRECT_HOST}`;
              const id = `scan-redirect-${shortHash(
                `${requestSpec.url}|${param}`
              )}`;
              const finding = createFindingRecord({
                id,
                title: `Open redirect in parameter ${param}`,
                severity: 'medium',
                description:
                  'The parameter controls a redirect target pointing to an external host.',
                url: requestSpec.url,
                method: requestSpec.method,
                status: response.status,
                rawExchange: response.rawExchange,
                evidence: `Open redirect confirmed: HTTP ${response.status}; ${
                  requestSpec.method
                } ${requestSpec.url}; parameter "${param}"; ${redirectSignal.snippet}`,
                extra: {
                  param,
                  redirectKind: redirectSignal.kind,
                  signature
                }
              });
              if (addFinding(finding)) {
                const redirectProof =
                  redirectSignal.kind === 'location'
                    ? { type: 'header-value-includes', name: 'location', valueIncludes: `${REDIRECT_HOST}/rvn-redirect`, status: response.status }
                    : redirectSignal.kind === 'refresh-header'
                      ? { type: 'header-value-includes', name: 'refresh', valueIncludes: `${REDIRECT_HOST}/rvn-redirect`, status: response.status }
                      : { type: 'body-includes', snippet: `${REDIRECT_HOST}/rvn-redirect`, status: response.status };
                activeCandidates.push({
                  finding,
                  signature,
                  firstExchange: response.rawExchange,
                  proof: redirectProof,
                  recheck: async () => {
                    const secondResponse = await sendRequest(
                      buildSurfaceRequest(surface, values)
                    );
                    const secondSignal = detectOpenRedirect(secondResponse);
                    const reproduced =
                      secondSignal !== null &&
                      secondSignal.kind === redirectSignal.kind;
                    if (!reproduced) {
                      return {
                        reproduced: false,
                        evidence: `HTTP ${secondResponse.status}; matching open redirect signal was not reproduced on the independent second request.`,
                        rawExchange: secondResponse.rawExchange,
                        reason:
                          'Second independent request did not reproduce the same redirect signal.'
                      };
                    }
                    return {
                      reproduced: true,
                      evidence: `HTTP ${secondResponse.status}; redirect signal reproduced: ${secondSignal.snippet}`,
                      rawExchange: secondResponse.rawExchange
                    };
                  }
                });
              }
            }
          } catch {
            // Continue.
          }
        }
      }
    }

    // 3) Bounded exposed sensitive file checks.
    for (const sensitivePath of SENSITIVE_PATHS) {
      if (budgetRemaining <= 0) {
        break;
      }
      let fileUrl;
      try {
        fileUrl = new URL(sensitivePath, targetUrl).href;
      } catch {
        continue;
      }
      let response;
      try {
        response = await sendRequest({ url: fileUrl, method: 'GET' });
      } catch {
        continue;
      }
      const detection = detectSensitiveFile(sensitivePath, response);
      if (!detection) {
        continue;
      }
      const id = `scan-file-${shortHash(`${fileUrl}|${detection.signature}`)}`;
      const finding = createFindingRecord({
        id,
        title: detection.title,
        severity: detection.severity,
        description: detection.description,
        url: fileUrl,
        method: 'GET',
        status: response.status,
        rawExchange: response.rawExchange,
        evidence: `Exposed sensitive file confirmed: HTTP ${response.status}; GET ${fileUrl}; matched strong signature "${detection.signature}" (contents redacted).`,
        extra: {
          path: sensitivePath,
          signature: detection.signature
        }
      });
      if (addFinding(finding)) {
        const fileProof =
          sensitivePath === '/.env'
            ? { type: 'body-regex', source: '^[ \\t]*(?:export[ \\t]+)?[A-Za-z_][A-Za-z0-9_]*[ \\t]*=[ \\t]*\\S+', flags: 'm', status: 200 }
            : sensitivePath === '/.git/HEAD'
              ? { type: 'body-regex', source: '^ref:\\s+\\S+', flags: 'm', status: 200 }
              : sensitivePath === '/backup.zip'
                ? { type: 'body-includes', snippet: 'PK', status: 200 }
                : { type: 'body-regex', source: '"[^"]*(?:password|passwd|secret|api[_-]?key|token|private[_-]?key|credential)[^"]*"\\s*:\\s*"[^"]+"', flags: 'i', status: 200 };
        activeCandidates.push({
          finding,
          signature: detection.signature,
          firstExchange: response.rawExchange,
          proof: fileProof,
          recheck: async () => {
            const secondResponse = await sendRequest({
              url: fileUrl,
              method: 'GET'
            });
            const secondDetection = detectSensitiveFile(
              sensitivePath,
              secondResponse
            );
            const reproduced =
              secondDetection !== null &&
              secondDetection.signature === detection.signature;
            if (!reproduced) {
              return {
                reproduced: false,
                evidence: `HTTP ${secondResponse.status}; sensitive file signature was not reproduced on the independent second request.`,
                rawExchange: secondResponse.rawExchange,
                reason:
                  'Second independent request did not reproduce the sensitive file signature.'
              };
            }
            return {
              reproduced: true,
              evidence: `HTTP ${secondResponse.status}; strong signature "${secondDetection.signature}" reproduced on the independent second request (contents redacted).`,
              rawExchange: secondResponse.rawExchange
            };
          }
        });
      }
    }

    // 4) Independent verification requests.
    if (shouldVerify) {
      // Header/cookie findings share one independent GET per page.
      for (const [pageUrl, entries] of headerCandidatesByPage) {
        let secondDescriptorsBySignature = null;
        let secondErrorEvidence = null;
        let secondExchange = null;
        if (budgetRemaining <= 0) {
          secondErrorEvidence = 'Request budget exhausted before verification GET.';
        } else {
          try {
            const secondResponse = await sendRequest({
              url: pageUrl,
              method: 'GET'
            });
            secondExchange = secondResponse.rawExchange;
            const descriptors = checkHeadersAndCookies(pageUrl, {
              status: secondResponse.status,
              headers: secondResponse.headers
            });
            secondDescriptorsBySignature = new Map(
              descriptors.map((descriptor) => [descriptor.signature, descriptor])
            );
          } catch (error) {
            secondErrorEvidence = `Verification GET failed: ${sanitizeError(
              error
            )}`;
          }
        }

        for (const { finding, descriptor, firstExchange } of entries) {
          let reproduced = false;
          let secondEvidence;
          let reason;
          let proof;
          if (secondErrorEvidence) {
            secondEvidence = secondErrorEvidence;
            reason = 'Second independent request failed or was not sent.';
          } else {
            const secondDescriptor = secondDescriptorsBySignature.get(
              descriptor.signature
            );
            if (secondDescriptor) {
              reproduced = true;
              secondEvidence = `Independent second GET reproduced: ${secondDescriptor.evidence}`;
            } else {
              secondEvidence = `Independent second GET on ${pageUrl} no longer reported: ${descriptor.title}.`;
              reason =
                'Second independent request did not reproduce the same header/cookie observation.';
            }
          }
          if (descriptor.type === 'cookie') {
            proof = {
              type: 'cookie-flags-missing',
              flags: Array.isArray(descriptor.missingFlags)
                ? [...descriptor.missingFlags]
                : ['Secure', 'HttpOnly', 'SameSite'],
              status: descriptor.status
            };
          } else {
            proof = {
              type: 'header-missing',
              name: descriptor.header,
              status: descriptor.status
            };
          }
          const record = applyVerification({
            finding,
            reproduced,
            secondEvidence,
            reason,
            firstExchange: firstExchange || finding.raw_evidence,
            secondExchange,
            proof
          });
          verifications.push(record);
        }
      }

      // Active findings each get their own independent second request.
      for (const candidate of activeCandidates) {
        if (budgetRemaining <= 0) {
          const record = applyVerification({
            finding: candidate.finding,
            reproduced: false,
            secondEvidence: 'Request budget exhausted before verification request.',
            reason: 'Second independent request was not sent because the request budget was exhausted.',
            firstExchange: candidate.firstExchange || candidate.finding.raw_evidence,
            secondExchange: null,
            proof: candidate.proof
          });
          verifications.push(record);
          continue;
        }
        try {
          const outcome = await candidate.recheck();
          const record = applyVerification({
            finding: candidate.finding,
            reproduced: outcome.reproduced === true,
            secondEvidence: outcome.evidence,
            reason: outcome.reason,
            firstExchange: candidate.firstExchange || candidate.finding.raw_evidence,
            secondExchange: outcome.rawExchange,
            proof: candidate.proof
          });
          verifications.push(record);
        } catch (error) {
          const record = applyVerification({
            finding: candidate.finding,
            reproduced: false,
            secondEvidence: `Verification request failed: ${sanitizeError(
              error
            )}`,
            reason: 'Second independent request failed.',
            firstExchange: candidate.firstExchange || candidate.finding.raw_evidence,
            secondExchange: null,
            proof: candidate.proof
          });
          verifications.push(record);
        }
      }
    }

    const verifiedCount = findings.filter(
      (finding) => finding.verified === true
    ).length;
    const activeCount = activeCandidates.length;
    const headerCount = findings.length - activeCount;
    let summary = `Scan report completed ${requestsUsed} HTTP request(s) (budget ${effectiveMaxRequests}) on ${targetOrigin}; confirmed ${findings.length} finding(s): ${activeCount} active check finding(s), ${headerCount} header/cookie finding(s); ${verifiedCount} verified on independent second request(s).`;
    if (!shouldVerify) {
      summary += ' Verification was not run.';
    }

    if (typeof aiAgent === 'function') {
      const rawStep = context?.step ?? {};
      const aiContext = {
        target: { url: targetUrl, origin: targetOrigin },
        step: {
          id: typeof rawStep.id === 'string' && rawStep.id ? rawStep.id : 'report',
          title:
            typeof rawStep.title === 'string' && rawStep.title
              ? rawStep.title
              : 'Findings and reporting',
          description:
            typeof rawStep.description === 'string' ? rawStep.description : ''
        },
        findings: findings.map((finding) => {
          const clean = {};
          for (const field of [
            'id',
            'category',
            'kind',
            'title',
            'severity',
            'url',
            'method',
            'status',
            'description',
            'evidence',
            'source',
            'verified'
          ]) {
            if (finding[field] !== undefined) {
              clean[field] = finding[field];
            }
          }
          return clean;
        })
      };
      const aiResult = await aiAgent(aiContext);
      if (isPlainObject(aiResult)) {
        if (
          typeof aiResult.summary === 'string' &&
          aiResult.summary.trim() !== ''
        ) {
          summary = `${summary} AI summary: ${aiResult.summary.trim()}`;
        }
        if (Array.isArray(aiResult.findings)) {
          for (let index = 0; index < aiResult.findings.length; index += 1) {
            const normalized = normalizeAiFinding(aiResult.findings[index], {
              index,
              targetUrl,
              source: 'ai',
              defaultCategory: 'ai',
              defaultKind: 'ai',
              defaultSeverity: 'info',
              idPrefix: 'ai-scan-report'
            });
            if (!normalized) {
              continue;
            }
            if (seenFindingIds.has(normalized.id) || isDuplicateFinding(findings, normalized)) {
              continue;
            }
            seenFindingIds.add(normalized.id);
            findings.push(normalized);
          }
        }
      }
    }

    return {
      summary,
      findings,
      verifications
    };
  };
}

export function createScanEngine({
  discoveryAgent,
  reportAgent,
  fallbackAgent,
  insecureTls = false,
  timeoutMs,
  maxBytes,
  maxRequests,
  discoveryMaxRequests,
  discoveryMaxPages,
  scanRequestImpl,
  verify,
  aiAgent,
  networkReconAgent,
  networkReportAgent
} = {}) {
  const discovery =
    typeof discoveryAgent === 'function'
      ? discoveryAgent
      : createDiscoveryAgent({
          insecureTls,
          ...(timeoutMs !== undefined ? { timeoutMs } : {}),
          ...(maxBytes !== undefined ? { maxBytes } : {}),
          ...(discoveryMaxRequests !== undefined
            ? { maxRequests: discoveryMaxRequests }
            : {}),
          ...(discoveryMaxPages !== undefined
            ? { maxPages: discoveryMaxPages }
            : {}),
          ...(scanRequestImpl !== undefined ? { scanRequestImpl } : {}),
          ...(aiAgent !== undefined ? { aiAgent } : {})
        });

  const report =
    typeof reportAgent === 'function'
      ? reportAgent
      : createScanReportAgent({
          insecureTls,
          ...(timeoutMs !== undefined ? { timeoutMs } : {}),
          ...(maxBytes !== undefined ? { maxBytes } : {}),
          ...(maxRequests !== undefined ? { maxRequests } : {}),
          ...(scanRequestImpl !== undefined ? { scanRequestImpl } : {}),
          ...(verify !== undefined ? { verify } : {}),
          ...(aiAgent !== undefined ? { aiAgent } : {})
        });

  const fallback =
    typeof fallbackAgent === 'function' ? fallbackAgent : createDummyAgent();
  const networkRoute =
    typeof networkReconAgent === 'function'
      ? networkReconAgent
      : createNetworkReconAgent();
  const networkReport =
    typeof networkReportAgent === 'function'
      ? networkReportAgent
      : createNetworkReportAgent();

  return async function scanEngineAgent(context) {
    const stepId = context?.step?.id;
    const hostTarget =
      context?.target &&
      (context.target.kind === 'host' ||
        (typeof context.target.host === 'string' &&
          typeof context.target.url !== 'string' &&
          typeof context.target.origin !== 'string'));
    if (hostTarget) {
      if (stepId === 'routes' || stepId === 'recon') {
        return networkRoute(context);
      }
      if (stepId === 'report' || stepId === 'proof') {
        return networkReport(context);
      }
      return fallback(context);
    }
    if (stepId === 'routes' || stepId === 'recon') {
      return discovery(context);
    }
    if (stepId === 'report' || stepId === 'proof') {
      return report(context);
    }
    return fallback(context);
  };
}

export const createScanAnalysisAgent = createScanReportAgent;

export default createScanEngine;
