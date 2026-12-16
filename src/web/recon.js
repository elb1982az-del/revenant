import { createHash, randomBytes } from 'node:crypto';
import { safeGet as defaultSafeGet } from './http.js';
import {
  isDuplicateFinding,
  isPlainObject,
  normalizeAiFinding
} from './ai-merge.js';

const DEFAULT_TIMEOUT_MS = 5000;
const DEFAULT_MAX_BYTES = 1024 * 1024;
const DEFAULT_MAX_REQUESTS = 20;
const HARD_MAX_REQUESTS = 20;
const MAX_FINDINGS = 50;
const MAX_ENDPOINTS_PER_GROUP = 20;
const MAX_OPENAPI_PATHS = 25;

const FIXED_CANDIDATE_PATHS = [
  '/',
  '/openapi.json',
  '/swagger.json',
  '/api/openapi.json',
  '/api-docs',
  '/graphql',
  '/graphiql',
  '/login',
  '/signin',
  '/auth/login',
  '/ws',
  '/websocket',
  '/api'
];

const ENDPOINT_GROUPS = ['rest', 'openapi', 'graphql', 'websocket', 'login'];

function normalizeHeaderMap(rawHeaders) {
  const headers = {};
  if (!rawHeaders || typeof rawHeaders !== 'object') {
    return headers;
  }
  for (const [name, value] of Object.entries(rawHeaders)) {
    if (value === undefined) {
      continue;
    }
    headers[String(name).toLowerCase()] = Array.isArray(value)
      ? value.join(', ')
      : String(value);
  }
  return headers;
}

function headerValue(headers, name) {
  const value = headers[String(name).toLowerCase()];
  return typeof value === 'string' ? value : '';
}

function hasJsonContentType(headers) {
  return /(?:^|[\s;,])(?:application|text)\/(?:[\w.+-]*\+)?json(?:\s*;|$)/i.test(
    headerValue(headers, 'content-type')
  );
}

function hasHtmlContentType(headers) {
  return /text\/html|application\/xhtml\+xml/i.test(
    headerValue(headers, 'content-type')
  );
}

function looksLikeHtml(headers, body) {
  if (hasHtmlContentType(headers)) {
    return true;
  }
  return /<!doctype\s+html|<html[\s>]|<head[\s>]|<body[\s>]|<form[\s>]|<a\s[^>]*href/i.test(
    body
  );
}

function tryParseJson(body) {
  const trimmed = body.trim();
  if (trimmed === '') {
    return { ok: false, value: null };
  }
  try {
    return { ok: true, value: JSON.parse(trimmed) };
  } catch {
    return { ok: false, value: null };
  }
}

function shortHash(value) {
  return createHash('sha256').update(value).digest('hex').slice(0, 12);
}

function normalizePathForMatch(pathname) {
  if (!pathname) {
    return '/';
  }
  if (pathname.length > 1 && pathname.endsWith('/')) {
    return pathname.replace(/\/+$/, '') || '/';
  }
  return pathname;
}

function isWebSocketPath(pathname) {
  const path = normalizePathForMatch(pathname).toLowerCase();
  return path === '/ws' || path === '/websocket';
}

function isLoginPath(pathname) {
  const path = normalizePathForMatch(pathname).toLowerCase();
  return path === '/login' || path === '/signin' || path === '/auth/login';
}

function makeWebSocketHandshakeHeaders() {
  return {
    Connection: 'Upgrade',
    Upgrade: 'websocket',
    'Sec-WebSocket-Key': randomBytes(16).toString('base64'),
    'Sec-WebSocket-Version': '13'
  };
}

function stripToProbeUrl(rawUrl, origin) {
  let parsed;
  try {
    parsed = new URL(rawUrl, origin);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return null;
  }
  if (parsed.origin !== origin) {
    return null;
  }
  if (parsed.username !== '' || parsed.password !== '') {
    return null;
  }
  // No query strings are ever sent during recon.
  parsed.search = '';
  parsed.hash = '';
  return parsed.href;
}

function extractSameOriginLinks(body, currentUrl, origin) {
  const links = [];
  const pattern =
    /\b(?:href|src|action)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>`]+))/gi;
  let match;
  while ((match = pattern.exec(body)) !== null) {
    const raw = (match[1] ?? match[2] ?? match[3] ?? '').trim();
    if (raw === '' || raw.startsWith('#')) {
      continue;
    }
    const lower = raw.toLowerCase();
    if (
      lower.startsWith('javascript:') ||
      lower.startsWith('mailto:') ||
      lower.startsWith('data:') ||
      lower.startsWith('tel:')
    ) {
      continue;
    }
    const normalized = stripToProbeUrl(raw, currentUrl);
    if (!normalized) {
      continue;
    }
    const finalUrl = new URL(normalized);
    if (finalUrl.origin !== origin) {
      continue;
    }
    links.push(finalUrl.href);
  }
  return links;
}

function detectsOpenApi(parsedJson, status, headers, body) {
  if (!parsedJson.ok) {
    return null;
  }
  const doc = parsedJson.value;
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    return null;
  }
  const hasOpenApi = Object.prototype.hasOwnProperty.call(doc, 'openapi');
  const hasSwagger = Object.prototype.hasOwnProperty.call(doc, 'swagger');
  if (!hasOpenApi && !hasSwagger) {
    return null;
  }

  const pathKeys =
    doc.paths && typeof doc.paths === 'object' && !Array.isArray(doc.paths)
      ? Object.keys(doc.paths).slice(0, MAX_OPENAPI_PATHS)
      : [];
  const versionLabel = hasOpenApi
    ? `openapi=${String(doc.openapi)}`
    : `swagger=${String(doc.swagger)}`;
  const evidence = `HTTP ${status} JSON; ${versionLabel}; paths=${
    pathKeys.length > 0 ? pathKeys.join(',') : '(none)'
  }`;

  return {
    title: 'OpenAPI specification',
    evidence,
    confidence: 'high'
  };
}

function detectsGraphql({ pathname, status, headers, body, parsedJson }) {
  if (status === 404) {
    return null;
  }

  const path = normalizePathForMatch(pathname).toLowerCase();
  const isGraphqlPath = path === '/graphql' || path === '/graphiql';
  const contentType = headerValue(headers, 'content-type');
  const html = looksLikeHtml(headers, body);
  const contentTypeMentionsGraphql = /graphql/i.test(contentType);

  if (
    html &&
    (/graphiql/i.test(body) || path === '/graphiql') &&
    (isGraphqlPath || /graphiql/i.test(body))
  ) {
    return {
      title: 'GraphQL endpoint',
      evidence: `HTTP ${status} HTML; GraphiQL interface observed`,
      confidence: 'high'
    };
  }

  if (parsedJson.ok && status >= 200 && status < 500) {
    const doc = parsedJson.value;
    const errors =
      doc && typeof doc === 'object' && !Array.isArray(doc) && Array.isArray(doc.errors)
        ? doc.errors
        : [];
    const errorText = errors.length > 0 ? JSON.stringify(errors) : '';
    const mentionsGraphql =
      /graphql/i.test(body) ||
      contentTypeMentionsGraphql ||
      headerValue(headers, 'x-graphql') !== '';

    if (
      isGraphqlPath &&
      (errors.length > 0 ||
        (doc && typeof doc === 'object' && 'data' in doc) ||
        mentionsGraphql ||
        /query/i.test(body))
    ) {
      const detail =
        errors.length > 0
          ? 'GraphQL error response observed'
          : 'GraphQL JSON response observed';
      return {
        title: 'GraphQL endpoint',
        evidence: `HTTP ${status} JSON; ${detail}`,
        confidence: path === '/graphql' ? 'high' : 'medium'
      };
    }

    if (
      errors.length > 0 &&
      (mentionsGraphql ||
        /graphql/i.test(errorText) ||
        /must provide query|query string|syntax error/i.test(errorText))
    ) {
      return {
        title: 'GraphQL endpoint',
        evidence: `HTTP ${status} JSON; GraphQL error response observed`,
        confidence: 'medium'
      };
    }

    if (mentionsGraphql && path === '/graphiql') {
      return {
        title: 'GraphQL endpoint',
        evidence: `HTTP ${status} JSON; GraphQL endpoint response observed`,
        confidence: 'medium'
      };
    }
  }

  if (isGraphqlPath && (status === 405 || status === 415 || status === 422)) {
    return {
      title: 'GraphQL endpoint',
      evidence: `HTTP ${status}; GraphQL endpoint response observed`,
      confidence: 'medium'
    };
  }

  if (isGraphqlPath && contentTypeMentionsGraphql) {
    return {
      title: 'GraphQL endpoint',
      evidence: `HTTP ${status} ${contentType}; GraphQL content type observed`,
      confidence: 'medium'
    };
  }

  return null;
}

function detectsLogin({ pathname, status, headers, body }) {
  if (status !== 200 && status !== 302 && status !== 401) {
    return null;
  }

  const passwordInput =
    /<input\b[^>]*\btype\s*=\s*(?:"password"|'password'|password\b)/i.test(body) ||
    (/<form\b/i.test(body) && /password/i.test(body));
  const basicChallenge = /\bbasic\b/i.test(headerValue(headers, 'www-authenticate'));

  if (passwordInput) {
    return {
      title: 'Login page',
      evidence: `HTTP ${status} HTML; password input form detected`,
      confidence: 'high'
    };
  }

  if (basicChallenge) {
    return {
      title: 'Login page',
      evidence: `HTTP ${status}; Basic authentication challenge observed`,
      confidence: 'high'
    };
  }

  if (status === 302 && isLoginPath(pathname)) {
    return {
      title: 'Login page',
      evidence: `HTTP ${status}; login redirect observed`,
      confidence: 'medium'
    };
  }

  return null;
}

function detectRest({ pathname, status, headers, body, parsedJson, discovered }) {
  if (status === 404 || status >= 500) {
    return null;
  }

  const path = normalizePathForMatch(pathname).toLowerCase();
  const isJson = parsedJson.ok || hasJsonContentType(headers);

  if (path === '/api' && parsedJson.ok) {
    let detail = 'REST API JSON response observed';
    if (parsedJson.value && typeof parsedJson.value === 'object') {
      if (Array.isArray(parsedJson.value)) {
        detail = `REST API JSON array response observed (${parsedJson.value.length} item(s))`;
      } else {
        const keys = Object.keys(parsedJson.value).slice(0, 8);
        detail = `REST API JSON response observed${
          keys.length > 0 ? ` (keys=${keys.join(',')})` : ''
        }`;
      }
    }
    return {
      title: 'REST API endpoint',
      evidence: `HTTP ${status} JSON; ${detail}`,
      confidence: 'high'
    };
  }

  if (discovered && /(?:^|\/)api(?:\/|$)/i.test(pathname) && status >= 200 && status < 500) {
    const format = isJson ? 'JSON' : hasHtmlContentType(headers) ? 'HTML' : 'response';
    return {
      title: 'REST API endpoint',
      evidence: `HTTP ${status} ${format}; discovered REST API link observed`,
      confidence: 'medium'
    };
  }

  return null;
}

export function createReconAgent({
  safeGetImpl,
  insecureTls = false,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxBytes = DEFAULT_MAX_BYTES,
  maxRequests = DEFAULT_MAX_REQUESTS,
  aiAgent
} = {}) {
  const safeGet = typeof safeGetImpl === 'function' ? safeGetImpl : defaultSafeGet;
  const effectiveTimeout =
    Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : DEFAULT_TIMEOUT_MS;
  const effectiveMaxBytes =
    Number.isFinite(maxBytes) && maxBytes > 0
      ? Math.floor(maxBytes)
      : DEFAULT_MAX_BYTES;
  const effectiveMaxRequests = Number.isFinite(maxRequests)
    ? Math.max(0, Math.min(HARD_MAX_REQUESTS, Math.floor(maxRequests)))
    : DEFAULT_MAX_REQUESTS;

  return async function reconAgent(context) {
    const rawTarget = context?.target ?? {};
    const rawStep = context?.step ?? {};

    let origin;
    let targetUrl;
    if (typeof rawTarget.origin === 'string' && rawTarget.origin.trim() !== '') {
      try {
        origin = new URL(rawTarget.origin.trim()).origin;
      } catch {
        origin = null;
      }
    }
    if (!origin && typeof rawTarget.url === 'string' && rawTarget.url.trim() !== '') {
      try {
        origin = new URL(rawTarget.url.trim()).origin;
      } catch {
        origin = null;
      }
    }
    if (!origin) {
      throw new Error('Recon agent requires a valid target URL or origin.');
    }
    targetUrl =
      typeof rawTarget.url === 'string' && rawTarget.url.trim() !== ''
        ? rawTarget.url.trim()
        : `${origin}/`;

    const stepContext = {
      id: typeof rawStep.id === 'string' && rawStep.id ? rawStep.id : 'routes',
      title:
        typeof rawStep.title === 'string' && rawStep.title
          ? rawStep.title
          : 'Route and asset inventory',
      description: typeof rawStep.description === 'string' ? rawStep.description : ''
    };

    const endpoints = {};
    for (const group of ENDPOINT_GROUPS) {
      endpoints[group] = [];
    }

    const findings = [];
    const findingKeys = new Set();
    const endpointKeys = new Set();
    const seenUrls = new Set();
    const queue = [];
    let queuedCount = 0;

    for (const candidatePath of FIXED_CANDIDATE_PATHS) {
      const candidateUrl = stripToProbeUrl(candidatePath, origin);
      if (!candidateUrl || seenUrls.has(candidateUrl)) {
        continue;
      }
      seenUrls.add(candidateUrl);
      queue.push({ url: candidateUrl, discovered: false });
      queuedCount += 1;
    }

    const addFinding = ({
      endpointType,
      kind,
      title,
      url,
      status,
      evidence,
      confidence
    }) => {
      const key = `${endpointType}|${kind}|${url}`;
      if (findingKeys.has(key) || findings.length >= MAX_FINDINGS) {
        return;
      }
      findingKeys.add(key);
      findings.push({
        id: `recon-${kind}-${shortHash(url)}`,
        category: 'endpoint',
        endpointType,
        kind,
        title,
        url,
        method: 'GET',
        status,
        evidence,
        confidence: confidence === 'high' ? 'high' : 'medium',
        synthetic: false,
        source: 'recon'
      });

      const group =
        kind === 'openapi' ? 'openapi' : endpointType;
      if (ENDPOINT_GROUPS.includes(group)) {
        const endpointKey = `${group}|${url}`;
        if (
          !endpointKeys.has(endpointKey) &&
          endpoints[group].length < MAX_ENDPOINTS_PER_GROUP
        ) {
          endpointKeys.add(endpointKey);
          endpoints[group].push(url);
        }
      }
    };

    let requestsSent = 0;
    let probeErrors = 0;

    while (queue.length > 0 && requestsSent < effectiveMaxRequests) {
      const next = queue.shift();
      const probeUrl = next.url;
      let parsedUrl;
      try {
        parsedUrl = new URL(probeUrl);
      } catch {
        continue;
      }
      const pathname = parsedUrl.pathname;
      const websocketCandidate = isWebSocketPath(pathname);
      const requestOptions = {
        timeoutMs: effectiveTimeout,
        maxBytes: effectiveMaxBytes,
        insecureTls: insecureTls === true
      };
      if (websocketCandidate) {
        requestOptions.headers = makeWebSocketHandshakeHeaders();
      }

      requestsSent += 1;
      let response;
      try {
        response = await safeGet(probeUrl, requestOptions);
      } catch {
        probeErrors += 1;
        continue;
      }

      const status = Number.isInteger(response?.status) ? response.status : 0;
      const headers = normalizeHeaderMap(response?.headers);
      const body =
        typeof response?.body === 'string'
          ? response.body
          : response?.body === undefined || response?.body === null
            ? ''
            : String(response.body);
      const parsedJson = tryParseJson(body);

      if (next.discovered && status >= 200 && status < 400 && looksLikeHtml(headers, body)) {
        for (const link of extractSameOriginLinks(body, probeUrl, origin)) {
          if (seenUrls.has(link) || queuedCount >= effectiveMaxRequests) {
            continue;
          }
          const normalized = stripToProbeUrl(link, origin);
          if (!normalized || seenUrls.has(normalized)) {
            continue;
          }
          seenUrls.add(normalized);
          queue.push({ url: normalized, discovered: true });
          queuedCount += 1;
        }
      } else if (!next.discovered && status >= 200 && status < 400 && looksLikeHtml(headers, body)) {
        for (const link of extractSameOriginLinks(body, probeUrl, origin)) {
          if (seenUrls.has(link) || queuedCount >= effectiveMaxRequests) {
            continue;
          }
          const normalized = stripToProbeUrl(link, origin);
          if (!normalized || seenUrls.has(normalized)) {
            continue;
          }
          seenUrls.add(normalized);
          queue.push({ url: normalized, discovered: true });
          queuedCount += 1;
        }
      }

      if (websocketCandidate) {
        const upgradeHeader = headerValue(headers, 'upgrade');
        if (
          status === 101 ||
          status === 426 ||
          /\bwebsocket\b/i.test(upgradeHeader)
        ) {
          const evidence =
            status === 101
              ? `HTTP ${status}; Upgrade: websocket; WebSocket handshake accepted`
              : status === 426
                ? `HTTP ${status}; Upgrade: ${upgradeHeader || 'websocket'}; WebSocket upgrade required`
                : `HTTP ${status}; Upgrade: ${upgradeHeader}; WebSocket endpoint indicated`;
          addFinding({
            endpointType: 'websocket',
            kind: 'websocket',
            title: 'WebSocket endpoint',
            url: probeUrl,
            status,
            evidence,
            confidence: status === 101 ? 'high' : 'medium'
          });
          continue;
        }
      }

      const openapi = detectsOpenApi(parsedJson, status, headers, body);
      if (openapi) {
        addFinding({
          endpointType: 'rest',
          kind: 'openapi',
          title: openapi.title,
          url: probeUrl,
          status,
          evidence: openapi.evidence,
          confidence: openapi.confidence
        });
        continue;
      }

      const graphql = detectsGraphql({
        pathname,
        status,
        headers,
        body,
        parsedJson
      });
      if (graphql) {
        addFinding({
          endpointType: 'graphql',
          kind: 'graphql',
          title: graphql.title,
          url: probeUrl,
          status,
          evidence: graphql.evidence,
          confidence: graphql.confidence
        });
        continue;
      }

      const login = detectsLogin({ pathname, status, headers, body });
      if (login) {
        addFinding({
          endpointType: 'login',
          kind: 'login',
          title: login.title,
          url: probeUrl,
          status,
          evidence: login.evidence,
          confidence: login.confidence
        });
        continue;
      }

      const rest = detectRest({
        pathname,
        status,
        headers,
        body,
        parsedJson,
        discovered: next.discovered
      });
      if (rest) {
        addFinding({
          endpointType: 'rest',
          kind: 'rest',
          title: rest.title,
          url: probeUrl,
          status,
          evidence: rest.evidence,
          confidence: rest.confidence
        });
      }
    }

    const discoveredSummary = [];
    for (const group of ENDPOINT_GROUPS) {
      if (endpoints[group].length > 0) {
        discoveredSummary.push(`${group}=${endpoints[group].length}`);
      }
    }
    const totalEndpoints = ENDPOINT_GROUPS.reduce(
      (sum, group) => sum + endpoints[group].length,
      0
    );
    let summary;
    if (totalEndpoints === 0) {
      summary = `Recon completed ${requestsSent} GET probe(s) on ${origin}; no recognizable endpoints were discovered.`;
    } else {
      summary = `Recon completed ${requestsSent} GET probe(s) on ${origin} and discovered ${totalEndpoints} endpoint(s): ${discoveredSummary.join(', ')}.`;
    }
    if (probeErrors > 0) {
      summary += ` ${probeErrors} probe(s) failed without affecting remaining checks.`;
    }

    if (typeof aiAgent === 'function') {
      const aiContext = {
        target: { url: targetUrl, origin },
        step: {
          id: stepContext.id,
          title: stepContext.title,
          description: stepContext.description
        },
        observations: findings.map((finding) => ({
          url: finding.url,
          endpointType: finding.endpointType,
          kind: finding.kind,
          status: finding.status,
          evidence: finding.evidence
        }))
      };
      const aiResult = await aiAgent(aiContext);
      if (aiResult && typeof aiResult === 'object' && !Array.isArray(aiResult)) {
        if (typeof aiResult.summary === 'string' && aiResult.summary.trim() !== '') {
          summary = `${summary} AI summary: ${aiResult.summary.trim()}`;
        }

        if (Array.isArray(aiResult.findings)) {
          for (let index = 0; index < aiResult.findings.length; index += 1) {
            if (findings.length >= MAX_FINDINGS) {
              break;
            }
            const raw = aiResult.findings[index];
            if (!isPlainObject(raw)) {
              continue;
            }
            const rawKind =
              typeof raw.kind === 'string' ? raw.kind.trim() : '';
            const inferredEndpointType =
              rawKind === 'openapi'
                ? 'rest'
                : ENDPOINT_GROUPS.includes(rawKind)
                  ? rawKind
                  : undefined;
            const normalized = normalizeAiFinding(raw, {
              index,
              targetUrl,
              source: 'ai',
              defaultCategory: 'endpoint',
              defaultKind: 'ai',
              defaultSeverity: 'info',
              ...(inferredEndpointType
                ? { defaultEndpointType: inferredEndpointType }
                : {}),
              idPrefix: 'ai-recon'
            });
            if (!normalized) {
              continue;
            }
            normalized.confidence =
              normalized.confidence === 'high' ? 'high' : 'medium';
            if (isDuplicateFinding(findings, normalized)) {
              continue;
            }
            findings.push(normalized);
            findingKeys.add(
              `${normalized.endpointType ?? ''}|${normalized.kind ?? ''}|${
                normalized.url
              }`
            );
          }
        }

        if (isPlainObject(aiResult.endpoints)) {
          for (const group of ENDPOINT_GROUPS) {
            const values = aiResult.endpoints[group];
            if (!Array.isArray(values)) {
              continue;
            }
            for (const entry of values) {
              if (endpoints[group].length >= MAX_ENDPOINTS_PER_GROUP) {
                break;
              }
              const rawUrl =
                typeof entry === 'string'
                  ? entry
                  : isPlainObject(entry) && typeof entry.url === 'string'
                    ? entry.url
                    : '';
              if (rawUrl.trim() === '') {
                continue;
              }
              let resolvedUrl;
              try {
                const parsed = new URL(rawUrl.trim(), targetUrl);
                if (
                  (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') ||
                  parsed.username !== '' ||
                  parsed.password !== ''
                ) {
                  continue;
                }
                resolvedUrl = parsed.href;
              } catch {
                continue;
              }
              const endpointKey = `${group}|${resolvedUrl}`;
              if (endpointKeys.has(endpointKey)) {
                continue;
              }
              endpointKeys.add(endpointKey);
              endpoints[group].push(resolvedUrl);
            }
          }
        }
      }
    }

    return {
      summary,
      findings,
      endpoints
    };
  };
}
