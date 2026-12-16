import { createHash } from 'node:crypto';
import { scanRequest as defaultScanRequest } from './http.js';
import {
  isDuplicateFinding,
  isPlainObject,
  normalizeAiFinding
} from './ai-merge.js';

const DEFAULT_TIMEOUT_MS = 5000;
const DEFAULT_MAX_BYTES = 1024 * 1024;
const DEFAULT_MAX_REQUESTS = 100;
const DEFAULT_MAX_PAGES = 40;
const DEFAULT_MAX_FINDINGS = 160;
const MAX_CRAWL_DEPTH = 2;
const MAX_SCRIPT_FILES = 3;
const MAX_ENDPOINTS_FROM_JS = 40;

const KNOWN_ASSET_EXTENSIONS = new Set([
  '.css',
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.svg',
  '.ico',
  '.webp',
  '.avif',
  '.woff',
  '.woff2',
  '.ttf',
  '.eot',
  '.mp4',
  '.webm',
  '.mp3',
  '.pdf',
  '.map'
]);

const ENDPOINT_KEYWORD_PATTERN =
  /(?:api|graphql|v\d|search|login|auth|user|admin|account|query|upload|data|items?)/i;

function shortHash(value) {
  return createHash('sha256').update(String(value)).digest('hex').slice(0, 12);
}

export function normalizeHeaders(rawHeaders) {
  const headers = {};
  if (!rawHeaders || typeof rawHeaders !== 'object') {
    return headers;
  }
  for (const [name, value] of Object.entries(rawHeaders)) {
    if (value === undefined || value === null) {
      continue;
    }
    const lower = String(name).toLowerCase();
    headers[lower] = Array.isArray(value)
      ? value.map((item) => String(item))
      : String(value);
  }
  return headers;
}

export function headerValue(headers, name) {
  const value = headers[String(name).toLowerCase()];
  if (Array.isArray(value)) {
    return value.join(', ');
  }
  return typeof value === 'string' ? value : '';
}

function shortText(value, max = 180) {
  const text = String(value).replace(/\s+/g, ' ').trim();
  if (text.length <= max) {
    return text;
  }
  return `${text.slice(0, max - 3)}...`;
}

function sanitizeHeaders(rawHeaders) {
  const headers = normalizeHeaders(rawHeaders);
  const sanitized = {};
  for (const [name, value] of Object.entries(headers)) {
    if (name === 'set-cookie') {
      continue;
    }
    const joined = Array.isArray(value) ? value.join(', ') : String(value);
    sanitized[name] = shortText(joined, 500);
  }
  return sanitized;
}

export function extractCookieFlags(rawHeaders) {
  const headers = normalizeHeaders(rawHeaders);
  const raw = headers['set-cookie'];
  const cookies = Array.isArray(raw)
    ? raw.map((item) => String(item))
    : typeof raw === 'string' && raw.trim() !== ''
      ? [raw]
      : [];

  const flags = [];
  for (const cookie of cookies) {
    const parts = String(cookie)
      .split(';')
      .map((part) => part.trim())
      .filter((part) => part !== '');
    if (parts.length === 0) {
      continue;
    }
    const pair = parts[0];
    if (pair.indexOf('=') <= 0) {
      continue;
    }
    const attributes = parts.slice(1).map((part) => part.toLowerCase());
    flags.push({
      httpOnly: attributes.some((part) => part === 'httponly'),
      secure: attributes.some((part) => part === 'secure'),
      sameSite: attributes.some((part) => /^samesite\b/.test(part))
    });
  }
  return flags;
}

function parseAttributes(attributeText) {
  const attrs = {};
  if (typeof attributeText !== 'string') {
    return attrs;
  }
  const pattern =
    /\b([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/g;
  let match;
  while ((match = pattern.exec(attributeText)) !== null) {
    const name = match[1].toLowerCase();
    const value = (match[2] ?? match[3] ?? match[4] ?? '').trim();
    if (!(name in attrs)) {
      attrs[name] = value;
    }
  }
  return attrs;
}

function resolveSameOriginUrl(raw, baseUrl, origin) {
  if (typeof raw !== 'string') {
    return null;
  }
  const trimmed = raw.trim();
  if (trimmed === '' || trimmed.startsWith('#')) {
    return null;
  }
  const lower = trimmed.toLowerCase();
  if (
    lower.startsWith('javascript:') ||
    lower.startsWith('mailto:') ||
    lower.startsWith('data:') ||
    lower.startsWith('tel:') ||
    lower.startsWith('blob:')
  ) {
    return null;
  }
  let parsed;
  try {
    parsed = new URL(trimmed, baseUrl);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return null;
  }
  if (parsed.username !== '' || parsed.password !== '') {
    return null;
  }
  if (parsed.origin !== origin) {
    return null;
  }
  parsed.hash = '';
  return parsed.href;
}

function isAssetUrl(url) {
  try {
    const parsed = new URL(url);
    const pathname = parsed.pathname.toLowerCase();
    for (const ext of KNOWN_ASSET_EXTENSIONS) {
      if (pathname.endsWith(ext)) {
        return true;
      }
    }
  } catch {
    return true;
  }
  return false;
}

function isScriptUrl(url) {
  try {
    return new URL(url).pathname.toLowerCase().endsWith('.js');
  } catch {
    return false;
  }
}

function looksLikeHtml(headers, body) {
  const contentType = headerValue(headers, 'content-type');
  if (/text\/html|application\/xhtml\+xml/i.test(contentType)) {
    return true;
  }
  return /<!doctype\s+html|<html[\s>]|<head[\s>]|<body[\s>]|<form[\s>]|<a\s[^>]*href/i.test(
    body
  );
}

function extractLinks(body, pageUrl, origin) {
  const links = [];
  if (typeof body !== 'string' || body === '') {
    return links;
  }
  const pattern =
    /\b(?:href|src|action)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>`]+))/gi;
  let match;
  while ((match = pattern.exec(body)) !== null) {
    const raw = match[1] ?? match[2] ?? match[3] ?? '';
    const resolved = resolveSameOriginUrl(raw, pageUrl, origin);
    if (resolved) {
      links.push(resolved);
    }
  }
  return links;
}

function extractFormSurfaces(body, pageUrl, origin) {
  const forms = [];
  if (typeof body !== 'string' || body === '') {
    return forms;
  }
  const formPattern = /<form\b([^>]*)>([\s\S]*?)<\/form\s*>/gi;
  let formMatch;
  while ((formMatch = formPattern.exec(body)) !== null) {
    const attrs = parseAttributes(formMatch[1] ?? '');
    const inner = formMatch[2] ?? '';
    const method = (attrs.method || 'GET').toUpperCase() === 'POST' ? 'POST' : 'GET';
    let actionUrl;
    if (attrs.action && attrs.action.trim() !== '') {
      actionUrl = resolveSameOriginUrl(attrs.action, pageUrl, origin);
    } else {
      try {
        const current = new URL(pageUrl);
        current.search = '';
        current.hash = '';
        actionUrl = current.href;
      } catch {
        actionUrl = null;
      }
    }
    if (!actionUrl) {
      continue;
    }

    const params = [];
    const fields = [];
    const fieldPattern = /<(input|textarea|select)\b([^>]*)>/gi;
    let fieldMatch;
    while ((fieldMatch = fieldPattern.exec(inner)) !== null) {
      const tag = fieldMatch[1].toLowerCase();
      const fieldAttrs = parseAttributes(fieldMatch[2] ?? '');
      const name = (fieldAttrs.name || '').trim();
      if (name === '') {
        continue;
      }
      const type =
        tag === 'input'
          ? (fieldAttrs.type || 'text').toLowerCase()
          : tag;
      if (!params.includes(name)) {
        params.push(name);
      }
      fields.push({ name, type });
    }
    if (params.length === 0) {
      continue;
    }
    forms.push({
      url: pageUrl,
      formAction: actionUrl,
      method,
      params,
      fields
    });
  }
  return forms;
}

function extractScriptDetails(body, pageUrl, origin) {
  const scriptUrls = [];
  const inlineCodes = [];
  if (typeof body !== 'string' || body === '') {
    return { scriptUrls, inlineCodes };
  }
  const pattern = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
  let match;
  while ((match = pattern.exec(body)) !== null) {
    const attrs = parseAttributes(match[1] ?? '');
    if (attrs.src && attrs.src.trim() !== '') {
      const resolved = resolveSameOriginUrl(attrs.src, pageUrl, origin);
      if (resolved) {
        scriptUrls.push(resolved);
      }
    }
    const code = (match[2] ?? '').trim();
    if (code !== '') {
      inlineCodes.push(code);
    }
  }
  return { scriptUrls, inlineCodes };
}

function extractEndpointCandidates(code) {
  const endpoints = [];
  if (typeof code !== 'string' || code === '') {
    return endpoints;
  }
  const pattern = /(['"`])(\/[^'"`\s\\<>]{1,300})\1/g;
  let match;
  while ((match = pattern.exec(code)) !== null) {
    const candidate = match[2];
    if (candidate.startsWith('//') || candidate.startsWith('/*')) {
      continue;
    }
    let pathname = candidate;
    try {
      pathname = new URL(candidate, 'https://placeholder.invalid').pathname;
    } catch {
      continue;
    }
    if (pathname === '/' || pathname === '') {
      continue;
    }
    const lower = pathname.toLowerCase();
    if (
      [...KNOWN_ASSET_EXTENSIONS].some((ext) => lower.endsWith(ext)) ||
      lower.endsWith('.js')
    ) {
      continue;
    }
    if (!ENDPOINT_KEYWORD_PATTERN.test(candidate)) {
      continue;
    }
    if (!endpoints.includes(candidate)) {
      endpoints.push(candidate);
    }
    if (endpoints.length >= MAX_ENDPOINTS_FROM_JS) {
      break;
    }
  }
  return endpoints;
}

function queryParamNames(url) {
  try {
    const parsed = new URL(url);
    return [...new Set(parsed.searchParams.keys())];
  } catch {
    return [];
  }
}

function stripQuery(url) {
  try {
    const parsed = new URL(url);
    parsed.search = '';
    parsed.hash = '';
    return parsed.href;
  } catch {
    return url;
  }
}

/**
 * Adaptive same-origin discovery agent for the scan engine.
 * Crawls HTML links/forms up to depth 2 with bounded requests and emits
 * surface findings consumed by the report step.
 */
export function createDiscoveryAgent({
  scanRequestImpl,
  insecureTls = false,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxBytes = DEFAULT_MAX_BYTES,
  maxRequests = DEFAULT_MAX_REQUESTS,
  maxPages = DEFAULT_MAX_PAGES,
  maxFindings = DEFAULT_MAX_FINDINGS,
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
    : DEFAULT_MAX_REQUESTS;
  const effectiveMaxPages = Number.isFinite(maxPages)
    ? Math.max(1, Math.floor(maxPages))
    : DEFAULT_MAX_PAGES;
  const effectiveMaxFindings = Number.isFinite(maxFindings)
    ? Math.max(1, Math.floor(maxFindings))
    : DEFAULT_MAX_FINDINGS;

  return async function discoveryAgent(context) {
    const rawTarget = context?.target ?? {};
    let targetUrl;
    let origin;
    try {
      if (typeof rawTarget.url === 'string' && rawTarget.url.trim() !== '') {
        const parsed = new URL(rawTarget.url.trim());
        origin = parsed.origin;
        parsed.hash = '';
        targetUrl = parsed.href;
      } else if (
        typeof rawTarget.origin === 'string' &&
        rawTarget.origin.trim() !== ''
      ) {
        const parsed = new URL(rawTarget.origin.trim());
        origin = parsed.origin;
        targetUrl = `${origin}/`;
      } else {
        throw new Error('missing target');
      }
    } catch {
      throw new Error('Discovery agent requires a valid target URL or origin.');
    }

    const findings = [];
    const findingKeys = new Set();
    const seenUrls = new Set();
    const seenSurfaces = new Set();
    const surfaceFindingsByKey = new Map();
    const seenScripts = new Set();
    const queuedScripts = new Set();
    const queue = [];
    let scriptFilesFetched = 0;
    let requestsSent = 0;
    let pagesFetched = 0;
    let probeErrors = 0;
    let surfaceCount = 0;
    let endpointCount = 0;

    const addFinding = (finding, dedupKey) => {
      if (dedupKey && findingKeys.has(dedupKey)) {
        return false;
      }
      if (findings.length >= effectiveMaxFindings) {
        return false;
      }
      if (dedupKey) {
        findingKeys.add(dedupKey);
      }
      findings.push(finding);
      return true;
    };

    const addPageFinding = ({
      url,
      status,
      headers,
      contentType,
      body,
      depth
    }) => {
      const key = `page|${url}`;
      const length =
        typeof body === 'string' ? Buffer.byteLength(body, 'utf8') : 0;
      const evidence = `HTTP ${status}; GET ${url}; content-type=${contentType || '(none)'}; bytes=${length}; depth=${depth}.`;
      return addFinding(
        {
          id: `scan-page-${shortHash(url)}`,
          category: 'surface',
          kind: 'page',
          title: `Discovered page ${new URL(url).pathname || '/'}`,
          url,
          method: 'GET',
          status,
          depth,
          contentType,
          evidence,
          confidence: 'high',
          synthetic: false,
          source: 'scan',
          headers: sanitizeHeaders(headers),
          cookies: extractCookieFlags(headers)
        },
        key
      );
    };

    const addSurfaceFinding = ({
      url,
      method,
      params,
      formAction,
      contentType,
      evidence,
      fields
    }) => {
      const normalizedMethod =
        typeof method === 'string' && method.toUpperCase() === 'POST'
          ? 'POST'
          : 'GET';
      const uniqueParams = [...new Set(params.filter((name) => typeof name === 'string' && name !== ''))];
      const action = formAction || stripQuery(url);
      const key = `surface|${normalizedMethod}|${stripQuery(action)}|${[...uniqueParams]
        .sort()
        .join(',')}|${url.includes('?') ? 'query' : 'form'}|${fields ? 'fields' : ''}`;
      if (seenSurfaces.has(key)) {
        const existing = surfaceFindingsByKey.get(key);
        if (existing && contentType && !existing.contentType) {
          existing.contentType = contentType;
        }
        return false;
      }
      const surface = {
        id: `scan-surface-${shortHash(key)}`,
        category: 'surface',
        kind: 'input-surface',
        title: `${normalizedMethod} input surface ${new URL(action).pathname || '/'}`,
        url,
        method: normalizedMethod,
        params: uniqueParams,
        formAction: action,
        contentType,
        evidence,
        confidence: 'high',
        synthetic: false,
        source: 'scan'
      };
      if (Array.isArray(fields) && fields.length > 0) {
        surface.fields = fields.map((field) => ({ ...field }));
      }
      if (addFinding(surface, key)) {
        seenSurfaces.add(key);
        surfaceFindingsByKey.set(key, surface);
        surfaceCount += 1;
        return true;
      }
      return false;
    };

    const addQuerySurface = (url, contentType) => {
      const params = queryParamNames(url);
      if (params.length === 0) {
        return;
      }
      addSurfaceFinding({
        url,
        method: 'GET',
        params,
        formAction: stripQuery(url),
        contentType: contentType || '',
        evidence: `GET query parameter(s) discovered: ${params
          .map((name) => `"${name}"`)
          .join(', ')} on ${url}.`
      });
    };

    const enqueuePage = (url, depth) => {
      if (depth > MAX_CRAWL_DEPTH) {
        return;
      }
      if (seenUrls.has(url)) {
        return;
      }
      if (isAssetUrl(url) || isScriptUrl(url)) {
        return;
      }
      seenUrls.add(url);
      queue.push({ url, depth });
    };

    const addEndpointsFromCode = (code, sourceUrl, depth) => {
      for (const candidate of extractEndpointCandidates(code)) {
        const resolved = resolveSameOriginUrl(candidate, sourceUrl, origin);
        if (!resolved) {
          continue;
        }
        const parsed = new URL(resolved);
        const key = `endpoint|${parsed.pathname}`;
        if (addFinding(
          {
            id: `scan-endpoint-${shortHash(key)}`,
            category: 'surface',
            kind: 'endpoint',
            title: `Discovered endpoint path ${parsed.pathname}`,
            url: resolved,
            path: parsed.pathname,
            method: 'GET',
            evidence: `Endpoint-like path "${parsed.pathname}" extracted from JavaScript on ${sourceUrl}.`,
            confidence: 'medium',
            synthetic: false,
            source: 'scan'
          },
          key
        )) {
          endpointCount += 1;
          addQuerySurface(resolved, '');
          enqueuePage(resolved, Math.min(MAX_CRAWL_DEPTH, depth + 1));
        }
      }
    };

    const fetchScriptFile = async (scriptUrl, depth) => {
      if (scriptFilesFetched >= MAX_SCRIPT_FILES) {
        return;
      }
      if (seenScripts.has(scriptUrl)) {
        return;
      }
      if (requestsSent >= effectiveMaxRequests) {
        return;
      }
      seenScripts.add(scriptUrl);
      scriptFilesFetched += 1;
      requestsSent += 1;
      try {
        const response = await scanRequest(scriptUrl, {
          timeoutMs: effectiveTimeout,
          maxBytes: effectiveMaxBytes,
          insecureTls: insecureTls === true
        });
        const body = typeof response?.body === 'string' ? response.body : '';
        addEndpointsFromCode(body, scriptUrl, depth);
      } catch {
        probeErrors += 1;
      }
    };

    addQuerySurface(targetUrl, '');
    if (queryParamNames(targetUrl).length === 0) {
      addSurfaceFinding({
        url: targetUrl,
        method: 'GET',
        params: [],
        formAction: stripQuery(targetUrl),
        contentType: '',
        evidence: `Target root URL ${targetUrl} assumed as a GET input surface.`
      });
    }
    enqueuePage(targetUrl, 0);

    while (
      queue.length > 0 &&
      requestsSent < effectiveMaxRequests &&
      pagesFetched < effectiveMaxPages
    ) {
      const next = queue.shift();
      const pageUrl = next.url;
      requestsSent += 1;
      pagesFetched += 1;

      let response;
      try {
        response = await scanRequest(pageUrl, {
          timeoutMs: effectiveTimeout,
          maxBytes: effectiveMaxBytes,
          insecureTls: insecureTls === true
        });
      } catch {
        probeErrors += 1;
        continue;
      }

      const status = Number.isInteger(response?.status) ? response.status : 0;
      const headers = normalizeHeaders(response?.headers);
      const body =
        typeof response?.body === 'string'
          ? response.body
          : response?.body === undefined || response?.body === null
            ? ''
            : String(response.body);
      const contentType = headerValue(headers, 'content-type');

      addQuerySurface(pageUrl, contentType);
      addPageFinding({
        url: pageUrl,
        status,
        headers,
        contentType,
        body,
        depth: next.depth
      });

      if (status >= 200 && status < 400) {
        const html = looksLikeHtml(headers, body);
        for (const link of extractLinks(body, pageUrl, origin)) {
          addQuerySurface(link, '');
          if (!isAssetUrl(link) && !isScriptUrl(link)) {
            enqueuePage(link, next.depth + 1);
          }
        }

        for (const form of extractFormSurfaces(body, pageUrl, origin)) {
          addQuerySurface(form.formAction, contentType);
          addSurfaceFinding({
            url: form.url,
            method: form.method,
            params: form.params,
            formAction: form.formAction,
            contentType: 'application/x-www-form-urlencoded',
            fields: form.fields,
            evidence: `HTML form on ${pageUrl}: method=${form.method}; action=${form.formAction}; fields=${form.fields
              .map((field) => `${field.name}:${field.type}`)
              .join(', ')}.`
          });
        }

        if (html || /<script\b/i.test(body)) {
          const { scriptUrls, inlineCodes } = extractScriptDetails(
            body,
            pageUrl,
            origin
          );
          for (const code of inlineCodes) {
            addEndpointsFromCode(code, pageUrl, next.depth);
          }
          for (const scriptUrl of scriptUrls) {
            if (!queuedScripts.has(scriptUrl)) {
              queuedScripts.add(scriptUrl);
              await fetchScriptFile(scriptUrl, next.depth);
            }
          }
        }
      }
    }

    let summary = `Scan discovery completed ${requestsSent} HTTP request(s) on ${origin}; discovered ${pagesFetched} page(s), ${surfaceCount} input surface(s), and ${endpointCount} endpoint path(s); ${findings.length} surface finding(s).`;
    if (probeErrors > 0) {
      summary += ` ${probeErrors} request(s) failed without stopping discovery.`;
    }

    if (typeof aiAgent === 'function') {
      const rawStep = context?.step ?? {};
      const aiContext = {
        target: { url: targetUrl, origin },
        step: {
          id: typeof rawStep.id === 'string' && rawStep.id ? rawStep.id : 'routes',
          title:
            typeof rawStep.title === 'string' && rawStep.title
              ? rawStep.title
              : 'Route and asset inventory',
          description:
            typeof rawStep.description === 'string' ? rawStep.description : ''
        },
        observations: findings.map((finding) => ({
          url: finding.url,
          kind: finding.kind,
          title: finding.title,
          status: finding.status,
          evidence: finding.evidence
        }))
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
            if (findings.length >= effectiveMaxFindings) {
              break;
            }
            const normalized = normalizeAiFinding(aiResult.findings[index], {
              index,
              targetUrl,
              source: 'ai',
              defaultCategory: 'surface',
              defaultKind: 'ai',
              defaultSeverity: 'info',
              idPrefix: 'ai-scan'
            });
            if (!normalized || isDuplicateFinding(findings, normalized)) {
              continue;
            }
            findings.push(normalized);
          }
        }
      }
    }

    return {
      summary,
      findings,
      pages: pagesFetched,
      surfaces: surfaceCount,
      endpoints: endpointCount
    };
  };
}

export const createScanDiscoveryAgent = createDiscoveryAgent;
export const createScannerAgent = createDiscoveryAgent;
export default createDiscoveryAgent;
