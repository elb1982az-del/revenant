import { createHash } from 'node:crypto';
import {
  createDummyAgent,
  DEEPSEEK_ENDPOINT,
  DEFAULT_DEEPSEEK_MODEL
} from '../agents.js';
import { rawRequest as defaultRawRequest } from './http.js';
import { KALI_TOOL_NAMES, runKaliAdapter } from '../tools/kali-adapters.js';
import { createDiscoveryAgent } from './scanner.js';
import {
  portScan as defaultPortScan,
  dnsLookup as defaultDnsLookup,
  networkRecon,
  createNetworkReportAgent,
  NETWORK_SCAN_TYPES
} from '../net/recon.js';

export const DEFAULT_MAX_TOOL_CALLS = Infinity;
export const AI_HTTP_TIMEOUT_MS = 0;
export const AI_MAX_RESPONSE_BYTES = Infinity;
export const AI_MAX_REQUEST_BODY_BYTES = Infinity;
export const AI_MAX_REDIRECTS = Infinity;

export const AI_SYSTEM_PROMPT =
  'You are an autonomous web application security assessment agent authorized to test the target. Use the provided tools to make real HTTP requests and find real vulnerabilities (injection, XSS, auth bypass/IDOR, exposed secrets/files, misconfiguration, security headers/cookies, open redirects, etc.). For host, IP, or CIDR network targets also use network_scan and dns_lookup to observe DNS records, open ports, and services. Report only findings supported by actual tool output; include exact evidence. Do not mark findings synthetic. Explore the target, test its parameters, forms, and endpoints with the tools, and call finish_scan when done. Use the kali_tool adapter (nikto, sqlmap, whatweb, wpscan, ffuf, gobuster, dirb, hydra, nuclei, subfinder, httpx, katana, dnsx, tlsx, amass, masscan, searchsploit, msfconsole) when it helps; tool findings are only returned/recorded when the raw tool output reproduces the proof on a second run.';

const AI_TOOLS = [
  {
    type: 'function',
    function: {
      name: 'http_request',
      description:
        'Send a real HTTP or HTTPS request to any host (full URL or path relative to the target origin) and return the status, headers, and body.',
      parameters: {
        type: 'object',
        properties: {
          method: {
            type: 'string',
            description: 'HTTP method such as GET, HEAD, POST, PUT, PATCH, DELETE, or OPTIONS. Defaults to GET.'
          },
          url: {
            type: 'string',
            description: 'A full http(s) URL or a path relative to the target origin.'
          },
          headers: {
            type: 'object',
            description: 'Optional request headers.',
            additionalProperties: { type: 'string' }
          },
          body: {
            type: 'string',
            description: 'Optional request body string.'
          }
        },
        required: ['url']
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'network_scan',
      description:
        'Run a bounded nmap scan via execFile against a host, IP, or CIDR and return observed open ports/services as findings. Defaults to the target host.',
      parameters: {
        type: 'object',
        properties: {
          host: {
            type: 'string',
            description: 'Host, IP, or CIDR to scan. Defaults to the target host.'
          },
          scan_type: {
            type: 'string',
            enum: Object.keys(NETWORK_SCAN_TYPES),
            description: 'Scan profile: quick, standard, full, or stealth. Defaults to quick.'
          }
        }
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'dns_lookup',
      description:
        'Resolve DNS records for a host using dig when available (falling back to dns.promises) and return observed record findings. Defaults to the target host.',
      parameters: {
        type: 'object',
        properties: {
          host: {
            type: 'string',
            description: 'Hostname to resolve. Defaults to the target host.'
          }
        }
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'kali_tool',
      description:
        'Run one installed Kali tool adapter (nikto, sqlmap, whatweb, wpscan, ffuf, gobuster, dirb, hydra, nuclei, subfinder, httpx, katana, dnsx, tlsx, amass, masscan, searchsploit, msfconsole) after plan approval. The adapter runs the tool twice with bounded execFile arguments and returns only findings whose proof matches the raw tool output on BOTH runs, with raw evidence attached.',
      parameters: {
        type: 'object',
        properties: {
          tool: {
            type: 'string',
            enum: [...KALI_TOOL_NAMES],
            description: 'Kali tool adapter name.'
          },
          target: {
            type: 'string',
            description: 'Optional URL or host to target. Defaults to the assessment target.'
          },
          username: { type: 'string', description: 'Optional username for hydra.' },
          password: { type: 'string', description: 'Optional password for hydra.' },
          userlist: { type: 'string', description: 'Optional userlist file for hydra.' },
          passwordlist: { type: 'string', description: 'Optional passwordlist file for hydra.' },
          service: { type: 'string', description: 'Optional hydra service string (default http-get).' },
          query: { type: 'string', description: 'Optional query for searchsploit/msfconsole.' },
          timeoutMs: { type: 'number', description: 'Optional bounded timeout in ms.' }
        },
        required: ['tool']
      }
    }
  },
  {
    type: 'function',
    function: {
      name: 'finish_scan',
      description:
        'Finish the assessment and return a summary plus observed findings. Call this when the scan is complete.',
      parameters: {
        type: 'object',
        properties: {
          summary: {
            type: 'string',
            description: 'Summary of what was tested and observed.'
          },
          findings: {
            type: 'array',
            items: {
              type: 'object',
              properties: {
                title: { type: 'string' },
                severity: { type: 'string' },
                description: { type: 'string' },
                evidence: { type: 'string' },
                url: { type: 'string' },
                method: { type: 'string' },
                status: { type: 'number' },
                verified: { type: 'boolean' }
              },
              required: ['title', 'severity', 'description', 'evidence']
            }
          }
        },
        required: ['summary', 'findings']
      }
    }
  }
];

const VALID_SEVERITIES = new Set([
  'critical',
  'high',
  'medium',
  'low',
  'info'
]);

function shortHash(value) {
  return createHash('sha256').update(String(value)).digest('hex').slice(0, 12);
}

function toNumber(value) {
  if (typeof value === 'number') {
    return value;
  }
  if (typeof value === 'string' && value.trim() !== '') {
    return Number(value.trim());
  }
  return Number.NaN;
}

function normalizePositiveInt(value, fallback) {
  if (value === undefined || value === null || value === '') {
    return fallback;
  }
  if (value === Infinity || value === 'Infinity') {
    return Infinity;
  }
  const parsed = toNumber(value);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return fallback;
  }
  return Math.floor(parsed);
}

function normalizeNonNegativeInt(value, fallback) {
  if (value === undefined || value === null || value === '') {
    return fallback;
  }
  if (value === Infinity || value === 'Infinity') {
    return Infinity;
  }
  const parsed = toNumber(value);
  if (!Number.isFinite(parsed) || parsed < 0) {
    return fallback;
  }
  return Math.floor(parsed);
}

function normalizeTimeout(value, fallback) {
  if (value === undefined || value === null || value === '') {
    return fallback;
  }
  if (value === Infinity || value === 'Infinity') {
    return fallback;
  }
  const parsed = toNumber(value);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return 0;
  }
  return Math.floor(parsed);
}

function normalizeSizeLimit(value, fallback) {
  if (value === undefined || value === null || value === '') {
    return fallback;
  }
  if (value === Infinity || value === 'Infinity') {
    return Infinity;
  }
  const parsed = toNumber(value);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return Infinity;
  }
  return Math.floor(parsed);
}

function readEnvValue(env, name) {
  if (env && typeof env === 'object' && env[name] !== undefined) {
    return env[name];
  }
  if (
    typeof process !== 'undefined' &&
    process.env &&
    process.env[name] !== undefined
  ) {
    return process.env[name];
  }
  return undefined;
}

function normalizeSeverity(value) {
  if (typeof value !== 'string') {
    return 'medium';
  }
  const normalized = value.trim().toLowerCase();
  return VALID_SEVERITIES.has(normalized) ? normalized : 'medium';
}

function evidenceToString(value) {
  if (typeof value === 'string') {
    return value;
  }
  if (value === undefined || value === null) {
    return '';
  }
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

function redactCookieValue(value) {
  const text = String(value);
  const parts = text.split(';');
  const pair = parts[0] ?? '';
  const equalsIndex = pair.indexOf('=');
  if (equalsIndex <= 0) {
    return text;
  }
  const name = pair.slice(0, equalsIndex).trim();
  const attributes = parts.slice(1).join(';');
  return `${name}=[REDACTED]${attributes ? `;${attributes}` : ''}`;
}

/**
 * Redact obvious secrets (cookie values, auth headers, password/token fields)
 * from text that is stored in findings or state. Tool output sent back to the
 * model is not passed through this function.
 */
export function redactSensitiveText(value) {
  if (value === undefined || value === null) {
    return '';
  }
  let text = typeof value === 'string' ? value : String(value);

  text = text.replace(
    /((?:set-cookie|cookie)["']?\s*[:=]\s*\[?\s*["']?)([^"'\r\n\]]+)/gi,
    (_match, prefix, cookieValue) => `${prefix}${redactCookieValue(cookieValue)}`
  );

  text = text.replace(
    /(authorization["']?\s*[:=]\s*["']?(?:bearer|basic)?\s*)([A-Za-z0-9._~+/=-]{4,})/gi,
    '$1[REDACTED]'
  );

  text = text.replace(
    /(\b[A-Za-z0-9_.-]*(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|session[_-]?token|refresh[_-]?token|private[_-]?key|credential)[A-Za-z0-9_.-]*\s*["']?\s*[:=]\s*["']?)([^"'\s,;}]+)/gi,
    '$1[REDACTED]'
  );

  text = text.replace(
    /((?:^|[^A-Za-z0-9_-])(?:session|sessionid|sid|jwt|auth|token)=)([^;\s"',}]+)/gi,
    '$1[REDACTED]'
  );

  return text;
}

function normalizeFinding(rawFinding, targetUrl, targetOrigin, index) {
  const finding =
    rawFinding && typeof rawFinding === 'object' && !Array.isArray(rawFinding)
      ? rawFinding
      : {};

  const rawTitle =
    typeof finding.title === 'string' && finding.title.trim() !== ''
      ? finding.title.trim()
      : `AI finding ${index + 1}`;
  const title = rawTitle;
  const description =
    typeof finding.description === 'string' ? finding.description : '';
  const evidence = evidenceToString(finding.evidence);

  let url = '';
  if (typeof finding.url === 'string' && finding.url.trim() !== '') {
    const candidate = finding.url.trim();
    try {
      const parsed = new URL(candidate, `${targetOrigin}/`);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        url = parsed.href;
      } else {
        url = candidate;
      }
    } catch {
      url = candidate;
    }
  }
  if (url === '') {
    url = targetUrl;
  }

  const method =
    typeof finding.method === 'string' && finding.method.trim() !== ''
      ? finding.method.trim().toUpperCase()
      : 'GET';

  let status = 0;
  if (Number.isInteger(finding.status)) {
    status = finding.status;
  } else if (
    typeof finding.status === 'string' &&
    /^\d{3}$/.test(finding.status.trim())
  ) {
    status = Number.parseInt(finding.status.trim(), 10);
  }

  const id = `ai-${shortHash(
    `${title}|${url}|${method}|${description}|${evidence}|${index}`
  )}`;

  return {
    id,
    category: 'exploit',
    kind: 'confirmed',
    title,
    severity: normalizeSeverity(finding.severity),
    description,
    evidence,
    url,
    method,
    status,
    synthetic: false,
    source: 'ai',
    confirmed: true,
    // Never trust an AI/model verified claim; only raw two-request proof can verify.
    verified: null,
    verification: null
  };
}

function collectSurfaceFindings(context) {
  const surface = [];
  for (const prerequisite of Array.isArray(context?.prerequisites)
    ? context.prerequisites
    : []) {
    if (!prerequisite || !Array.isArray(prerequisite.findings)) {
      continue;
    }
    for (const finding of prerequisite.findings) {
      if (
        !finding ||
        typeof finding !== 'object' ||
        Array.isArray(finding) ||
        finding.synthetic === true
      ) {
        continue;
      }
      const entry = {};
      for (const field of [
        'id',
        'title',
        'category',
        'kind',
        'endpointType',
        'url',
        'method',
        'status',
        'params',
        'formAction',
        'contentType',
        'evidence'
      ]) {
        if (finding[field] !== undefined) {
          entry[field] = finding[field];
        }
      }
      surface.push(entry);
    }
  }
  return surface;
}

function parseToolCallArguments(toolCall) {
  const raw = toolCall?.function?.arguments;
  if (raw === undefined || raw === null || raw === '') {
    return {};
  }
  if (typeof raw === 'object') {
    return raw;
  }
  if (typeof raw !== 'string') {
    return null;
  }
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? parsed
      : null;
  } catch {
    return null;
  }
}

export function createAiReportAgent({
  apiKey,
  model,
  insecureTls = false,
  fetchImpl,
  endpoint,
  maxToolCalls,
  maxIterations,
  timeoutMs,
  maxBytes,
  maxBodyBytes,
  maxRedirects,
  httpRequestImpl,
  toolConcurrency,
  portScanImpl,
  dnsLookupImpl,
  networkScanImpl,
  execFileImpl,
  dnsPromises,
  now,
  env
} = {}) {
  if (typeof apiKey !== 'string' || apiKey.trim() === '') {
    const error = new Error(
      'DEEPSEEK_API_KEY is missing. Set it in /opt/revenant/.env or the environment.'
    );
    error.code = 'CONFIG_ERROR';
    throw error;
  }

  const key = apiKey.trim();
  const selectedModel =
    typeof model === 'string' && model.trim() !== ''
      ? model.trim()
      : DEFAULT_DEEPSEEK_MODEL;
  const doFetch = fetchImpl ?? globalThis.fetch;
  if (typeof doFetch !== 'function') {
    const error = new Error('No fetch implementation is available for DeepSeek.');
    error.code = 'CONFIG_ERROR';
    throw error;
  }
  const requestEndpoint = endpoint ?? DEEPSEEK_ENDPOINT;
  const envMaxTools = readEnvValue(env, 'REVENANT_AI_MAX_TOOLS');
  const effectiveMaxToolCalls = normalizePositiveInt(
    maxToolCalls ?? envMaxTools,
    DEFAULT_MAX_TOOL_CALLS
  );
  const effectiveMaxIterations = normalizePositiveInt(
    maxIterations,
    Infinity
  );
  const rawToolConcurrency = normalizePositiveInt(
    toolConcurrency ?? readEnvValue(env, 'REVENANT_AI_TOOL_CONCURRENCY'),
    4
  );
  const effectiveToolConcurrency = Math.max(
    1,
    Math.min(8, Number.isFinite(rawToolConcurrency) ? rawToolConcurrency : 8)
  );
  const envTimeout = readEnvValue(env, 'REVENANT_AI_TIMEOUT_MS');
  const envMaxBytes = readEnvValue(env, 'REVENANT_AI_MAX_RESPONSE_BYTES');
  const envMaxBodyBytes =
    readEnvValue(env, 'REVENANT_AI_MAX_REQUEST_BODY_BYTES') ??
    readEnvValue(env, 'REVENANT_AI_MAX_BODY_BYTES');
  const envMaxRedirects = readEnvValue(env, 'REVENANT_AI_MAX_REDIRECTS');
  const effectiveTimeout = normalizeTimeout(
    timeoutMs ?? envTimeout,
    AI_HTTP_TIMEOUT_MS
  );
  const effectiveMaxBytes = normalizeSizeLimit(
    maxBytes ?? envMaxBytes,
    AI_MAX_RESPONSE_BYTES
  );
  const effectiveMaxBodyBytes = normalizeSizeLimit(
    maxBodyBytes ?? envMaxBodyBytes,
    AI_MAX_REQUEST_BODY_BYTES
  );
  const effectiveMaxRedirects = normalizeNonNegativeInt(
    maxRedirects ?? envMaxRedirects,
    AI_MAX_REDIRECTS
  );
  const httpRequest =
    typeof httpRequestImpl === 'function' ? httpRequestImpl : defaultRawRequest;

  const nowMs =
    typeof now === 'function'
      ? () => {
          const value = now();
          if (typeof value === 'number') {
            return value;
          }
          if (value instanceof Date) {
            return value.getTime();
          }
          if (typeof value === 'string') {
            const parsed = Date.parse(value);
            return Number.isNaN(parsed) ? Date.now() : parsed;
          }
          return Date.now();
        }
      : () => Date.now();
  const startedAtMs = nowMs();

  async function callModel(messages, { toolChoice = 'auto' } = {}) {
    const body = {
      model: selectedModel,
      messages,
      tools: AI_TOOLS,
      tool_choice: toolChoice,
      temperature: 0.2
    };

    let response;
    try {
      response = await doFetch(requestEndpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${key}`
        },
        body: JSON.stringify(body)
      });
    } catch (error) {
      const message =
        error && typeof error.message === 'string' ? error.message : 'fetch failed';
      throw new Error(`DeepSeek API request failed: ${message}`);
    }

    if (!response || !response.ok) {
      const status =
        response && response.status !== undefined ? response.status : 'unknown';
      throw new Error(`DeepSeek API request failed with status ${status}.`);
    }

    let data;
    try {
      data = await response.json();
    } catch {
      throw new Error('DeepSeek API response was not valid JSON.');
    }

    const message = data?.choices?.[0]?.message;
    if (!message || typeof message !== 'object' || Array.isArray(message)) {
      throw new Error('DeepSeek response did not include a message.');
    }
    return { message, usage: data?.usage ?? null };
  }

  return async function aiReportAgent(context) {
    const rawTarget = context?.target ?? {};
    const isHostContext =
      rawTarget.kind === 'host' ||
      (typeof rawTarget.host === 'string' &&
        typeof rawTarget.url !== 'string' &&
        typeof rawTarget.origin !== 'string');

    if (isHostContext) {
      const networkReport = createNetworkReportAgent();
      const result = await networkReport(context);
      return {
        ...result,
        aiTrace: [],
        telemetry: {
          iterations: 0,
          toolCalls: 0,
          elapsedMs: Math.max(0, nowMs() - startedAtMs),
          tokens: { prompt: 0, completion: 0, total: 0 }
        }
      };
    }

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
      throw new Error('AI report agent requires a valid target URL or origin.');
    }

    let defaultTargetHost = '';
    try {
      defaultTargetHost = new URL(targetUrl).hostname.replace(/^\[|\]$/g, '');
    } catch {
      defaultTargetHost = '';
    }

    const discoveredSurface = collectSurfaceFindings(context);
    const messages = [
      { role: 'system', content: AI_SYSTEM_PROMPT },
      {
        role: 'user',
        content: JSON.stringify({
          target: { url: targetUrl, origin: targetOrigin },
          discoveredSurface
        })
      }
    ];

    let toolCallsUsed = 0;
    let iterations = 0;
    let finished = false;
    let finishScanCalled = false;
    let finalizationCalled = false;
    let finishSummary = '';
    let finalFindings = [];
    const kaliVerifiedFindings = [];
    const kaliVerificationRecords = [];
    const aiTrace = [];
    const traceLimit = 200;
    const tokenTotals = { prompt: 0, completion: 0, total: 0 };
    const stepId =
      typeof context?.step?.id === 'string' && context.step.id !== ''
        ? context.step.id
        : undefined;

    const elapsedMs = () => Math.max(0, nowMs() - startedAtMs);

    function pushTrace(entry) {
      aiTrace.push({
        at: new Date(nowMs()).toISOString(),
        ...(stepId ? { stepId } : {}),
        ...entry
      });
      if (aiTrace.length > traceLimit) {
        aiTrace.splice(0, aiTrace.length - traceLimit);
      }
    }

    function truncateText(value, max) {
      const text = String(value ?? '');
      if (text.length <= max) {
        return text;
      }
      return `${text.slice(0, Math.max(0, max - 3))}...`;
    }

    function accumulateUsage(usage) {
      if (!usage || typeof usage !== 'object') {
        return;
      }
      const prompt = Number.isFinite(usage.prompt_tokens)
        ? usage.prompt_tokens
        : 0;
      const completion = Number.isFinite(usage.completion_tokens)
        ? usage.completion_tokens
        : 0;
      const total = Number.isFinite(usage.total_tokens)
        ? usage.total_tokens
        : prompt + completion;
      tokenTotals.prompt += prompt;
      tokenTotals.completion += completion;
      tokenTotals.total += total;
    }

    async function executeHttpRequest(args) {
      if (!args || typeof args !== 'object' || Array.isArray(args)) {
        return { error: 'http_request arguments must be an object.' };
      }
      if (typeof args.url !== 'string' || args.url.trim() === '') {
        return { error: 'http_request requires a non-empty url string.' };
      }

      let resolvedUrl;
      try {
        resolvedUrl = new URL(args.url.trim(), `${targetOrigin}/`);
      } catch {
        return { error: `Invalid URL: ${args.url}` };
      }
      if (resolvedUrl.protocol !== 'http:' && resolvedUrl.protocol !== 'https:') {
        return { error: 'Only http:// and https:// URLs are allowed.' };
      }

      let headers;
      if (args.headers !== undefined && args.headers !== null) {
        if (
          typeof args.headers !== 'object' ||
          Array.isArray(args.headers)
        ) {
          return { error: 'http_request headers must be an object.' };
        }
        headers = { ...args.headers };
      }

      let body;
      if (args.body !== undefined && args.body !== null) {
        if (typeof args.body !== 'string') {
          return { error: 'http_request body must be a string.' };
        }
        body = args.body;
      }

      const method =
        typeof args.method === 'string' && args.method.trim() !== ''
          ? args.method.trim().toUpperCase()
          : 'GET';

      try {
        const response = await httpRequest(resolvedUrl.href, {
          method,
          ...(headers !== undefined ? { headers } : {}),
          ...(body !== undefined ? { body } : {}),
          timeoutMs: effectiveTimeout,
          maxBytes: effectiveMaxBytes,
          maxBodyBytes: effectiveMaxBodyBytes,
          insecureTls: insecureTls === true,
          maxRedirects: effectiveMaxRedirects
        });
        return {
          status: Number.isInteger(response?.status) ? response.status : 0,
          headers:
            response?.headers &&
            typeof response.headers === 'object' &&
            !Array.isArray(response.headers)
              ? response.headers
              : {},
          body:
            typeof response?.body === 'string'
              ? response.body
              : response?.body === undefined || response?.body === null
                ? ''
                : String(response.body)
        };
      } catch (error) {
        return {
          error: error instanceof Error ? error.message : String(error)
        };
      }
    }

    function executeFinishScan(args) {
      if (!args || typeof args !== 'object' || Array.isArray(args)) {
        return { result: { error: 'finish_scan arguments must be an object.' }, ok: false };
      }
      if (args.findings !== undefined && !Array.isArray(args.findings)) {
        return { result: { error: 'finish_scan findings must be an array.' }, ok: false };
      }
      const summary =
        typeof args.summary === 'string' ? args.summary : '';
      const rawFindings = Array.isArray(args.findings) ? args.findings : [];
      finalFindings = rawFindings
        .filter(
          (finding) =>
            finding && typeof finding === 'object' && !Array.isArray(finding)
        )
        .map((finding, index) =>
          normalizeFinding(finding, targetUrl, targetOrigin, index)
        );
      finishSummary = summary;
      return {
        result: { ok: true, summary, findingsCount: finalFindings.length },
        ok: true
      };
    }

    function resolveToolHost(value) {
      if (value === undefined || value === null || value === '') {
        return defaultTargetHost;
      }
      if (typeof value !== 'string') {
        return null;
      }
      return value.trim();
    }

    async function executeNetworkScan(args) {
      if (!args || typeof args !== 'object' || Array.isArray(args)) {
        return { error: 'network_scan arguments must be an object.' };
      }
      const host = resolveToolHost(args.host);
      if (!host) {
        return { error: 'network_scan requires a valid host string.' };
      }
      const scanTypeRaw =
        args.scan_type ?? args.scanType ?? 'quick';
      const scanType =
        typeof scanTypeRaw === 'string' && scanTypeRaw.trim() !== ''
          ? scanTypeRaw.trim().toLowerCase()
          : 'quick';
      if (!NETWORK_SCAN_TYPES[scanType]) {
        return {
          error: `Unknown scan type: ${scanType} (expected quick, standard, full, or stealth).`
        };
      }
      const options = {
        scanType,
        ...(typeof execFileImpl === 'function' ? { execFileImpl } : {})
      };
      let result;
      try {
        if (typeof networkScanImpl === 'function') {
          result = await networkScanImpl(host, options);
        } else if (typeof portScanImpl === 'function') {
          result = await portScanImpl(host, options);
        } else {
          result = await defaultPortScan(host, options);
        }
      } catch (error) {
        return {
          host,
          scanType,
          available: false,
          findings: [],
          error: error instanceof Error ? error.message : String(error)
        };
      }
      const output = typeof result?.output === 'string' ? result.output : '';
      return {
        host: typeof result?.host === 'string' ? result.host : host,
        scanType: typeof result?.scanType === 'string' ? result.scanType : scanType,
        available: result?.available !== false,
        error: typeof result?.error === 'string' ? result.error : null,
        findings: Array.isArray(result?.findings) ? result.findings : [],
        output: truncateText(output, 4000)
      };
    }

    async function executeDnsLookup(args) {
      if (!args || typeof args !== 'object' || Array.isArray(args)) {
        return { error: 'dns_lookup arguments must be an object.' };
      }
      const host = resolveToolHost(args.host);
      if (!host) {
        return { error: 'dns_lookup requires a valid host string.' };
      }
      const options = {
        ...(typeof execFileImpl === 'function' ? { execFileImpl } : {}),
        ...(dnsPromises !== undefined ? { dnsPromises } : {})
      };
      let result;
      try {
        if (typeof dnsLookupImpl === 'function') {
          result = await dnsLookupImpl(host, options);
        } else {
          result = await defaultDnsLookup(host, options);
        }
      } catch (error) {
        return {
          host,
          available: false,
          records: [],
          findings: [],
          error: error instanceof Error ? error.message : String(error)
        };
      }
      return {
        host: typeof result?.host === 'string' ? result.host : host,
        available: result?.available !== false,
        records: Array.isArray(result?.records) ? result.records : [],
        findings: Array.isArray(result?.findings) ? result.findings : [],
        error: typeof result?.error === 'string' ? result.error : null
      };
    }

    async function executeKaliTool(args) {
      if (!args || typeof args !== 'object' || Array.isArray(args)) {
        return { error: 'kali_tool arguments must be an object.' };
      }
      const tool = String(args.tool || '').trim().toLowerCase();
      if (!KALI_TOOL_NAMES.includes(tool)) {
        return {
          error: `Unknown Kali tool adapter: ${tool || '(missing)'}. Available: ${KALI_TOOL_NAMES.join(', ')}`
        };
      }
      let targetValue = { url: targetUrl };
      if (typeof args.target === 'string' && args.target.trim() !== '') {
        const raw = args.target.trim();
        if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
          try {
            const parsed = new URL(raw);
            if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
              return { error: 'kali_tool target must be http:// or https://.' };
            }
            targetValue = { url: parsed.href };
          } catch {
            return { error: `Invalid Kali tool target URL: ${raw}` };
          }
        } else {
          targetValue = { host: raw.replace(/^\[|\]$/g, '') };
        }
      }
      const options = {};
      for (const key of ['username', 'password', 'userlist', 'passwordlist', 'service', 'query']) {
        if (typeof args[key] === 'string' && args[key].trim() !== '') options[key] = args[key];
      }
      if (Number.isFinite(Number(args.timeoutMs)) && Number(args.timeoutMs) >= 500) {
        options.timeoutMs = Math.min(Number(args.timeoutMs), 90000);
      }
      if (typeof execFileImpl === 'function') options.execFileImpl = execFileImpl;
      let result;
      try {
        result = await runKaliAdapter(tool, targetValue, options);
      } catch (error) {
        return {
          tool,
          error: error instanceof Error ? error.message : String(error),
          findings: []
        };
      }
      for (const finding of result.findings || []) {
        const already = kaliVerifiedFindings.some(
          (item) => item.id === finding.id || item.title === finding.title
        );
        if (!already) kaliVerifiedFindings.push(finding);
        if (finding.verification) {
          kaliVerificationRecords.push({
            id: `verify-${finding.id}`,
            findingId: finding.id,
            tool: tool,
            ...finding.verification
          });
        }
      }
      return {
        tool,
        available: result.available !== false,
        skipped: result.skipped === true,
        reason: result.reason || null,
        error: result.error || null,
        runs: result.runs || 0,
        findings: (result.findings || []).map((finding) => ({
          id: finding.id,
          title: finding.title,
          severity: finding.severity,
          description: finding.description,
          evidence: finding.evidence,
          verified: true,
          verification: { attempts: 2, reproduced: true }
        })),
        dropped: (result.dropped || []).slice(0, 10),
        output: truncateText(result.output || '', 4000)
      };
    }

    async function runToolBatch(toolCalls, iteration) {
      const slots = [];
      let skipped = false;
      for (const toolCall of toolCalls) {
        const name =
          typeof toolCall.function?.name === 'string'
            ? toolCall.function.name
            : typeof toolCall.name === 'string'
              ? toolCall.name
              : '';
        if (name !== 'finish_scan' && toolCallsUsed >= effectiveMaxToolCalls) {
          skipped = true;
          break;
        }
        const args = parseToolCallArguments(toolCall);
        if (name !== 'finish_scan') {
          toolCallsUsed += 1;
        }
        const callId =
          typeof toolCall.id === 'string' && toolCall.id !== ''
            ? toolCall.id
            : `call-${toolCallsUsed}`;
        slots.push({
          tc: toolCall,
          name,
          args,
          callId,
          argsPreview: truncateText(
            args === null
              ? '<invalid JSON>'
              : redactSensitiveText(JSON.stringify(args)),
            240
          )
        });
      }

      const results = new Array(slots.length);
      let nextIndex = 0;

      async function worker() {
        while (true) {
          const index = nextIndex;
          nextIndex += 1;
          if (index >= slots.length) {
            return;
          }
          const slot = slots[index];
          const startMs = nowMs();
          pushTrace({
            type: 'tool_call',
            iteration,
            tool: slot.name,
            name: slot.name,
            callId: slot.callId,
            args: slot.argsPreview,
            argsTruncated: slot.argsPreview.endsWith('...')
          });

          let result;
          let finishOk = false;
          try {
            if (slot.args === null) {
              result = { error: 'Invalid JSON tool arguments.' };
            } else if (slot.name === 'http_request') {
              result = await executeHttpRequest(slot.args);
            } else if (slot.name === 'finish_scan') {
              const outcome = executeFinishScan(slot.args);
              result = outcome.result;
              finishOk = outcome.ok;
            } else if (slot.name === 'network_scan') {
              result = await executeNetworkScan(slot.args);
            } else if (slot.name === 'dns_lookup') {
              result = await executeDnsLookup(slot.args);
            } else if (slot.name === 'kali_tool') {
              result = await executeKaliTool(slot.args);
            } else {
              result = { error: `Unknown tool: ${slot.name || '(missing name)'}` };
            }
          } catch (error) {
            result = {
              error: error instanceof Error ? error.message : String(error)
            };
          }

          let serialized;
          try {
            serialized = JSON.stringify(result);
          } catch {
            serialized = String(result);
          }
          if (serialized === undefined) {
            serialized = 'null';
          }
          const status =
            result &&
            typeof result === 'object' &&
            typeof result.error === 'string' &&
            result.error !== ''
              ? 'error'
              : 'ok';
          pushTrace({
            type: 'tool_result',
            iteration,
            tool: slot.name,
            name: slot.name,
            callId: slot.callId,
            status,
            durationMs: Math.max(0, nowMs() - startMs),
            resultPreview: truncateText(
              redactSensitiveText(serialized),
              300
            ),
            resultTruncated: serialized.length > 300
          });

          results[index] = { slot, result, finishOk };
        }
      }

      const workerCount = Math.min(effectiveToolConcurrency, slots.length);
      const workers = [];
      for (let index = 0; index < workerCount; index += 1) {
        workers.push(worker());
      }
      await Promise.all(workers);

      for (const entry of results) {
        if (!entry) {
          continue;
        }
        const { slot, result, finishOk } = entry;
        if (slot.name === 'finish_scan' && finishOk) {
          finishScanCalled = true;
          finished = true;
        }
        messages.push({
          role: 'tool',
          tool_call_id: slot.callId,
          ...(slot.name !== '' ? { name: slot.name } : {}),
          content: JSON.stringify(result)
        });
      }
      return { skipped };
    }

    function parseContentFindings(content) {
      if (typeof content !== 'string' || content.trim() === '') {
        return false;
      }
      try {
        const parsed = JSON.parse(content);
        if (
          parsed &&
          typeof parsed === 'object' &&
          !Array.isArray(parsed) &&
          Array.isArray(parsed.findings)
        ) {
          const rawFindings = parsed.findings.filter(
            (finding) =>
              finding && typeof finding === 'object' && !Array.isArray(finding)
          );
          finalFindings = rawFindings.map((finding, index) =>
            normalizeFinding(finding, targetUrl, targetOrigin, index)
          );
          finishSummary =
            typeof parsed.summary === 'string' ? parsed.summary : content;
          finished = true;
          return true;
        }
      } catch {
        // Treat non-JSON content as a plain summary below.
      }
      return false;
    }

    while (
      !finished &&
      toolCallsUsed < effectiveMaxToolCalls &&
      iterations < effectiveMaxIterations
    ) {
      iterations += 1;
      const { message, usage } = await callModel(messages);
      accumulateUsage(usage);
      const toolCalls = Array.isArray(message.tool_calls)
        ? message.tool_calls.filter(
            (toolCall) => toolCall && typeof toolCall === 'object'
          )
        : [];

      pushTrace({
        type: 'agent_step',
        iteration: iterations,
        phase: 'model_response',
        toolCallCount: toolCalls.length,
        elapsedMs: elapsedMs()
      });

      const assistantMessage = {
        role: 'assistant',
        content: typeof message.content === 'string' ? message.content : ''
      };
      if (toolCalls.length > 0) {
        assistantMessage.tool_calls = toolCalls;
      }
      messages.push(assistantMessage);

      if (toolCalls.length === 0) {
        const content =
          typeof message.content === 'string' ? message.content.trim() : '';
        if (content !== '') {
          if (!parseContentFindings(content)) {
            finishSummary = content;
            finished = true;
          }
        } else {
          finished = true;
        }
        break;
      }

      const { skipped } = await runToolBatch(toolCalls, iterations);
      if (finished || skipped) {
        break;
      }
    }

    if (!finishScanCalled) {
      finalizationCalled = true;
      const finalMessages = [
        ...messages,
        {
          role: 'user',
          content:
            'Provide your final result now by calling finish_scan with a concise summary and the observed findings.'
        }
      ];
      pushTrace({
        type: 'agent_step',
        iteration: iterations + 1,
        phase: 'finalization',
        elapsedMs: elapsedMs()
      });
      try {
        const { message, usage } = await callModel(finalMessages, {
          toolChoice: { type: 'function', function: { name: 'finish_scan' } }
        });
        accumulateUsage(usage);
        const toolCalls = Array.isArray(message.tool_calls)
          ? message.tool_calls.filter(
              (toolCall) => toolCall && typeof toolCall === 'object'
            )
          : [];
        const finishCall = toolCalls.find((toolCall) => {
          const name =
            typeof toolCall.function?.name === 'string'
              ? toolCall.function.name
              : typeof toolCall.name === 'string'
                ? toolCall.name
                : '';
          return name === 'finish_scan';
        });
        let handled = false;
        if (finishCall) {
          const args = parseToolCallArguments(finishCall);
          pushTrace({
            type: 'tool_call',
            iteration: iterations + 1,
            phase: 'finalization',
            tool: 'finish_scan',
            name: 'finish_scan',
            callId:
              typeof finishCall.id === 'string' && finishCall.id !== ''
                ? finishCall.id
                : 'call-final-finish',
            args: truncateText(
              args === null
                ? '<invalid JSON>'
                : redactSensitiveText(JSON.stringify(args)),
              240
            ),
            argsTruncated: false
          });
          if (args !== null) {
            const outcome = executeFinishScan(args);
            pushTrace({
              type: 'tool_result',
              iteration: iterations + 1,
              phase: 'finalization',
              tool: 'finish_scan',
              name: 'finish_scan',
              callId:
                typeof finishCall.id === 'string' && finishCall.id !== ''
                  ? finishCall.id
                  : 'call-final-finish',
              status: outcome.ok ? 'ok' : 'error',
              durationMs: 0,
              resultPreview: truncateText(JSON.stringify(outcome.result), 300),
              resultTruncated: false
            });
            if (outcome.ok) {
              finishScanCalled = true;
              finished = true;
              handled = true;
            }
          }
        }
        if (!handled) {
          const content =
            typeof message.content === 'string' ? message.content.trim() : '';
          if (content !== '') {
            if (!parseContentFindings(content) && finishSummary.trim() === '') {
              finishSummary = content;
            }
          }
        }
        pushTrace({
          type: 'agent_step',
          iteration: iterations + 1,
          phase: 'finalization_complete',
          handled,
          elapsedMs: elapsedMs()
        });
      } catch (error) {
        pushTrace({
          type: 'agent_step',
          iteration: iterations + 1,
          phase: 'finalization_error',
          error: error instanceof Error ? error.message : String(error),
          elapsedMs: elapsedMs()
        });
      }
    }

    let summary = finishSummary;
    if (summary.trim() === '') {
      if (finished) {
        summary = `AI agent completed ${toolCallsUsed} tool call(s) and reported ${finalFindings.length} finding(s).`;
      } else if (Number.isFinite(effectiveMaxToolCalls)) {
        summary = `AI agent reached the maximum of ${effectiveMaxToolCalls} tool call(s) before calling finish_scan.`;
        finalFindings = [];
      } else {
        summary = `AI agent reached the maximum of ${effectiveMaxIterations} iteration(s) before calling finish_scan.`;
        finalFindings = [];
      }
    }

    const mergedFindings = [...finalFindings];
    for (const toolFinding of kaliVerifiedFindings) {
      const index = mergedFindings.findIndex(
        (item) => item.id === toolFinding.id || item.title === toolFinding.title
      );
      if (index === -1) mergedFindings.push(toolFinding);
      else if (toolFinding.verified === true) mergedFindings[index] = toolFinding;
    }

    return {
      summary,
      findings: mergedFindings,
      verifications: kaliVerificationRecords,
      aiTrace,
      telemetry: {
        iterations,
        toolCalls: toolCallsUsed,
        elapsedMs: elapsedMs(),
        tokens: {
          prompt: tokenTotals.prompt,
          completion: tokenTotals.completion,
          total: tokenTotals.total
        },
        toolConcurrency: effectiveToolConcurrency,
        finalizationCalled,
        finished
      }
    };
  };
}

export function createAiEngine({
  apiKey,
  model,
  insecureTls = false,
  fetchImpl,
  endpoint,
  maxToolCalls,
  maxIterations,
  timeoutMs,
  maxBytes,
  maxBodyBytes,
  maxRedirects,
  discoveryAgent,
  reportAgent,
  fallbackAgent,
  httpRequestImpl,
  toolConcurrency,
  portScanImpl,
  dnsLookupImpl,
  networkScanImpl,
  execFileImpl,
  dnsPromises,
  networkReconAgent,
  networkReportAgent,
  now,
  env
} = {}) {
  if (typeof apiKey !== 'string' || apiKey.trim() === '') {
    const error = new Error(
      'DEEPSEEK_API_KEY is missing. Set it in /opt/revenant/.env or the environment.'
    );
    error.code = 'CONFIG_ERROR';
    throw error;
  }

  const rawDiscoveryTimeout =
    timeoutMs ?? readEnvValue(env, 'REVENANT_AI_TIMEOUT_MS');
  const rawDiscoveryMaxBytes =
    maxBytes ?? readEnvValue(env, 'REVENANT_AI_MAX_RESPONSE_BYTES');
  const discoveryTimeoutMs =
    rawDiscoveryTimeout !== undefined
      ? normalizePositiveInt(rawDiscoveryTimeout, undefined)
      : undefined;
  const discoveryMaxBytes =
    rawDiscoveryMaxBytes !== undefined
      ? normalizePositiveInt(rawDiscoveryMaxBytes, undefined)
      : undefined;
  const discovery =
    typeof discoveryAgent === 'function'
      ? discoveryAgent
      : createDiscoveryAgent({
          insecureTls: insecureTls === true,
          ...(discoveryTimeoutMs !== undefined
            ? { timeoutMs: discoveryTimeoutMs }
            : {}),
          ...(discoveryMaxBytes !== undefined
            ? { maxBytes: discoveryMaxBytes }
            : {})
        });

  const report =
    typeof reportAgent === 'function'
      ? reportAgent
      : createAiReportAgent({
          apiKey,
          model,
          insecureTls: insecureTls === true,
          fetchImpl,
          endpoint,
          maxToolCalls,
          maxIterations,
          timeoutMs,
          maxBytes,
          maxBodyBytes,
          maxRedirects,
          httpRequestImpl,
          toolConcurrency,
          portScanImpl,
          dnsLookupImpl,
          networkScanImpl,
          execFileImpl,
          dnsPromises,
          now,
          env
        });
  const networkRoute =
    typeof networkReconAgent === 'function'
      ? networkReconAgent
      : async (context) => {
          const result = await networkRecon(context?.target ?? {}, {
            ...(typeof execFileImpl === 'function' ? { execFileImpl } : {}),
            ...(typeof dnsPromises !== 'undefined' ? { dnsPromises } : {})
          });
          return { summary: result.summary, findings: result.findings };
        };
  const networkReport =
    typeof networkReportAgent === 'function'
      ? networkReportAgent
      : createNetworkReportAgent();

  const fallback =
    typeof fallbackAgent === 'function' ? fallbackAgent : createDummyAgent();

  return async function aiEngineAgent(context) {
    const stepId = context?.step?.id;
    const rawTarget = context?.target ?? {};
    const isHostTarget =
      rawTarget.kind === 'host' ||
      (typeof rawTarget.host === 'string' &&
        typeof rawTarget.url !== 'string' &&
        typeof rawTarget.origin !== 'string');
    if (isHostTarget) {
      if (stepId === 'routes') {
        return networkRoute(context);
      }
      if (stepId === 'report') {
        return networkReport(context);
      }
      return fallback(context);
    }
    if (stepId === 'routes') {
      return discovery(context);
    }
    if (stepId === 'report') {
      return report(context);
    }
    return fallback(context);
  };
}

export default createAiEngine;
