import { createHash } from 'node:crypto';
import {
  createDummyAgent,
  DEEPSEEK_ENDPOINT,
  DEFAULT_DEEPSEEK_MODEL
} from '../agents.js';
import { rawRequest as defaultRawRequest } from './http.js';
import { createDiscoveryAgent } from './scanner.js';

export const DEFAULT_MAX_TOOL_CALLS = Infinity;
export const AI_HTTP_TIMEOUT_MS = 0;
export const AI_MAX_RESPONSE_BYTES = Infinity;
export const AI_MAX_REQUEST_BODY_BYTES = Infinity;
export const AI_MAX_REDIRECTS = Infinity;

export const AI_SYSTEM_PROMPT =
  'You are an autonomous web application security assessment agent authorized to test the target. Use the provided tools to make real HTTP requests and find real vulnerabilities (injection, XSS, auth bypass/IDOR, exposed secrets/files, misconfiguration, security headers/cookies, open redirects, etc.). Report only findings supported by actual tool output; include exact evidence. Do not mark findings synthetic. Explore the target, test its parameters, forms, and endpoints with the tools, and call finish_scan when done.';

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
    verified: typeof finding.verified === 'boolean' ? finding.verified : null,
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

  async function callModel(messages) {
    const body = {
      model: selectedModel,
      messages,
      tools: AI_TOOLS,
      tool_choice: 'auto',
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
    return message;
  }

  return async function aiReportAgent(context) {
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
      throw new Error('AI report agent requires a valid target URL or origin.');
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
    let finishSummary = '';
    let finalFindings = [];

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

    while (
      !finished &&
      toolCallsUsed < effectiveMaxToolCalls &&
      iterations < effectiveMaxIterations
    ) {
      iterations += 1;
      const message = await callModel(messages);
      const toolCalls = Array.isArray(message.tool_calls)
        ? message.tool_calls.filter(
            (toolCall) => toolCall && typeof toolCall === 'object'
          )
        : [];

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
          try {
            const parsed = JSON.parse(content);
            if (
              parsed &&
              typeof parsed === 'object' &&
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
              break;
            }
          } catch {
            // Treat non-JSON content as a plain summary below.
          }
          finishSummary = content;
        }
        finished = true;
        break;
      }

      let skippedForBudget = false;
      for (const toolCall of toolCalls) {
        if (toolCallsUsed >= effectiveMaxToolCalls) {
          skippedForBudget = true;
          break;
        }

        const name =
          typeof toolCall.function?.name === 'string'
            ? toolCall.function.name
            : typeof toolCall.name === 'string'
              ? toolCall.name
              : '';
        const args = parseToolCallArguments(toolCall);
        toolCallsUsed += 1;

        let result;
        if (args === null) {
          result = { error: 'Invalid JSON tool arguments.' };
        } else if (name === 'http_request') {
          result = await executeHttpRequest(args);
        } else if (name === 'finish_scan') {
          const outcome = executeFinishScan(args);
          result = outcome.result;
          if (outcome.ok) {
            finished = true;
          }
        } else {
          result = { error: `Unknown tool: ${name || '(missing name)'}` };
        }

        messages.push({
          role: 'tool',
          tool_call_id:
            typeof toolCall.id === 'string' && toolCall.id !== ''
              ? toolCall.id
              : `call-${toolCallsUsed}`,
          ...(name !== '' ? { name } : {}),
          content: JSON.stringify(result)
        });

        if (finished) {
          break;
        }
      }

      if (finished || skippedForBudget) {
        break;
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

    return {
      summary,
      findings: finalFindings,
      verifications: []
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
          env
        });

  const fallback =
    typeof fallbackAgent === 'function' ? fallbackAgent : createDummyAgent();

  return async function aiEngineAgent(context) {
    const stepId = context?.step?.id;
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
