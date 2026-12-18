import { createHash } from 'node:crypto';
import {
  createDummyAgent,
  DEEPSEEK_ENDPOINT,
  DEFAULT_DEEPSEEK_MODEL
} from '../agents.js';
import { rawRequest as defaultRawRequest } from './http.js';
import {
  listKaliAdapters as defaultListKaliAdapters,
  normalizeToolTarget,
  runKaliAdapter
} from '../tools/kali-adapters.js';
import { createDiscoveryAgent } from './scanner.js';
import {
  networkRecon,
  createNetworkReportAgent
} from '../net/recon.js';
import {
  computeStrictVerification,
  findingStrictlyVerified,
  redactText
} from './strict-evidence.js';
import { createFactIntentGraph } from './fact-intent-graph.js';

export const DEFAULT_MAX_TOOL_CALLS = Infinity;
export const HARD_MAX_ITERATIONS = 100;
export const DEFAULT_MAX_ITERATIONS = HARD_MAX_ITERATIONS;
export const DEFAULT_TOKEN_BUDGET = 500000;
export const DEFAULT_MAX_REPEATED_CALLS = 3;
export const DEFAULT_AI_WORKERS = 3;
export const MAX_HISTORY_TOOL_CHARS = 4000;
export const MAX_HISTORY_CHARS = 32000;
export const MAX_HISTORY_MESSAGES = 36;
export const MAX_API_ERROR_BODY_CHARS = 16000;
export const AI_HTTP_TIMEOUT_MS = 0;
export const AI_MAX_RESPONSE_BYTES = Infinity;
export const AI_MAX_REQUEST_BODY_BYTES = Infinity;
export const AI_MAX_REDIRECTS = Infinity;

/**
 * Static system prompt for graph workers. This prompt intentionally contains
 * no hardcoded tool list or fixed sequence: the current Kali arsenal is
 * discovered at runtime and exposed via the per-call tool schema and graph
 * context message.
 */
export const AI_SYSTEM_PROMPT =
  'You are an autonomous web application security assessment worker authorized to test the target. ' +
  'You and the other parallel workers share a Fact-Intent Graph: Facts are strictly verified findings, ' +
  'Intents are directions to explore, and Hints are operator guidance. Read the shared graph on every turn, ' +
  'follow operator hints, and dynamically choose the next action and a tool from the runtime available tool schema. ' +
  'No fixed sequence is prescribed. Open Intents are ranked by how strongly they connect to existing verified Facts and evidence, ' +
  'but ranking is advisory only: zero-evidence Intents remain claimable and retries are never hard-blocked; you still choose freely. ' +
  'Only code-verified raw evidence creates a Fact: a finding requires a real first ' +
  'and second raw request or tool run with the same method and URL and a proof descriptor matching BOTH raw responses. ' +
  'Never claim or label a finding as verified yourself; model-provided verification claims are ignored. ' +
  'Chain rule: immediately after a verified Fact is added, that Intent is closed and a follow-up Intent is created only when the finding gives a concrete lead (a real endpoint, path, or token); ' +
  'if the finding reveals no concrete lead the chain stops. Never retry the already-verified endpoint/payload (retries are blocked) and move to the revealed lead. ' +
  'When a verified Fact is a fingerprint/technology finding with no direct endpoint/path/token lead, the engine creates a Fingerprint probe Intent: probe discovered/known routes, API endpoints, robots.txt, sitemap.xml, and OpenAPI/Swagger/GraphQL paths with http_request before concluding that no concrete lead remains. ' +
  'Only stop when those probes find nothing concrete. ' +
  'Use exploration tools to investigate, propose new intents for promising directions, and complete your claimed intent ' +
  'when finished. Report only what was actually observed.';

const PROOF_TYPES = [
  'status',
  'body-includes',
  'body-key-present',
  'body-regex',
  'header-present',
  'header-missing',
  'header-value-includes',
  'cookie-flags-missing'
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

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function cloneValue(value) {
  if (value === undefined) {
    return undefined;
  }
  return JSON.parse(JSON.stringify(value));
}

function stableStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableStringify(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys
    .map((key) => `${JSON.stringify(key)}:${stableStringify(value[key])}`)
    .join(',')}}`;
}

function repeatCallKey(name, args) {
  if (!name || args === null || args === undefined) return null;
  if (name !== 'http_request' && name !== 'kali_tool' && name !== 'verify_finding') {
    return null;
  }
  try {
    return `${name}:${stableStringify(args)}`;
  } catch {
    return `${name}:${JSON.stringify(args)}`;
  }
}

function truncateForHistory(value, max) {
  const text = String(value ?? '');
  if (text.length <= max) return text;
  return `${text.slice(0, Math.max(0, max - 3))}...`;
}

const PROOF_SNIPPET_PATTERNS = [
  /flag\{[^}]{0,200}\}/gi,
  /(?:sql|mysql|postgres|postgresql|sqlite|oracle|odbc)[^\n]{0,120}/gi,
  /(?:syntax error|sqlstate|stack trace|traceback|exception|fatal error|internal server error)[^\n]{0,120}/gi,
  /(?:secret|password|passwd|api[_ -]?key|access[_ -]?token|refresh[_ -]?token|private key|bearer|jwt)[^\n]{0,120}/gi,
  /(?:admin|unauthorized|forbidden|debug|root:x:0:0|leak)[^\n]{0,120}/gi,
  /<script[^>]*>[^\n]{0,160}/gi
];

function extractProofSnippets(text, maxSnippets = 10) {
  const source = String(text ?? '');
  if (source === '') return [];
  const snippets = [];
  const seen = new Set();
  for (const pattern of PROOF_SNIPPET_PATTERNS) {
    if (snippets.length >= maxSnippets) break;
    const re = new RegExp(pattern.source, pattern.flags);
    let match;
    let perPattern = 0;
    while ((match = re.exec(source)) !== null && perPattern < 3 && snippets.length < maxSnippets) {
      perPattern += 1;
      const start = Math.max(0, match.index - 60);
      const end = Math.min(source.length, match.index + match[0].length + 100);
      const snippet = source.slice(start, end).replace(/\s+/g, ' ').trim();
      if (snippet !== '' && !seen.has(snippet)) {
        seen.add(snippet);
        snippets.push(truncateForHistory(snippet, 300));
      }
      if (re.lastIndex === match.index) re.lastIndex += 1;
    }
  }
  return snippets;
}

function compactHeadersForHistory(headers) {
  if (!headers || typeof headers !== 'object') return {};
  const out = {};
  let count = 0;
  for (const [key, value] of Object.entries(headers)) {
    if (count >= 12) break;
    count += 1;
    const text = Array.isArray(value) ? value.join(', ') : String(value ?? '');
    out[String(key)] = truncateForHistory(text, 180);
  }
  return out;
}

function compactHttpBodyForHistory(body) {
  const text = String(body ?? '');
  if (text.length <= 1200) {
    return {
      body: text,
      bodyLength: text.length,
      bodyTruncated: false,
      proofSnippets: []
    };
  }
  return {
    body: `${truncateForHistory(text, 900)} [truncated ${text.length - 900} chars]`,
    bodyLength: text.length,
    bodyTruncated: true,
    proofSnippets: extractProofSnippets(text)
  };
}

function serializeHistoryValue(value) {
  try {
    const serialized = JSON.stringify(value);
    return serialized === undefined ? 'null' : serialized;
  } catch {
    return String(value);
  }
}

/**
 * Keep worker history compact: large tool bodies become a truncated preview
 * plus proof-relevant snippets, so the provider context does not balloon.
 */
export function compactToolResultForHistory(name, result, maxChars = MAX_HISTORY_TOOL_CHARS) {
  const limit =
    Number.isFinite(maxChars) && maxChars >= 500
      ? Math.floor(maxChars)
      : MAX_HISTORY_TOOL_CHARS;
  let compact;
  if (name === 'http_request' && result && typeof result === 'object') {
    if (result.error) {
      compact = { error: truncateForHistory(result.error, 600) };
    } else {
      const bodyInfo = compactHttpBodyForHistory(result.body);
      compact = {
        status: Number.isInteger(result.status) ? result.status : 0,
        headers: compactHeadersForHistory(result.headers),
        ...bodyInfo,
        historyTruncated: bodyInfo.bodyTruncated
      };
    }
  } else if (name === 'kali_tool' && result && typeof result === 'object') {
    const output = String(result.output ?? '');
    const proof = extractProofSnippets(output);
    compact = {
      tool: result.tool,
      available: result.available !== false,
      skipped: result.skipped === true,
      reason: truncateForHistory(result.reason ?? '', 400),
      error: truncateForHistory(result.error ?? '', 600),
      runs: result.runs ?? 0,
      factsAdded: result.factsAdded ?? 0,
      duplicateCount: result.duplicateCount ?? 0,
      droppedCount: result.droppedCount ?? 0,
      unverifiedCount: result.unverifiedCount ?? 0,
      dropped: Array.isArray(result.dropped) ? result.dropped.slice(0, 5) : [],
      findings: Array.isArray(result.findings) ? result.findings.slice(0, 12) : [],
      output:
        output.length <= 1500
          ? output
          : `${truncateForHistory(output, 1200)} [truncated ${output.length - 1200} chars]`,
      outputLength: output.length,
      outputTruncated: output.length > 1500,
      proofSnippets: proof
    };
  } else if (name === 'verify_finding' && result && typeof result === 'object') {
    compact = {
      verified: result.verified === true,
      added: result.added === true,
      duplicate: result.duplicate === true,
      reason: truncateForHistory(result.reason ?? '', 600),
      findingId: result.findingId ?? null,
      title: result.title ?? null,
      severity: result.severity ?? null,
      url: result.url ?? null,
      method: result.method ?? null,
      status: result.status ?? null,
      fact: result.fact ?? null,
      verification: result.verification ?? null,
      error: truncateForHistory(result.error ?? '', 600)
    };
  } else {
    compact = result;
  }
  let serialized = serializeHistoryValue(compact);
  if (serialized.length > limit) {
    const suffix = ` [tool result trimmed from ${serialized.length} chars]`;
    serialized = `${serialized.slice(0, Math.max(0, limit - suffix.length))}${suffix}`;
  }
  return serialized;
}

function trimWorkerHistory(history, maxChars, maxMessages) {
  const messageChars = (message) => {
    const content =
      typeof message.content === 'string' ? message.content.length : 0;
    const calls = Array.isArray(message.tool_calls)
      ? serializeHistoryValue(message.tool_calls).length
      : 0;
    return content + calls;
  };
  const totalChars = () => history.reduce((sum, message) => sum + messageChars(message), 0);
  while (
    history.length > 0 &&
    (history.length > maxMessages || totalChars() > maxChars)
  ) {
    const first = history[0];
    history.shift();
    if (first && first.role === 'assistant') {
      while (history.length > 0 && history[0].role === 'tool') {
        history.shift();
      }
    }
  }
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

function normalizeTokenBudget(value, fallback = DEFAULT_TOKEN_BUDGET) {
  if (value === undefined || value === null || value === '') {
    return fallback;
  }
  if (value === Infinity || value === 'Infinity') {
    return fallback;
  }
  const parsed = toNumber(value);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return fallback;
  }
  return Math.floor(parsed);
}

const STATIC_ASSET_EXTENSION =
  /\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|mp4|webm|pdf)$/i;
const COMMON_HTML_TAG_PATHS = new Set([
  'a',
  'body',
  'button',
  'div',
  'footer',
  'form',
  'h1',
  'h2',
  'head',
  'header',
  'html',
  'img',
  'input',
  'label',
  'li',
  'link',
  'meta',
  'nav',
  'p',
  'script',
  'section',
  'span',
  'style',
  'table',
  'td',
  'th',
  'title',
  'tr',
  'ul'
]);
const JWT_LEAD_PATTERN =
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const LABELED_TOKEN_PATTERN =
  /\b(?:access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|api[_-]?key|apikey|token|session[_-]?id|sessionid|secret)\b["']?\s*[:=]\s*["']?([A-Za-z0-9._~+/=-]{8,})/gi;
const BEARER_TOKEN_PATTERN = /\bBearer\s+([A-Za-z0-9._~+/=-]{8,})/gi;
const ABSOLUTE_URL_PATTERN = /\bhttps?:\/\/[^\s"'`<>()\\]+/gi;
const PATH_LEAD_PATTERN =
  /(?<![A-Za-z0-9_:/<\\])\/(?:[A-Za-z0-9._~-]+(?:\/[A-Za-z0-9._~-]+)*\/?)/g;
const FINGERPRINT_PROBE_PATHS = Object.freeze([
  '/robots.txt',
  '/sitemap.xml',
  '/.well-known/security.txt',
  '/openapi.json',
  '/openapi.yaml',
  '/swagger.json',
  '/swagger-ui.html',
  '/api-docs',
  '/v2/api-docs',
  '/v3/api-docs',
  '/graphql',
  '/api/graphql',
  '/graphiql',
  '/api',
  '/api/v1',
  '/api/v2',
  '/api/Users',
  '/api/Products',
  '/api/Challenges',
  '/rest/admin/application-configuration',
  '/rest/user/login'
]);

function isPlaceholderTokenValue(value) {
  const text = String(value ?? '').trim();
  if (text === '') return true;
  if (text.startsWith('/')) return true;
  if (/redacted/i.test(text)) return true;
  return /^(?:null|undefined|true|false|none|nan)$/i.test(text);
}

function extractLeadSourceTexts(fact) {
  const texts = [];
  const raw = fact?.verification?.raw;
  for (const exchange of [raw?.first, raw?.second]) {
    const response = exchange?.response;
    if (!response || typeof response !== 'object') continue;
    if (typeof response.body === 'string' && response.body !== '') {
      texts.push(response.body);
    }
    if (response.headers && typeof response.headers === 'object') {
      for (const [name, value] of Object.entries(response.headers)) {
        const rendered = Array.isArray(value) ? value.join(', ') : String(value ?? '');
        if (rendered !== '') texts.push(`${name}: ${rendered}`);
      }
    }
  }
  const snippet = fact?.verification?.proof?.matched_snippet;
  if (typeof snippet === 'string' && snippet !== '') {
    texts.push(snippet);
  }
  return texts;
}

/**
 * Extract concrete follow-up leads (real endpoints/paths/tokens) from the
 * strictly verified raw evidence of a Fact. Returns [] when the finding
 * contains no concrete lead; chain follow-up Intents are only created from
 * non-empty leads.
 */
export function extractConcreteLeads(fact, { targetOrigin = '' } = {}) {
  const leads = [];
  const seen = new Set();
  const addLead = (kind, value) => {
    const cleaned = String(value ?? '')
      .trim()
      .replace(/[.,;:!?)\]}"'`]+$/g, '');
    if (cleaned === '' || cleaned.length > 300) return;
    const key = `${kind}:${cleaned}`;
    if (seen.has(key)) return;
    seen.add(key);
    leads.push({ kind, value: cleaned });
  };

  let factUrl = '';
  try {
    factUrl = new URL(String(fact?.url ?? '')).href;
  } catch {
    factUrl = '';
  }
  let factPath = '';
  try {
    factPath = new URL(factUrl).pathname.replace(/\/+$/g, '') || '/';
  } catch {
    factPath = '';
  }
  const allowedOrigins = new Set();
  for (const candidate of [targetOrigin, factUrl]) {
    if (!candidate) continue;
    try {
      allowedOrigins.add(new URL(candidate).origin);
    } catch {
      // ignore invalid origin candidates
    }
  }

  const sources = extractLeadSourceTexts(fact);
  for (const source of sources) {
    // Absolute same-origin URLs reveal concrete endpoints.
    const urlRe = new RegExp(ABSOLUTE_URL_PATTERN.source, 'gi');
    let urlMatch;
    while ((urlMatch = urlRe.exec(source)) !== null) {
      let parsed;
      try {
        parsed = new URL(urlMatch[0]);
      } catch {
        continue;
      }
      if (allowedOrigins.size > 0 && !allowedOrigins.has(parsed.origin)) continue;
      const path = parsed.pathname.replace(/\/+$/g, '') || '/';
      if (path === '/' || path === factPath) continue;
      if (STATIC_ASSET_EXTENSION.test(path)) continue;
      addLead('endpoint', `${parsed.pathname}${parsed.search}`);
    }

    // Path-like strings (e.g. /api/users, /admin/panel).
    const pathRe = new RegExp(PATH_LEAD_PATTERN.source, 'g');
    let pathMatch;
    while ((pathMatch = pathRe.exec(source)) !== null) {
      const rawPath = pathMatch[0].replace(/\/+$/g, '') || '/';
      if (rawPath === '/' || rawPath === factPath) continue;
      if (rawPath.includes('..')) continue;
      if (STATIC_ASSET_EXTENSION.test(rawPath)) continue;
      const firstSegment = rawPath.slice(1).split('/')[0].toLowerCase();
      if (COMMON_HTML_TAG_PATHS.has(firstSegment)) continue;
      addLead('endpoint', rawPath);
    }

    // Concrete tokens: JWTs, labelled token/key values, and Bearer values.
    for (const pattern of [
      JWT_LEAD_PATTERN,
      LABELED_TOKEN_PATTERN,
      BEARER_TOKEN_PATTERN
    ]) {
      const tokenRe = new RegExp(pattern.source, pattern.flags);
      let tokenMatch;
      while ((tokenMatch = tokenRe.exec(source)) !== null) {
        const value = tokenMatch[1] ?? tokenMatch[0];
        if (isPlaceholderTokenValue(value)) continue;
        addLead('token', value);
      }
    }
    if (leads.length >= 8) break;
  }
  return leads.slice(0, 8);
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

function normalizeWorkers(value, fallback = DEFAULT_AI_WORKERS) {
  if (value === undefined || value === null || value === '') {
    return fallback;
  }
  const parsed = toNumber(value);
  if (!Number.isFinite(parsed)) {
    return fallback;
  }
  return Math.max(1, Math.min(8, Math.floor(parsed)));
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
 * from text that is stored in findings or state.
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

function truncateText(value, max) {
  const text = String(value ?? '');
  if (text.length <= max) {
    return text;
  }
  return `${text.slice(0, Math.max(0, max - 3))}...`;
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

function delay(ms) {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

function compactFact(fact) {
  return {
    id: fact.id,
    title: fact.title,
    severity: fact.severity,
    description: truncateText(fact.description ?? '', 280),
    evidence: truncateText(fact.evidence ?? '', 280),
    url: fact.url,
    method: fact.method,
    status: fact.status,
    source: fact.source ?? 'ai-verified',
    verified: true,
    ...(fact.intentId ? { intentId: fact.intentId } : {}),
    ...(fact.tool ? { tool: fact.tool } : {})
  };
}

function compactIntent(intent) {
  const compact = {
    id: intent.id,
    title: intent.title,
    direction: intent.direction,
    target: intent.target,
    priority: intent.priority,
    rationale: intent.rationale,
    status: intent.status,
    createdBy: intent.createdBy,
    claimedBy: intent.claimedBy,
    summary: intent.summary,
    evidenceScore: Number.isFinite(intent.evidenceScore)
      ? intent.evidenceScore
      : 0,
    linkedFactIds: Array.isArray(intent.linkedFactIds)
      ? intent.linkedFactIds
      : [],
    evidenceReasons: Array.isArray(intent.evidenceReasons)
      ? intent.evidenceReasons
      : [],
    attempts: Number.isFinite(intent.attempts) ? intent.attempts : 1,
    closed: intent.closed === true
  };
  if (intent.closedByFactId) compact.closedByFactId = intent.closedByFactId;
  if (intent.parentIntentId) compact.parentIntentId = intent.parentIntentId;
  if (intent.parentFactId) compact.parentFactId = intent.parentFactId;
  if (intent.retryOf) compact.retryOf = intent.retryOf;
  return compact;
}

function buildWorkerTools(installedAdapters) {
  const tools = [
    {
      type: 'function',
      function: {
        name: 'http_request',
        description:
          'Send a real HTTP or HTTPS request to any host (full URL or path relative to the target origin) and return the status, headers, and body. For exploration only; this does not create a Fact.',
        parameters: {
          type: 'object',
          properties: {
            method: {
              type: 'string',
              description:
                'HTTP method such as GET, HEAD, POST, PUT, PATCH, DELETE, or OPTIONS. Defaults to GET.'
            },
            url: {
              type: 'string',
              description:
                'A full http(s) URL or a path relative to the target origin.'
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
    }
  ];

  if (installedAdapters.length > 0) {
    const arsenalDescription = installedAdapters
      .map(
        (row) =>
          `${row.name}${row.description ? ` (${row.description})` : ''}`
      )
      .join('; ');
    tools.push({
      type: 'function',
      function: {
        name: 'kali_tool',
        description:
          `Run one installed Kali adapter discovered at runtime on this host: ${arsenalDescription}. ` +
          'The adapter runs the real tool twice with identical bounded arguments; a Fact is added only when the same proof matches the raw output of BOTH runs and passes strict code verification.',
        parameters: {
          type: 'object',
          properties: {
            tool: {
              type: 'string',
              enum: installedAdapters.map((row) => row.name),
              description:
                'Runtime-discovered installed Kali adapter name.'
            },
            target: {
              type: 'string',
              description:
                'Optional URL or host to target. Defaults to the assessment target.'
            },
            username: {
              type: 'string',
              description: 'Optional username parameter for adapters that use it.'
            },
            password: {
              type: 'string',
              description: 'Optional password parameter for adapters that use it.'
            },
            userlist: {
              type: 'string',
              description: 'Optional userlist file parameter for adapters that use it.'
            },
            passwordlist: {
              type: 'string',
              description: 'Optional passwordlist file parameter for adapters that use it.'
            },
            service: {
              type: 'string',
              description: 'Optional service parameter for adapters that use it.'
            },
            query: {
              type: 'string',
              description: 'Optional query parameter for adapters that use it.'
            },
            timeoutMs: {
              type: 'number',
              description: 'Optional bounded timeout in ms.'
            }
          },
          required: ['tool']
        }
      }
    });
  }

  tools.push(
    {
      type: 'function',
      function: {
        name: 'verify_finding',
        description:
          'Verify an HTTP-derived finding with strict code-side two-run evidence. Performs the SAME real request twice against the resolved http(s) URL and checks the proof descriptor against both raw responses. Only a successful strict verification adds a Fact to the shared graph; model claims are never trusted.',
        parameters: {
          type: 'object',
          properties: {
            finding: {
              type: 'object',
              properties: {
                title: { type: 'string' },
                severity: { type: 'string' },
                description: { type: 'string' },
                evidence: { type: 'string' },
                cwes: {
                  type: 'array',
                  items: { type: 'string' }
                }
              },
              required: ['title', 'severity', 'description']
            },
            request: {
              type: 'object',
              properties: {
                method: {
                  type: 'string',
                  description: 'HTTP method. Defaults to GET.'
                },
                url: {
                  type: 'string',
                  description:
                    'Full http(s) URL or path relative to the target origin.'
                },
                headers: {
                  type: 'object',
                  additionalProperties: { type: 'string' },
                  description: 'Optional request headers.'
                },
                body: {
                  type: 'string',
                  description: 'Optional request body string.'
                }
              },
              required: ['method', 'url']
            },
            proof: {
              type: 'object',
              properties: {
                type: {
                  type: 'string',
                  enum: PROOF_TYPES
                },
                status: { type: 'number' },
                snippet: { type: 'string' },
                text: { type: 'string' },
                key: { type: 'string' },
                source: { type: 'string' },
                pattern: { type: 'string' },
                flags: {
                  description:
                    'Regex flags string, or an array of cookie flag names for cookie-flags-missing.'
                },
                name: { type: 'string' },
                value: { type: 'string' },
                valueIncludes: { type: 'string' },
                caseInsensitive: { type: 'boolean' }
              },
              required: ['type']
            }
          },
          required: ['finding', 'request', 'proof']
        }
      }
    },
    {
      type: 'function',
      function: {
        name: 'propose_intent',
        description:
          'Add a new exploration direction (Intent) to the shared Fact-Intent Graph. Other parallel workers can see and claim it on their next turn. Optional parentFactId links to an existing verified Fact so ranking prioritizes evidence-backed paths; optional retryOf marks a retry of an earlier Intent. Ranking is advisory and never hard-blocks a retry.',
        parameters: {
          type: 'object',
          properties: {
            direction: {
              type: 'string',
              description: 'The exploration direction to pursue.'
            },
            title: { type: 'string' },
            target: { type: 'string' },
            priority: { type: 'number' },
            rationale: { type: 'string' },
            parentFactId: {
              type: 'string',
              description: 'Optional ID of an existing verified Fact this direction builds on.'
            },
            retryOf: {
              type: 'string',
              description: 'Optional ID of an earlier Intent this is retrying (never hard-blocked).'
            }
          },
          required: ['direction']
        }
      }
    },
    {
      type: 'function',
      function: {
        name: 'complete_intent',
        description:
          'Mark the current claimed Intent complete (done or blocked) with a concise summary and end this intent loop. Does not add or verify findings.',
        parameters: {
          type: 'object',
          properties: {
            status: {
              type: 'string',
              enum: ['done', 'blocked']
            },
            summary: { type: 'string' }
          },
          required: ['status']
        }
      }
    }
  );

  return tools;
}

export function createAiReportAgent({
  apiKey,
  model,
  insecureTls = false,
  fetchImpl,
  endpoint,
  maxToolCalls,
  maxIterations,
  tokenBudget,
  maxRepeatedCalls,
  maxHistoryChars,
  maxHistoryMessages,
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
  listKaliAdaptersImpl,
  now,
  env,
  hints,
  workers,
  concurrency,
  signal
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
  const rawMaxIterations = normalizePositiveInt(
    maxIterations ?? readEnvValue(env, 'REVENANT_AI_MAX_ITERATIONS'),
    DEFAULT_MAX_ITERATIONS
  );
  // Hard cap: no option or env value (including Infinity) can raise the
  // per-intent or per-run iteration count above HARD_MAX_ITERATIONS.
  const effectiveMaxIterations = Math.min(
    Number.isFinite(rawMaxIterations) ? rawMaxIterations : HARD_MAX_ITERATIONS,
    HARD_MAX_ITERATIONS
  );
  const effectiveMaxRunIterations = HARD_MAX_ITERATIONS;
  const effectiveTokenBudget = normalizeTokenBudget(
    tokenBudget ?? readEnvValue(env, 'REVENANT_AI_TOKEN_BUDGET'),
    DEFAULT_TOKEN_BUDGET
  );
  const effectiveMaxRepeatedCalls = normalizePositiveInt(
    maxRepeatedCalls ?? readEnvValue(env, 'REVENANT_AI_MAX_REPEATED_CALLS'),
    DEFAULT_MAX_REPEATED_CALLS
  );
  const effectiveMaxHistoryChars = normalizePositiveInt(
    maxHistoryChars ?? readEnvValue(env, 'REVENANT_AI_MAX_HISTORY_CHARS'),
    MAX_HISTORY_CHARS
  );
  const effectiveMaxHistoryMessages = normalizePositiveInt(
    maxHistoryMessages ?? readEnvValue(env, 'REVENANT_AI_MAX_HISTORY_MESSAGES'),
    MAX_HISTORY_MESSAGES
  );
  const rawToolConcurrency = normalizePositiveInt(
    toolConcurrency ?? readEnvValue(env, 'REVENANT_AI_TOOL_CONCURRENCY'),
    4
  );
  const effectiveToolConcurrency = Math.max(
    1,
    Math.min(8, Number.isFinite(rawToolConcurrency) ? rawToolConcurrency : 8)
  );
  const rawWorkers =
    workers !== undefined
      ? workers
      : concurrency !== undefined
        ? concurrency
        : readEnvValue(env, 'REVENANT_AI_WORKERS');
  const effectiveWorkers = normalizeWorkers(rawWorkers, DEFAULT_AI_WORKERS);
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
  const nowIso = () => new Date(nowMs()).toISOString();
  const startedAtMs = nowMs();

  async function callModel(messages, tools, { toolChoice = 'auto' } = {}) {
    const body = {
      model: selectedModel,
      messages,
      tools,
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
      let rawBody = '';
      try {
        if (response && typeof response.text === 'function') {
          rawBody = await response.text();
        } else if (response && typeof response.json === 'function') {
          rawBody = JSON.stringify(await response.json());
        }
      } catch {
        rawBody = '';
      }
      const rawText = typeof rawBody === 'string' ? rawBody : String(rawBody ?? '');
      const savedBody = rawText.slice(0, MAX_API_ERROR_BODY_CHARS);
      const error = new Error(
        `DeepSeek API request failed with status ${status}${
          savedBody !== '' ? `: ${truncateForHistory(savedBody, 2000)}` : '.'
        }`
      );
      error.status = status;
      error.apiErrorBody = savedBody;
      error.apiErrorBodyTruncated = rawText.length > MAX_API_ERROR_BODY_CHARS;
      throw error;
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
          workers: 0,
          iterations: 0,
          toolCalls: 0,
          facts: 0,
          intents: 0,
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

    const stepId =
      typeof context?.step?.id === 'string' && context.step.id !== ''
        ? context.step.id
        : undefined;
    const discoveredSurface = collectSurfaceFindings(context);
    const hintList = Array.isArray(hints)
      ? hints
      : typeof hints === 'string'
        ? [hints]
        : [];
    const graph = createFactIntentGraph({
      target: { url: targetUrl, origin: targetOrigin },
      hints: hintList,
      now: nowIso
    });

    graph.addIntent({
      title: 'Initial exploration',
      direction:
        `Explore ${targetUrl} for verifiable security weaknesses. Follow operator hints, ` +
        'read the shared Fact-Intent Graph every turn, and choose tools dynamically from the runtime arsenal.',
      target: targetUrl,
      priority: 5,
      rationale: 'Initial open exploration direction created by the graph engine.',
      createdBy: 'engine'
    });

    const discoverAdapters =
      typeof listKaliAdaptersImpl === 'function'
        ? listKaliAdaptersImpl
        : defaultListKaliAdapters;
    let adapterRows = [];
    try {
      const discovered = await discoverAdapters({
        ...(typeof execFileImpl === 'function' ? { execFileImpl } : {}),
        checkAvailability: true
      });
      const seen = new Set();
      for (const row of Array.isArray(discovered) ? discovered : []) {
        if (!isPlainObject(row)) continue;
        if (row.installed !== true) continue;
        const name = typeof row.name === 'string' ? row.name.trim() : '';
        if (name === '' || seen.has(name)) continue;
        seen.add(name);
        adapterRows.push({
          name,
          binary:
            typeof row.binary === 'string' && row.binary !== ''
              ? row.binary
              : name,
          description:
            typeof row.description === 'string' ? row.description : '',
          installed: true,
          path: typeof row.path === 'string' ? row.path : null
        });
      }
    } catch {
      adapterRows = [];
    }
    const installedAdapters = adapterRows;
    const runtimeTools = buildWorkerTools(installedAdapters);

    let totalToolCallsUsed = 0;
    let totalIterations = 0;
    const aiTrace = [];
    const traceLimit = 200;
    const tokenTotals = { prompt: 0, completion: 0, total: 0 };
    const workerErrors = [];
    let stopInfo = null;
    let noConcreteLeadSeen = false;
    const probedFactIds = new Set();
    const elapsedMs = () => Math.max(0, nowMs() - startedAtMs);

    function requestStop(reason, detail = '') {
      if (stopInfo) return;
      stopInfo = {
        reason,
        detail: String(detail ?? '')
      };
    }

    function checkOperatorStop() {
      if (signal && signal.aborted === true) {
        requestStop('stopped_by_operator', 'Stopped by operator.');
        return true;
      }
      return false;
    }

    function pushTrace(entry) {
      aiTrace.push({
        at: nowIso(),
        ...(stepId ? { stepId } : {}),
        ...entry
      });
      if (aiTrace.length > traceLimit) {
        aiTrace.splice(0, aiTrace.length - traceLimit);
      }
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

    function resolveUrl(value) {
      if (typeof value !== 'string' || value.trim() === '') {
        return { error: 'A non-empty url string is required.' };
      }
      let resolved;
      try {
        resolved = new URL(value.trim(), `${targetOrigin}/`);
      } catch {
        return { error: `Invalid URL: ${value}` };
      }
      if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
        return { error: 'Only http:// and https:// URLs are allowed.' };
      }
      return { url: resolved.href };
    }

    async function performHttp(args) {
      const resolved = resolveUrl(args?.url);
      if (resolved.error) {
        return { error: resolved.error };
      }
      let headers;
      if (args.headers !== undefined && args.headers !== null) {
        if (!isPlainObject(args.headers)) {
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
      const response = await httpRequest(resolved.url, {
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
        headers: isPlainObject(response?.headers)
          ? response.headers
          : response?.headers && typeof response.headers === 'object'
            ? response.headers
            : {},
        body:
          typeof response?.body === 'string'
            ? response.body
            : response?.body === undefined || response?.body === null
              ? ''
              : String(response.body)
      };
    }

    async function executeHttpRequest(args) {
      if (!isPlainObject(args)) {
        return { error: 'http_request arguments must be an object.' };
      }
      try {
        const resolved = resolveUrl(args.url);
        if (!resolved.error) {
          const method =
            typeof args.method === 'string' && args.method.trim() !== ''
              ? args.method.trim().toUpperCase()
              : 'GET';
          const body =
            typeof args.body === 'string' ? args.body : '';
          const blockedByFact = graph.isRequestBlocked({
            method,
            url: resolved.url,
            body
          });
          if (blockedByFact) {
            return {
              error: `Blocked retry: ${method} ${resolved.url} was already verified as Fact ${blockedByFact}. Move to the next endpoint or payload.`
            };
          }
        }
        return await performHttp(args);
      } catch (error) {
        return {
          error: error instanceof Error ? error.message : String(error)
        };
      }
    }

    async function executeVerifyFinding(args, intentId) {
      if (!isPlainObject(args)) {
        return { error: 'verify_finding arguments must be an object.' };
      }
      if (!isPlainObject(args.finding)) {
        return { error: 'verify_finding requires a finding object.' };
      }
      if (!isPlainObject(args.request)) {
        return { error: 'verify_finding requires a request object.' };
      }
      if (!isPlainObject(args.proof)) {
        return { error: 'verify_finding requires a proof object.' };
      }
      const resolved = resolveUrl(args.request.url);
      if (resolved.error) {
        return { error: `verify_finding request: ${resolved.error}` };
      }
      let headers;
      if (
        args.request.headers !== undefined &&
        args.request.headers !== null
      ) {
        if (!isPlainObject(args.request.headers)) {
          return { error: 'verify_finding request headers must be an object.' };
        }
        headers = { ...args.request.headers };
      }
      let body;
      if (args.request.body !== undefined && args.request.body !== null) {
        if (typeof args.request.body !== 'string') {
          return { error: 'verify_finding request body must be a string.' };
        }
        body = args.request.body;
      }
      const method =
        typeof args.request.method === 'string' &&
        args.request.method.trim() !== ''
          ? args.request.method.trim().toUpperCase()
          : 'GET';
      const requestDescriptor = {
        method,
        url: resolved.url,
        headers: headers ?? {}
      };
      if (body !== undefined) {
        requestDescriptor.body = body;
      }
      const requestOptions = {
        method,
        ...(headers !== undefined ? { headers } : {}),
        ...(body !== undefined ? { body } : {}),
        timeoutMs: effectiveTimeout,
        maxBytes: effectiveMaxBytes,
        maxBodyBytes: effectiveMaxBodyBytes,
        insecureTls: insecureTls === true,
        maxRedirects: effectiveMaxRedirects
      };
      const blockedByFact = graph.isRequestBlocked({
        method,
        url: resolved.url,
        body: body ?? ''
      });
      if (blockedByFact) {
        return {
          verified: false,
          blocked: true,
          reason: `Blocked retry: ${method} ${resolved.url} was already verified as Fact ${blockedByFact}. Move to the next endpoint or payload.`
        };
      }

      const performExchange = async () => {
        const response = await httpRequest(resolved.url, requestOptions);
        const normalizedHeaders =
          response?.headers &&
          typeof response.headers === 'object'
            ? response.headers
            : {};
        return {
          request: cloneValue(requestDescriptor),
          response: {
            status: Number.isInteger(response?.status) ? response.status : 0,
            headers: normalizedHeaders,
            body:
              typeof response?.body === 'string'
                ? response.body
                : response?.body === undefined || response?.body === null
                  ? ''
                  : String(response.body)
          }
        };
      };

      let first = null;
      let second = null;
      try {
        first = await performExchange();
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        const verification = computeStrictVerification({
          first: null,
          second: null,
          proof: args.proof,
          checkedAt: nowIso()
        });
        verification.reason = `First verification request failed: ${message}`;
        return { verified: false, reason: verification.reason, verification };
      }
      try {
        second = await performExchange();
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        const verification = computeStrictVerification({
          first,
          second: null,
          proof: args.proof,
          checkedAt: nowIso()
        });
        verification.reason = `Second verification request failed: ${message}`;
        return { verified: false, reason: verification.reason, verification };
      }

      const verification = computeStrictVerification({
        first,
        second,
        proof: args.proof,
        checkedAt: nowIso()
      });
      if (verification.verified !== true) {
        return {
          verified: false,
          reason:
            verification.reason ||
            'Strict verification failed: proof was not present in both raw responses.',
          verification
        };
      }

      const rawFinding = args.finding;
      const title =
        typeof rawFinding.title === 'string' && rawFinding.title.trim() !== ''
          ? rawFinding.title.trim()
          : 'Verified AI finding';
      const description =
        typeof rawFinding.description === 'string'
          ? rawFinding.description
          : '';
      const severity = normalizeSeverity(rawFinding.severity);
      const evidence =
        typeof rawFinding.evidence === 'string' && rawFinding.evidence !== ''
          ? rawFinding.evidence
          : `HTTP ${first.response.status} ${method} ${resolved.url}; proof "${args.proof.type}" matched both raw responses.`;
      const cwes = Array.isArray(rawFinding.cwes)
        ? rawFinding.cwes
            .filter((item) => typeof item === 'string' && item.trim() !== '')
            .map((item) => item.trim())
        : [];
      const id = `ai-verified-${shortHash(
        `${title}|${resolved.url}|${method}|${description}`
      )}`;
      const candidate = {
        id,
        category: 'exploit',
        kind: 'confirmed',
        title,
        severity,
        description,
        evidence,
        url: resolved.url,
        method,
        status: first.response.status,
        source: 'ai-verified',
        ...(typeof intentId === 'string' && intentId !== '' ? { intentId } : {}),
        verified: true,
        verification,
        raw_evidence: verification.raw.first,
        synthetic: false,
        confirmed: true,
        ...(cwes.length > 0 ? { cwes } : {})
      };
      if (!findingStrictlyVerified(candidate)) {
        return {
          verified: false,
          reason:
            'Strict verification record did not pass findingStrictlyVerified.',
          verification
        };
      }
      const added = graph.addFact(candidate);
      const fact = added.fact ?? candidate;
      graph.blockRequest({
        method,
        url: resolved.url,
        body: body ?? '',
        factId: fact.id
      });
      return {
        verified: true,
        added: added.added === true,
        duplicate: added.duplicate === true,
        reason: added.added ? null : added.reason ?? null,
        findingId: fact.id,
        title: fact.title,
        severity: fact.severity,
        url: fact.url,
        method: fact.method,
        status: fact.status,
        fact: {
          id: fact.id,
          title: fact.title,
          severity: fact.severity,
          url: fact.url,
          method: fact.method,
          status: fact.status,
          verified: true
        },
        verification: {
          attempts: 2,
          reproduced: true,
          verified: true
        }
      };
    }

    async function executeKaliTool(args, intentId) {
      if (!isPlainObject(args)) {
        return { error: 'kali_tool arguments must be an object.' };
      }
      const tool = String(args.tool || '').trim().toLowerCase();
      const installedNames = installedAdapters.map((row) => row.name);
      if (!installedNames.includes(tool)) {
        return {
          error: `Kali adapter "${tool || '(missing)'}" is not in the runtime-discovered installed arsenal. Available installed adapters: ${installedNames.length > 0 ? installedNames.join(', ') : '(none)'}`
        };
      }
      let targetValue = { url: targetUrl };
      if (typeof args.target === 'string' && args.target.trim() !== '') {
        const raw = args.target.trim();
        if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
          try {
            const parsed = new URL(raw);
            if (
              parsed.protocol !== 'http:' &&
              parsed.protocol !== 'https:'
            ) {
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
      const toolInfo = normalizeToolTarget(targetValue);
      const toolRequestUrl = toolInfo
        ? `tool://${tool}/${encodeURIComponent(toolInfo.url || toolInfo.host)}`
        : '';
      if (toolRequestUrl !== '') {
        const blockedByFact = graph.isRequestBlocked({
          method: 'TOOL',
          url: toolRequestUrl,
          body: ''
        });
        if (blockedByFact) {
          return {
            tool,
            error: `Blocked retry: ${tool} target ${toolInfo.url || toolInfo.host} was already verified as Fact ${blockedByFact}. Move to the next target or endpoint.`,
            factsAdded: 0,
            droppedCount: 0,
            findings: []
          };
        }
      }
      const options = {};
      for (const optionKey of [
        'username',
        'password',
        'userlist',
        'passwordlist',
        'service',
        'query'
      ]) {
        if (
          typeof args[optionKey] === 'string' &&
          args[optionKey].trim() !== ''
        ) {
          options[optionKey] = args[optionKey];
        }
      }
      if (
        Number.isFinite(Number(args.timeoutMs)) &&
        Number(args.timeoutMs) >= 500
      ) {
        options.timeoutMs = Math.min(Number(args.timeoutMs), 90000);
      }
      if (typeof execFileImpl === 'function') {
        options.execFileImpl = execFileImpl;
      }
      let result;
      try {
        result = await runKaliAdapter(tool, targetValue, options);
      } catch (error) {
        return {
          tool,
          error: error instanceof Error ? error.message : String(error),
          factsAdded: 0,
          droppedCount: 0,
          findings: []
        };
      }
      const addedFacts = [];
      let unverifiedCount = 0;
      let duplicateCount = 0;
      for (const finding of Array.isArray(result.findings)
        ? result.findings
        : []) {
        if (!findingStrictlyVerified(finding)) {
          unverifiedCount += 1;
          continue;
        }
        const linkedFinding =
          typeof intentId === 'string' && intentId !== ''
            ? { ...finding, intentId }
            : finding;
        const added = graph.addFact(linkedFinding);
        if (added.added) {
          addedFacts.push(added.fact);
        } else if (added.duplicate) {
          duplicateCount += 1;
        } else {
          unverifiedCount += 1;
        }
      }
      const droppedList = Array.isArray(result.dropped)
        ? result.dropped.slice(0, 10)
        : [];
      const droppedCount = droppedList.length + unverifiedCount;
      const outputExcerpt = truncateText(
        redactText(typeof result.output === 'string' ? result.output : ''),
        4000
      );
      return {
        tool,
        available: result.available !== false,
        skipped: result.skipped === true,
        reason: result.reason || null,
        error: result.error || null,
        runs: result.runs || 0,
        factsAdded: addedFacts.length,
        duplicateCount,
        droppedCount,
        unverifiedCount,
        dropped: droppedList,
        findings: addedFacts.map((fact) => ({
          id: fact.id,
          title: fact.title,
          severity: fact.severity,
          verified: true
        })),
        output: outputExcerpt
      };
    }

    function executeProposeIntent(args, workerId, currentIntent) {
      if (!isPlainObject(args)) {
        return { error: 'propose_intent arguments must be an object.' };
      }
      if (
        typeof args.direction !== 'string' ||
        args.direction.trim() === ''
      ) {
        return { error: 'propose_intent requires a non-empty direction string.' };
      }
      try {
        const intent = graph.addIntent({
          title: args.title,
          direction: args.direction,
          target: args.target,
          priority: args.priority,
          rationale: args.rationale,
          createdBy: workerId,
          parentIntentId: currentIntent?.id,
          parentFactId:
            typeof args.parentFactId === 'string' ? args.parentFactId : undefined,
          retryOf:
            typeof args.retryOf === 'string' ? args.retryOf : undefined
        });
        return {
          ok: true,
          intentId: intent.id,
          intent: {
            id: intent.id,
            title: intent.title,
            direction: intent.direction,
            priority: intent.priority,
            status: intent.status
          }
        };
      } catch (error) {
        return {
          error: error instanceof Error ? error.message : String(error)
        };
      }
    }

    function executeCompleteIntent(args, currentIntent) {
      if (!isPlainObject(args)) {
        return { error: 'complete_intent arguments must be an object.' };
      }
      if (!currentIntent || typeof currentIntent.id !== 'string') {
        return { error: 'No claimed intent is active for this worker.' };
      }
      const status = args.status === 'blocked' ? 'blocked' : args.status === 'done' ? 'done' : null;
      if (status === null) {
        return {
          error: 'complete_intent status must be "done" or "blocked".'
        };
      }
      const summary =
        typeof args.summary === 'string' ? args.summary.trim() : '';
      const completed = graph.completeIntent(currentIntent.id, {
        status,
        summary
      });
      return {
        result: {
          ok: true,
          intentId: currentIntent.id,
          status: completed?.status ?? status,
          summary
        },
        completion: { status, summary }
      };
    }

    function buildFingerprintProbePaths(factUrl) {
      const paths = new Set(FINGERPRINT_PROBE_PATHS);
      let factPath = '';
      try {
        factPath = new URL(factUrl).pathname.replace(/\/+$/g, '') || '/';
      } catch {
        factPath = '';
      }
      let targetBase;
      try {
        targetBase = new URL(`${targetOrigin}/`);
      } catch {
        targetBase = null;
      }
      for (const entry of discoveredSurface) {
        for (const candidate of [entry?.url, entry?.formAction]) {
          if (typeof candidate !== 'string' || candidate.trim() === '') continue;
          try {
            const resolved = new URL(candidate.trim(), `${targetOrigin}/`);
            if (targetBase && resolved.origin !== targetBase.origin) continue;
            const path = resolved.pathname.replace(/\/+$/g, '') || '/';
            if (path === '/' || path === factPath) continue;
            paths.add(`${resolved.pathname}${resolved.search}`);
          } catch {
            // ignore malformed surface entries
          }
        }
      }
      return [...paths].slice(0, 30);
    }

    function createChainFollowUpIntents(closedIntent, facts, workerId) {
      const snap = graph.snapshot();
      const seen = new Set();
      const created = [];
      for (const factRef of facts) {
        const id = factRef && typeof factRef.id === 'string' ? factRef.id : '';
        if (id === '' || seen.has(id)) continue;
        seen.add(id);
        const fact = snap.facts.find((item) => item.id === id) || factRef;
        if (!fact || !fact.id) continue;
        const leads = extractConcreteLeads(fact, { targetOrigin });
        if (leads.length === 0) {
          if (probedFactIds.has(fact.id)) continue;
          probedFactIds.add(fact.id);
          const factUrl =
            typeof fact.url === 'string' && fact.url !== '' ? fact.url : targetUrl;
          const method =
            typeof fact.method === 'string' && fact.method !== ''
              ? fact.method
              : 'GET';
          const factTitle =
            typeof fact.title === 'string' && fact.title !== ''
              ? truncateText(fact.title, 120)
              : fact.id;
          const probePaths = buildFingerprintProbePaths(factUrl);
          const probeIntent = graph.addIntent({
            title: `Fingerprint probe: ${truncateText(factTitle, 62)}`,
            direction:
              `Verified fingerprint Fact ${fact.id} ("${factTitle}") from ${method} ${factUrl} contained no direct endpoint/path/token lead. ` +
              'Before declaring no concrete lead, probe this target with http_request for discovered/known routes, API endpoints, robots.txt, sitemap, OpenAPI/Swagger, and GraphQL paths: ' +
              `${probePaths.join(', ')}. ` +
              'Check each path, follow discovered links/redirects, verify any concrete finding with verify_finding, and only complete this intent when these probes find nothing concrete. ' +
              `Do not retry ${method} ${factUrl} — that endpoint/payload is already verified and blocked.`,
            target: factUrl,
            priority: 8,
            rationale: `Auto-created fingerprint probe after closing ${closedIntent.id} on verified Fact ${fact.id} with no concrete lead; known routes/paths must be probed before stopping.`,
            createdBy: 'engine-chain-probe',
            parentIntentId: closedIntent.id,
            parentFactId: fact.id
          });
          if (probeIntent) created.push(probeIntent);
          continue;
        }
        const factUrl =
          typeof fact.url === 'string' && fact.url !== '' ? fact.url : targetUrl;
        const method =
          typeof fact.method === 'string' && fact.method !== ''
            ? fact.method
            : 'GET';
        const factTitle =
          typeof fact.title === 'string' && fact.title !== ''
            ? truncateText(fact.title, 120)
            : fact.id;
        const leadSummary = leads
          .map((lead) => `${lead.kind} ${lead.value}`)
          .join('; ');
        const firstEndpoint = leads.find((lead) => lead.kind === 'endpoint');
        let intentTarget = factUrl;
        if (firstEndpoint) {
          try {
            intentTarget = new URL(firstEndpoint.value, `${targetOrigin}/`).href;
          } catch {
            intentTarget = factUrl;
          }
        }
        const intent = graph.addIntent({
          title: `Chain follow-up: ${truncateText(factTitle, 70)}`,
          direction:
            `Follow up on verified Fact ${fact.id} ("${factTitle}") from ${method} ${factUrl}. ` +
            `Concrete lead(s) from the finding: ${leadSummary}. ` +
            'Investigate these revealed endpoints/paths/tokens as the next target. ' +
            `Do not retry ${method} ${factUrl} — that endpoint/payload is already verified and blocked.`,
          target: intentTarget,
          priority: 8,
          rationale: `Auto-created after closing ${closedIntent.id} on verified Fact ${fact.id} with ${leads.length} concrete lead(s).`,
          createdBy: 'engine-chain',
          parentIntentId: closedIntent.id,
          parentFactId: fact.id
        });
        if (intent) created.push(intent);
      }
      return created;
    }

    function buildTurnContext(workerId, currentIntent) {
      const snap = graph.snapshot();
      const intentsByStatus = {
        open: [],
        claimed: [],
        done: [],
        blocked: []
      };
      for (const intent of snap.intents) {
        const bucket = intentsByStatus[intent.status];
        if (bucket) bucket.push(compactIntent(intent));
      }
      intentsByStatus.open.sort((a, b) => {
        if (Number(b.evidenceScore ?? 0) !== Number(a.evidenceScore ?? 0)) {
          return Number(b.evidenceScore ?? 0) - Number(a.evidenceScore ?? 0);
        }
        return Number(b.priority ?? 0) - Number(a.priority ?? 0);
      });
      const latestIntent =
        snap.intents.find((intent) => intent.id === currentIntent?.id) ??
        currentIntent;
      const currentWorker =
        snap.workers.find((worker) => worker.id === workerId) ?? {
          id: workerId,
          status: 'working',
          currentIntentId: currentIntent?.id ?? null
        };
      return {
        target: { url: targetUrl, origin: targetOrigin },
        hints: snap.hints.map((hint) => ({
          id: hint.id,
          text: hint.text,
          source: hint.source,
          addedAt: hint.addedAt
        })),
        facts: snap.facts.map(compactFact),
        intents: intentsByStatus,
        workerId,
        worker: {
          id: currentWorker.id,
          status: currentWorker.status,
          currentIntentId: currentWorker.currentIntentId,
          toolsUsed: currentWorker.toolsUsed,
          factsAdded: currentWorker.factsAdded
        },
        currentIntent: latestIntent ? compactIntent(latestIntent) : null,
        intentRanking:
          'Open intents are ordered by evidence connection to verified Facts first; zero-evidence intents stay claimable and retries of Intents are never hard-blocked. Already-verified endpoints/payloads are blocked from retry; move to the next endpoint/target.',
        blockedRequests: Array.isArray(snap.blockedRequests)
          ? snap.blockedRequests.slice(-25).map((entry) => ({
              method: entry.method,
              url: entry.url,
              factId: entry.factId ?? null
            }))
          : [],
        runtimeArsenal: installedAdapters.map((row) => ({
          name: row.name,
          description: row.description,
          binary: row.binary
        })),
        ...(discoveredSurface.length > 0
          ? { discoveredSurface: discoveredSurface.slice(0, 50) }
          : {})
      };
    }

    async function runWorker(workerId) {
      const workerState = {
        id: workerId,
        status: 'idle',
        currentIntentId: null,
        toolsUsed: 0,
        factsAdded: 0
      };
      try {
        while (true) {
          if (checkOperatorStop()) break;
          if (stopInfo) break;
          const intent = graph.claimNextIntent(workerId);
          if (!intent) {
            const snap = graph.snapshot();
            const hasOpen = snap.intents.some((item) => item.status === 'open');
            const hasClaimed = snap.intents.some(
              (item) => item.status === 'claimed'
            );
            if (hasOpen) {
              continue;
            }
            if (hasClaimed) {
              await delay(25);
              continue;
            }
            if (!stopInfo) {
              requestStop(
                noConcreteLeadSeen ? 'no_concrete_lead' : 'goal_reached',
                noConcreteLeadSeen
                  ? 'No concrete lead (endpoint/path/token) remains to follow.'
                  : 'All Intents completed; goal reached.'
              );
            }
            break;
          }
          workerState.status = 'working';
          workerState.currentIntentId = intent.id;
          graph.recordWorkerUpdate(workerId, {
            status: 'working',
            currentIntentId: intent.id,
            toolsUsed: workerState.toolsUsed,
            factsAdded: workerState.factsAdded
          });

          const history = [];
          const repeatCounts = new Map();
          let intentIterations = 0;
          let intentDone = false;
          let intentCompletedByTool = false;
          let intentClosedByFact = false;
          let intentSummary = '';
          let limitNote = '';
          let lastModelContent = '';

          while (!intentDone) {
            if (checkOperatorStop()) {
              limitNote = stopInfo?.detail || 'Stopped by operator.';
              break;
            }
            if (stopInfo) {
              limitNote = stopInfo.detail || `Stopped: ${stopInfo.reason}.`;
              break;
            }
            if (totalIterations >= effectiveMaxRunIterations) {
              limitNote = `Reached the hard run maximum of ${effectiveMaxRunIterations} iteration(s) before finishing intent ${intent.id}.`;
              requestStop('iteration_limit', limitNote);
              break;
            }
            if (intentIterations >= effectiveMaxIterations) {
              limitNote = `Worker ${workerId} reached the maximum of ${effectiveMaxIterations} iteration(s) for intent ${intent.id}.`;
              break;
            }
            if (tokenTotals.total >= effectiveTokenBudget) {
              limitNote = `Token budget reached (${tokenTotals.total}/${effectiveTokenBudget} tokens) before finishing intent ${intent.id}.`;
              requestStop('token_budget', limitNote);
              break;
            }
            if (totalToolCallsUsed >= effectiveMaxToolCalls) {
              limitNote =
                totalToolCallsUsed >= effectiveMaxToolCalls && Number.isFinite(effectiveMaxToolCalls)
                  ? `Reached the global maximum of ${effectiveMaxToolCalls} tool call(s) before finishing intent ${intent.id}.`
                  : `Tool-call budget reached before finishing intent ${intent.id}.`;
              break;
            }
            intentIterations += 1;
            totalIterations += 1;
            trimWorkerHistory(
              history,
              effectiveMaxHistoryChars,
              effectiveMaxHistoryMessages
            );
            const turnContext = buildTurnContext(workerId, intent);
            const messages = [
              { role: 'system', content: AI_SYSTEM_PROMPT },
              ...history,
              { role: 'user', content: JSON.stringify(turnContext) }
            ];
            const { message, usage } = await callModel(messages, runtimeTools);
            accumulateUsage(usage);
            if (checkOperatorStop() || tokenTotals.total >= effectiveTokenBudget) {
              if (!stopInfo && tokenTotals.total >= effectiveTokenBudget) {
                limitNote = `Token budget reached (${tokenTotals.total}/${effectiveTokenBudget} tokens) before finishing intent ${intent.id}.`;
                requestStop('token_budget', limitNote);
              }
              limitNote = stopInfo?.detail || limitNote || 'Stopped.';
              intentSummary = limitNote;
              intentDone = true;
              break;
            }
            const toolCalls = Array.isArray(message.tool_calls)
              ? message.tool_calls.filter(
                  (toolCall) => toolCall && typeof toolCall === 'object'
                )
              : [];
            pushTrace({
              type: 'agent_step',
              workerId,
              intentId: intent.id,
              iteration: intentIterations,
              phase: 'model_response',
              toolCallCount: toolCalls.length,
              elapsedMs: elapsedMs()
            });
            const assistantMessage = {
              role: 'assistant',
              content:
                typeof message.content === 'string' ? message.content : ''
            };
            if (toolCalls.length > 0) {
              assistantMessage.tool_calls = toolCalls;
            }
            history.push(assistantMessage);

            if (toolCalls.length === 0) {
              lastModelContent =
                typeof message.content === 'string'
                  ? message.content.trim()
                  : '';
              intentSummary = lastModelContent;
              intentDone = true;
              break;
            }

            const slots = [];
            let skipped = false;
            let callIndex = 0;
            for (const toolCall of toolCalls) {
              const name =
                typeof toolCall.function?.name === 'string'
                  ? toolCall.function.name
                  : typeof toolCall.name === 'string'
                    ? toolCall.name
                    : '';
              if (name !== 'complete_intent') {
                if (totalToolCallsUsed >= effectiveMaxToolCalls) {
                  skipped = true;
                  break;
                }
                totalToolCallsUsed += 1;
                workerState.toolsUsed += 1;
              }
              const args = parseToolCallArguments(toolCall);
              const callId =
                typeof toolCall.id === 'string' && toolCall.id !== ''
                  ? toolCall.id
                  : `call-${workerId}-${intentIterations}-${callIndex}`;
              callIndex += 1;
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
            const runSlot = async () => {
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
                  workerId,
                  intentId: intent.id,
                  iteration: intentIterations,
                  tool: slot.name,
                  name: slot.name,
                  callId: slot.callId,
                  args: slot.argsPreview,
                  argsTruncated: slot.argsPreview.endsWith('...')
                });
                let result;
                let factsAdded = 0;
                let completion = null;
                let repeatBlocked = false;
                let verifiedFacts = [];
                const callKey = repeatCallKey(slot.name, slot.args);
                if (slot.args !== null && callKey !== null) {
                  const seenCount = (repeatCounts.get(callKey) ?? 0) + 1;
                  repeatCounts.set(callKey, seenCount);
                  if (seenCount > effectiveMaxRepeatedCalls) {
                    repeatBlocked = true;
                    result = {
                      error: `Repeated identical ${slot.name} call blocked after ${effectiveMaxRepeatedCalls} execution(s) for this intent. Change the request/tool or call complete_intent.`
                    };
                  }
                }
                try {
                  if (slot.args === null) {
                    result = { error: 'Invalid JSON tool arguments.' };
                  } else if (repeatBlocked) {
                    // result already set by repeat guard
                  } else if (slot.name === 'http_request') {
                    result = await executeHttpRequest(slot.args);
                  } else if (slot.name === 'verify_finding') {
                    result = await executeVerifyFinding(slot.args, intent.id);
                    if (result?.verified === true && result?.added === true) {
                      factsAdded = 1;
                      verifiedFacts = result.fact
                        ? [result.fact]
                        : result.findingId
                          ? [
                              {
                                id: result.findingId,
                                title: result.title,
                                url: result.url,
                                method: result.method
                              }
                            ]
                          : [];
                    }
                  } else if (slot.name === 'kali_tool') {
                    result = await executeKaliTool(slot.args, intent.id);
                    if (Number.isFinite(result?.factsAdded)) {
                      factsAdded = result.factsAdded;
                    }
                    if (factsAdded > 0 && Array.isArray(result?.findings)) {
                      verifiedFacts = result.findings.slice();
                    }
                  } else if (slot.name === 'propose_intent') {
                    result = executeProposeIntent(
                      slot.args,
                      workerId,
                      intent
                    );
                  } else if (slot.name === 'complete_intent') {
                    const outcome = executeCompleteIntent(slot.args, intent);
                    result = outcome.result ?? outcome;
                    completion = outcome.completion ?? null;
                  } else {
                    result = {
                      error: `Unknown tool: ${slot.name || '(missing name)'}`
                    };
                  }
                } catch (error) {
                  result = {
                    error:
                      error instanceof Error ? error.message : String(error)
                  };
                }
                let serialized;
                try {
                  serialized = JSON.stringify(result);
                } catch {
                  serialized = String(result);
                }
                if (serialized === undefined) serialized = 'null';
                const status =
                  result &&
                  typeof result === 'object' &&
                  typeof result.error === 'string' &&
                  result.error !== ''
                    ? 'error'
                    : 'ok';
                pushTrace({
                  type: 'tool_result',
                  workerId,
                  intentId: intent.id,
                  iteration: intentIterations,
                  tool: slot.name,
                  name: slot.name,
                  callId: slot.callId,
                  status,
                  ...(repeatBlocked ? { repeatBlocked: true } : {}),
                  durationMs: Math.max(0, nowMs() - startMs),
                  resultPreview: truncateText(
                    redactSensitiveText(serialized),
                    300
                  ),
                  resultTruncated: serialized.length > 300
                });
                const historyContent = compactToolResultForHistory(
                  slot.name,
                  result
                );
                results[index] = {
                  slot,
                  result,
                  factsAdded,
                  completion,
                  serialized,
                  historyContent,
                  repeatBlocked,
                  verifiedFacts
                };
              }
            };
            const slotWorkers = Math.min(effectiveToolConcurrency, slots.length);
            const runners = [];
            for (let index = 0; index < slotWorkers; index += 1) {
              runners.push(runSlot());
            }
            await Promise.all(runners);

            let toolCompletion = null;
            const verifiedFacts = [];
            for (const entry of results) {
              if (!entry) continue;
              workerState.factsAdded += entry.factsAdded;
              if (entry.completion) {
                toolCompletion = entry.completion;
              }
              if (Array.isArray(entry.verifiedFacts)) {
                verifiedFacts.push(...entry.verifiedFacts);
              }
              history.push({
                role: 'tool',
                tool_call_id: entry.slot.callId,
                ...(entry.slot.name !== '' ? { name: entry.slot.name } : {}),
                content: entry.historyContent
              });
            }
            graph.recordWorkerUpdate(workerId, {
              status: 'working',
              currentIntentId: intent.id,
              toolsUsed: workerState.toolsUsed,
              factsAdded: workerState.factsAdded
            });
            if (verifiedFacts.length > 0) {
              const primary = verifiedFacts[0];
              const primaryId =
                primary && typeof primary.id === 'string' ? primary.id : 'fact';
              const primaryTitle =
                primary && typeof primary.title === 'string' && primary.title.trim() !== ''
                  ? truncateText(primary.title.trim(), 100)
                  : '';
              const followUps = createChainFollowUpIntents(
                intent,
                verifiedFacts,
                workerId
              );
              let summary;
              if (followUps.length > 0) {
                summary = `Closed on verified Fact ${primaryId}${
                  primaryTitle !== '' ? ` (${primaryTitle})` : ''
                }; chain continues in follow-up Intent.`;
              } else {
                noConcreteLeadSeen = true;
                summary = `Closed on verified Fact ${primaryId}${
                  primaryTitle !== '' ? ` (${primaryTitle})` : ''
                }; no concrete lead (endpoint/path/token) in the finding, chain stops.`;
              }
              graph.closeIntent(intent.id, {
                summary,
                factId: primaryId
              });
              intentSummary = summary;
              intentClosedByFact = true;
              intentDone = true;
              break;
            }
            if (toolCompletion) {
              intentSummary = toolCompletion.summary;
              intentCompletedByTool = true;
              intentDone = true;
              break;
            }
            if (skipped) {
              limitNote = Number.isFinite(effectiveMaxToolCalls)
                ? `Reached the global maximum of ${effectiveMaxToolCalls} tool call(s) before finishing intent ${intent.id}.`
                : `Tool-call budget reached before finishing intent ${intent.id}.`;
              break;
            }
          }

          if (intent.createdBy === 'engine-chain-probe' && !intentClosedByFact) {
            noConcreteLeadSeen = true;
          }

          if (!intentCompletedByTool && !intentClosedByFact) {
            const finalSummary =
              intentSummary ||
              limitNote ||
              lastModelContent ||
              `Worker ${workerId} completed intent ${intent.id}.`;
            graph.completeIntent(intent.id, {
              status: 'done',
              summary: finalSummary
            });
          }

          workerState.status = 'idle';
          workerState.currentIntentId = null;
          graph.recordWorkerUpdate(workerId, {
            status: 'idle',
            currentIntentId: null,
            toolsUsed: workerState.toolsUsed,
            factsAdded: workerState.factsAdded
          });
          if (effectiveWorkers > 1) {
            await delay(25);
          }
        }
        graph.recordWorkerFinish(workerId, { status: 'done' });
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        const activeIntentId = workerState.currentIntentId;
        pushTrace({
          type: 'worker_error',
          workerId,
          ...(activeIntentId ? { intentId: activeIntentId } : {}),
          phase: 'worker_error',
          error: message,
          ...(error && typeof error === 'object'
            ? {
                apiStatus: error.status ?? null,
                apiErrorBody: error.apiErrorBody ?? null,
                apiErrorBodyTruncated: error.apiErrorBodyTruncated === true
              }
            : {})
        });
        workerErrors.push(`${workerId}: ${message}`);
        const snap = graph.snapshot();
        const stillClaimed = snap.intents.find(
          (intent) =>
            intent.status === 'claimed' && intent.claimedBy === workerId
        );
        if (stillClaimed) {
          graph.completeIntent(stillClaimed.id, {
            status: 'blocked',
            summary: `Worker ${workerId} error: ${message}`
          });
        }
        workerState.status = 'error';
        workerState.currentIntentId = null;
        graph.recordWorkerUpdate(workerId, {
          status: 'error',
          currentIntentId: null,
          toolsUsed: workerState.toolsUsed,
          factsAdded: workerState.factsAdded
        });
        graph.recordWorkerFinish(workerId, { status: 'error' });
      }
    }

    const workerIds = [];
    for (let index = 0; index < effectiveWorkers; index += 1) {
      workerIds.push(`worker-${index + 1}`);
    }
    for (const workerId of workerIds) {
      graph.recordWorkerStart(workerId);
    }
    await Promise.all(workerIds.map((workerId) => runWorker(workerId)));

    const finalGraph = graph.snapshot();
    const finalStats = graph.stats();
    const stopReason = stopInfo?.reason ?? 'goal_reached';
    const stopDetail = stopInfo?.detail ?? '';
    const intentSummaries = finalGraph.intents
      .map((intent) => (typeof intent.summary === 'string' ? intent.summary.trim() : ''))
      .filter((summary) => summary !== '');
    let summary =
      intentSummaries.length > 0
        ? intentSummaries.join(' ')
        : `Fact-Intent Graph assessment finished with ${finalStats.facts} verified fact(s), ${finalStats.intents.done} done intent(s), ${finalStats.intents.open} open intent(s), and ${finalStats.hints} operator hint(s).`;
    if (stopDetail !== '') {
      summary = `${summary} Stop reason (${stopReason}): ${stopDetail}`.trim();
    }
    if (workerErrors.length > 0) {
      summary = `${summary} Worker errors: ${workerErrors.join('; ')}`.trim();
    }

    const findings = cloneValue(finalGraph.facts);
    const verifications = findings.map((fact) => ({
      ...cloneValue(fact.verification || {}),
      id: `verify-${fact.id}`,
      findingId: fact.id,
      ...(fact.tool ? { tool: fact.tool } : {})
    }));

    return {
      summary,
      findings,
      verifications,
      graph: finalGraph,
      intents: finalGraph.intents,
      hints: finalGraph.hints,
      aiTrace,
      telemetry: {
        workers: effectiveWorkers,
        iterations: totalIterations,
        toolCalls: totalToolCallsUsed,
        facts: finalStats.facts,
        intents: finalStats.intents.total,
        hints: finalStats.hints,
        workerErrors: workerErrors.length,
        elapsedMs: elapsedMs(),
        tokens: {
          prompt: tokenTotals.prompt,
          completion: tokenTotals.completion,
          total: tokenTotals.total
        },
        tokenBudget: effectiveTokenBudget,
        maxIterations: effectiveMaxIterations,
        maxRunIterations: effectiveMaxRunIterations,
        stopReason,
        ...(stopDetail !== '' ? { stopDetail } : {}),
        toolConcurrency: effectiveToolConcurrency,
        finished: true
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
  tokenBudget,
  maxRepeatedCalls,
  maxHistoryChars,
  maxHistoryMessages,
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
  listKaliAdaptersImpl,
  networkReconAgent,
  networkReportAgent,
  now,
  env,
  hints,
  workers,
  concurrency,
  signal
} = {}) {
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

  let report =
    typeof reportAgent === 'function'
      ? reportAgent
      : null;
  function getReportAgent() {
    if (!report) {
      report = createAiReportAgent({
        apiKey,
        model,
        insecureTls: insecureTls === true,
        fetchImpl,
        endpoint,
        maxToolCalls,
        maxIterations,
        tokenBudget,
        maxRepeatedCalls,
        maxHistoryChars,
        maxHistoryMessages,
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
        listKaliAdaptersImpl,
        now,
        env,
        hints,
        workers,
        concurrency,
        signal
      });
    }
    return report;
  }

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
      return getReportAgent()(context);
    }
    return fallback(context);
  };
}

export default createAiEngine;
