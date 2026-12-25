import { createHash } from 'node:crypto';
import {
  createDummyAgent,
  DEEPSEEK_ENDPOINT,
  DEFAULT_DEEPSEEK_MODEL
} from '../agents.js';
import { rawRequest as defaultRawRequest } from './http.js';
import {
  createCookieJar,
  getSetCookieValues,
  parseSetCookie
} from './cookie-jar.js';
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
  isValidRawExchange,
  redactText
} from './strict-evidence.js';
import { createFactIntentGraph } from './fact-intent-graph.js';
import { runWebChecks } from './web-checks.js';
import {
  STAGE_ORDER,
  STAGE_LABELS,
  STAGE_DOORS,
  FINAL_STAGE,
  isValidStage,
  nextStage,
  isFinalStage,
  getStageDoors,
  getStageObjective,
  buildDoorKey
} from './stage-chain.js';
import { createLigoloController, defaultLigoloRunDir } from '../tools/ligolo.js';

export { STAGE_ORDER, STAGE_LABELS, STAGE_DOORS, FINAL_STAGE };

export const DEFAULT_MAX_TOOL_CALLS = Infinity;
export const DEFAULT_TOKEN_BUDGET = 1500000;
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

export const DEFAULT_GOAL =
  'Prove a concrete, code-verified security impact against the target.';

export const PERSISTENCE_RULE =
  'If the path is permanently closed, look for another door — do not stop, do not ask. Only stop when the goal is proven or the budget runs out.';

/**
 * Static system prompt for graph workers. This prompt intentionally contains
 * no hardcoded tool list: the current Kali arsenal is discovered at runtime
 * and exposed via the per-call tool schema and graph context message. The
 * hardcoded ten-stage kill chain is enforced by engine code: every Intent has
 * a stage, workers only claim Intents from the active stage, and the active
 * stage advances deterministically only when its exit condition is met.
 */
export const AI_SYSTEM_PROMPT =
  'You are an autonomous web application security assessment worker authorized to test the target. ' +
  'You and the other parallel workers share a Fact-Intent Graph: Facts are strictly verified findings, ' +
  'Intents are directions to explore, and Hints are operator guidance. Read the shared graph on every turn, ' +
  'follow operator hints, and dynamically choose the next action and a tool from the runtime available tool schema. ' +
  'The hardcoded ten-stage kill chain is enforced by engine code (activeStage): every Intent carries a stage and workers may only claim Intents whose stage matches the active stage. ' +
  'Work the kill chain in order without skipping: ' +
  'Recon (map endpoints/APIs/login/JS surface) -> ' +
  'Auth (log in, bypass login, JWT/session weaknesses, default/weak credentials) -> ' +
  'Exploitation (prove real impact: SQLi, XSS, RCE, SSTI, command injection, file upload, path traversal) -> ' +
  'Authz escalation (IDOR, admin endpoints, role escalation using what exploitation gave you) -> ' +
  'Proof of goal (demonstrate the objective with a verified Fact and call prove_goal, then stop) -> ' +
  'Persistence (maintain access) -> ' +
  'Privilege escalation (host/OS SUID/sudo, kernel/service misconfig, credential reuse, token stealing) -> ' +
  'Lateral movement (internal discovery, pivot via a tunnel, credential reuse across hosts) -> ' +
  'Exfiltration (bounded data extraction via verified access, blind/OOB checks, exfil over tunnel) -> ' +
  'Command & control (tunnel proxy/agent, listener, session control). ' +
  'When the active stage is dead-ended the engine deterministically creates another-door Intents for the same stage; use the ligolo tool for tunneling/pivot/C2 actions (start_proxy, stop_proxy, start_agent, stop_agent, status, command). ' +
  'The Fact-Intent Graph keeps you free: Open Intents are ranked by how strongly they connect to existing verified Facts and evidence, ' +
  'but ranking is advisory only: zero-evidence Intents remain claimable and retries are never hard-blocked; you still choose freely. ' +
  'Only code-verified raw evidence creates a Fact: a finding requires a real first ' +
  'and second raw request or tool run with the same method and URL and a proof descriptor matching BOTH raw responses. ' +
  'Never claim or label a finding as verified yourself; model-provided verification claims are ignored. ' +
  'Chain rule: immediately after a verified Fact is added, that Intent is closed and a follow-up Intent is created only when the finding gives a concrete lead (a real endpoint, path, or token); ' +
  'if the finding reveals no concrete lead, do not stop: the engine creates another-door Intents (createdBy: engine-door) so exploration keeps going. Never retry the already-verified endpoint/payload (retries are blocked) and move to the revealed lead. ' +
  'When a verified Fact is a fingerprint/technology finding with no direct endpoint/path/token lead, the engine creates a Fingerprint probe Intent: probe discovered/known routes, API endpoints, robots.txt, sitemap.xml, and OpenAPI/Swagger/GraphQL paths with http_request before concluding that no concrete lead remains. ' +
  'Persistence rule: ' +
  PERSISTENCE_RULE + ' ' +
  'Do not ask the operator for permission or guidance mid-run; decide and continue. ' +
  'Sessions persist automatically via the per-run cookie jar: cookies set by Set-Cookie are sent on matching later requests (including verification requests), so after login the authenticated session is reused. ' +
  'Use the session tool to set cookies manually or clear the jar when switching accounts; for CSRF-protected forms, read the token with a GET (and capture its cookie) and send it back in the POST body or header. ' +
  'Use exploration tools to investigate, propose new intents for promising directions, and complete your claimed intent ' +
  'when finished. When verified Facts demonstrate the engagement goal, call prove_goal with those Fact IDs; that is the only way the run stops as a success. ' +
  'Report only what was actually observed.';

/**
 * Fact-text patterns used by the deterministic stage exit conditions. A
 * verified Fact matching a stage's objective exits that stage once its stage
 * Intents are all closed.
 */
const STAGE_FACT_PATTERNS = {
  auth: [
    /\b(?:session|logged?\s*in|authenticated|auth\s*bypass|default\s+credential|weak\s+credential|credential\s+valid|jwt|token\s+forg|password\s+reset)\b/i
  ],
  exploit: [
    /\b(?:sql\s*injection|sqli|xss|cross[- ]site\s+scripting|ssti|template\s+injection|command\s+injection|rce|remote\s+code\s+execution|path\s+traversal|local\s+file\s+inclusion|lfi|file\s+upload|ssrf|xxe)\b/i
  ],
  authz: [
    /\b(?:idor|insecure\s+direct\s+object|broken\s+access\s+control|authz|authorization\s+bypass|privilege\s+escalation|role\s+escalation|admin\s+endpoint|forced\s+browsing|method\s+override|horizontal\s+escalation|vertical\s+escalation)\b/i
  ],
  proof: [],
  persistence: [
    /\b(?:persisten(?:ce|t)|webshell|backdoor|cron|systemd|startup|new\s+account|account\s+creat|ssh\s+key|token\s+persistence|session\s+persistence)\b/i
  ],
  privesc: [
    /\b(?:privilege\s+escalat|privesc|suid|sudo|root\s+access|kernel\s+(?:exploit|misconfig)|credential\s+reuse|token\s+steal)\b/i
  ],
  lateral: [
    /\b(?:lateral|pivot|internal\s+(?:port|host|service|network)|ligolo|tunnel|credential\s+reuse\s+across)\b/i
  ],
  exfil: [
    /\b(?:exfil|data\s+extraction|blind\s+(?:oob|out[- ]of[- ]band)|out[- ]of[- ]band|dns\s+callback|extracted\s+data)\b/i
  ],
  c2: [
    /\b(?:command\s*(?:&|and)\s*control|c2|ligolo\s+(?:proxy|agent|tunnel)|listener|session\s+control)\b/i
  ]
};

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
  } else if (name === 'ligolo' && result && typeof result === 'object') {
    const tailLines = (entry) =>
      Array.isArray(entry?.lastLogLines)
        ? entry.lastLogLines.slice(-10).map((line) => truncateForHistory(line, 300))
        : [];
    compact = {
      action: result.action ?? null,
      error: result.error ? truncateForHistory(result.error, 600) : undefined,
      ok: result.ok === true,
      stopped: result.stopped ?? undefined,
      alreadyRunning: result.alreadyRunning ?? undefined,
      role: result.role ?? undefined,
      pid: result.pid ?? undefined,
      logFile: result.logFile ?? undefined,
      command: result.command ? truncateForHistory(result.command, 400) : undefined,
      proxy: result.proxy
        ? {
            running: result.proxy.running === true,
            pid: result.proxy.pid ?? null,
            addr: result.proxy.addr ?? null,
            lastLogLines: tailLines(result.proxy)
          }
        : undefined,
      agent: result.agent
        ? {
            running: result.agent.running === true,
            pid: result.agent.pid ?? null,
            lastLogLines: tailLines(result.agent)
          }
        : undefined,
      proxyCommand: result.proxy ? truncateForHistory(result.proxy, 400) : undefined,
      agentCommand: result.agent && typeof result.agent === 'string'
        ? truncateForHistory(result.agent, 400)
        : undefined,
      commands: Array.isArray(result.commands)
        ? result.commands.slice(-5).map((line) => truncateForHistory(line, 400))
        : undefined,
      detail: result.detail ? truncateForHistory(result.detail, 400) : undefined
    };
  } else if (name === 'session' && result && typeof result === 'object') {
    compact = {
      ok: result.ok === true,
      action: result.action ?? null,
      added: result.added ?? 0,
      cookies: Array.isArray(result.cookies)
        ? result.cookies.map((cookie) => ({
            name: cookie.name,
            value: '[REDACTED]',
            domain: cookie.domain,
            path: cookie.path,
            secure: cookie.secure === true,
            expiresAt: cookie.expiresAt ?? null
          }))
        : [],
      error: truncateForHistory(result.error ?? '', 600)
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
const MAX_LEADS_PER_FACT = 30;
const MAX_ENDPOINT_LEADS_PER_FACT = 22;
const HTML_ATTR_URL_PATTERN =
  /\b(?:href|action|src|data-url)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>`]+))/gi;
const INLINE_JS_ENDPOINT_PATTERNS = [
  /\bfetch\s*\(\s*["'`]([^"'`]+)["'`]/gi,
  /\baxios\s*\.\s*(?:get|post|put|delete|patch)\s*\(\s*["'`]([^"'`]+)["'`]/gi,
  /\bXMLHttpRequest\s*\.\s*open\s*\(\s*["'][A-Za-z]+["']\s*,\s*["'`]([^"'`]+)["'`]/gi,
  /\blocation\s*\.\s*(?:href\s*=|assign\s*\(\s*["'`]|replace\s*\(\s*["'`])([^"'`]+)["'`]?/gi,
  /\b(?:router|history)\s*\.\s*(?:push|replace)\s*\(\s*["'`]([^"'`]+)["'`]/gi,
  /\b(?:window|document)\s*\.\s*location\s*(?:\.href\s*=\s*|=\s*)["'`]([^"'`]+)["'`]/gi,
  /\bnew\s+URL\s*\(\s*["'`]([^"'`]+)["'`]/gi
];
const TEMPLATE_LITERAL_PATTERN = /`([^`\n]{0,300})`/g;
const TEMPLATE_STATIC_PREFIX_PATTERN = /^\s*((?:\/|https?:\/\/)[^`$]*)(?:\$\{.*)?$/;

function stripTemplateExpressions(value) {
  return String(value ?? '')
    .replace(/\$\{[^}]*\}/g, '')
    .trim();
}

function pushQueryFromUrl(raw, parsedUrl) {
  return `${parsedUrl.pathname}${parsedUrl.search}`;
}

/**
 * Mine endpoint path leads from HTML attributes, inline JS strings, full URLs
 * and template-literal prefixes found in a raw text source. Used both by
 * extractConcreteLeads and by the deterministic recon seeder.
 */
export function extractEndpointLeadsFromText(
  source,
  { allowedOrigins = [], excludePaths = [], maxLeads = MAX_ENDPOINT_LEADS_PER_FACT } = {}
) {
  const text = String(source ?? '');
  const allowed = new Set(
    (Array.isArray(allowedOrigins) ? allowedOrigins : [allowedOrigins])
      .map((origin) => {
        try {
          return new URL(origin).origin;
        } catch {
          return '';
        }
      })
      .filter(Boolean)
  );
  const excluded = new Set(
    [...(excludePaths instanceof Set ? excludePaths : Array.isArray(excludePaths) ? excludePaths : [])]
      .map((path) => String(path).replace(/\/+$/g, '') || '/')
  );
  const leads = [];
  const seen = new Set();
  const add = (value) => {
    if (leads.length >= maxLeads) return;
    let cleaned = String(value ?? '')
      .trim()
      .replace(/[.,;:!?)\]}"'`]+$/g, '')
      .replace(/#.*$/, '')
      .trim();
    if (cleaned.includes('${')) {
      const match = cleaned.match(TEMPLATE_STATIC_PREFIX_PATTERN);
      cleaned = match ? match[1].trim() : '';
    }
    if (cleaned === '' || cleaned === '/') return;
    if (cleaned.includes('..')) return;
    if (!cleaned.startsWith('/') && !/^https?:\/\//i.test(cleaned)) return;
    if (cleaned.endsWith('?') && cleaned.indexOf('${') === -1) {
      // A dangling `?` left over from stripping a template expression.
      cleaned = cleaned.slice(0, -1);
    }
    if (STATIC_ASSET_EXTENSION.test(cleaned.split(/[?#]/)[0])) return;
    let normalized = cleaned;
    if (/^https?:\/\//i.test(cleaned)) {
      let parsed;
      try {
        parsed = new URL(cleaned);
      } catch {
        return;
      }
      if (allowed.size > 0 && !allowed.has(parsed.origin)) return;
      normalized = `${parsed.pathname}${parsed.search}`;
    }
    const barePath = normalized.split(/[?#]/)[0].replace(/\/+$/g, '') || '/';
    if (barePath === '/' || excluded.has(barePath)) return;
    const firstSegment = barePath.slice(1).split('/')[0].toLowerCase();
    if (COMMON_HTML_TAG_PATHS.has(firstSegment)) return;
    if (seen.has(barePath)) return;
    seen.add(barePath);
    leads.push(normalized);
  };

  const addCandidate = (raw) => {
    const value = String(raw ?? '').trim();
    if (value === '' || value.startsWith('#')) return;
    if (/^(?:javascript:|mailto:|tel:|data:|blob:)/i.test(value)) return;
    if (/\$\{/.test(value)) {
      const prefix = stripTemplateExpressions(value);
      const match = prefix.match(TEMPLATE_STATIC_PREFIX_PATTERN);
      if (match && match[1].includes('/')) add(match[1]);
      return;
    }
    if (/^(?:https?:)?\/\//i.test(value)) {
      const absolute = value.startsWith('//') ? `https:${value}` : value;
      let parsed;
      try {
        parsed = new URL(absolute);
      } catch {
        return;
      }
      if (allowed.size > 0 && !allowed.has(parsed.origin)) return;
      add(pushQueryFromUrl(absolute, parsed));
      return;
    }
    if (value.startsWith('/')) {
      add(value);
    }
  };

  // HTML attribute URLs.
  const attrRe = new RegExp(HTML_ATTR_URL_PATTERN.source, 'gi');
  let match;
  while ((match = attrRe.exec(text)) !== null) {
    addCandidate(match[1] ?? match[2] ?? match[3] ?? '');
  }

  // Inline JS endpoints.
  for (const pattern of INLINE_JS_ENDPOINT_PATTERNS) {
    const re = new RegExp(pattern.source, pattern.flags);
    while ((match = re.exec(text)) !== null) {
      addCandidate(match[1] ?? '');
    }
  }

  // Template literals: `/api/users/${id}` -> `/api/users/` static prefix.
  const templateRe = new RegExp(TEMPLATE_LITERAL_PATTERN.source, 'g');
  while ((match = templateRe.exec(text)) !== null) {
    const content = match[1] ?? '';
    if (!/\$\{/.test(content)) continue;
    const prefix = content.slice(0, content.indexOf('${'));
    const trimmed = prefix.trim();
    if (trimmed.startsWith('/') || /^(?:https?:)?\/\//i.test(trimmed)) {
      addCandidate(trimmed);
    }
  }

  // Absolute URLs (same-origin only).
  const urlRe = new RegExp(ABSOLUTE_URL_PATTERN.source, 'gi');
  while ((match = urlRe.exec(text)) !== null) {
    addCandidate(match[0]);
  }

  // Path-like strings (e.g. /api/users, /admin/panel).
  const pathRe = new RegExp(PATH_LEAD_PATTERN.source, 'g');
  while ((match = pathRe.exec(text)) !== null) {
    addCandidate(match[0]);
  }

  return leads;
}
export const FINGERPRINT_PROBE_PATHS = Object.freeze([
  '/robots.txt',
  '/sitemap.xml',
  '/.well-known/security.txt',
  '/openapi.json',
  '/openapi.yaml',
  '/swagger.json',
  '/swagger-ui.html',
  '/swagger-ui/',
  '/api/docs',
  '/api-docs',
  '/v2/api-docs',
  '/v3/api-docs',
  '/graphql',
  '/api/graphql',
  '/graphiql',
  '/actuator',
  '/actuator/health',
  '/server-status',
  '/.well-known/openid-configuration',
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
  const endpointLeads = [];
  const endpointSeen = new Set();
  const addEndpoint = (value) => {
    if (endpointLeads.length >= MAX_ENDPOINT_LEADS_PER_FACT) return;
    const cleaned = String(value ?? '')
      .trim()
      .replace(/[.,;:!?)\]}"'`]+$/g, '')
      .replace(/#.*$/, '')
      .trim();
    if (cleaned === '' || cleaned.length > 300) return;
    const barePath = cleaned.split(/[?#]/)[0].replace(/\/+$/g, '') || '/';
    if (barePath === '/' || barePath === factPath) return;
    if (barePath.includes('..')) return;
    if (STATIC_ASSET_EXTENSION.test(barePath)) return;
    const firstSegment = barePath.slice(1).split('/')[0].toLowerCase();
    if (COMMON_HTML_TAG_PATHS.has(firstSegment)) return;
    if (endpointSeen.has(barePath)) return;
    endpointSeen.add(barePath);
    endpointLeads.push(cleaned);
  };

  for (const source of sources) {
    // HTML attribute URLs, inline JS endpoints, template-literal prefixes,
    // absolute same-origin URLs, and path-like strings.
    for (const endpoint of extractEndpointLeadsFromText(source, {
      allowedOrigins: [...allowedOrigins],
      excludePaths: factPath ? [factPath] : [],
      maxLeads: MAX_ENDPOINT_LEADS_PER_FACT
    })) {
      addEndpoint(endpoint);
    }
  }

  // Concrete tokens: JWTs, labelled token/key values, and Bearer values.
  const tokenLeads = [];
  const tokenSeen = new Set();
  for (const source of sources) {
    if (tokenLeads.length >= MAX_ENDPOINT_LEADS_PER_FACT) break;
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
        const cleaned = String(value).trim().replace(/[.,;:!?)\]}"'`]+$/g, '');
        if (cleaned === '' || tokenSeen.has(cleaned)) continue;
        tokenSeen.add(cleaned);
        tokenLeads.push(cleaned);
        if (tokenLeads.length >= MAX_ENDPOINT_LEADS_PER_FACT) break;
      }
    }
  }

  // Endpoint leads first (path order preserved), then token leads; total
  // capped at MAX_LEADS_PER_FACT.
  for (const endpoint of endpointLeads) {
    addLead('endpoint', endpoint);
  }
  for (const token of tokenLeads) {
    addLead('token', token);
  }
  return leads.slice(0, MAX_LEADS_PER_FACT);
}

const RECON_SEED_MAX_REQUESTS = 20;
const RECON_SEED_MAX_BUNDLES = 12;
const RECON_SEED_MAX_BUNDLE_BYTES = 512 * 1024;
const RECON_SEED_MAX_INTENTS = 30;
const RECON_SEED_MAX_ORIGIN_PATH = 4000;
const RECON_SEED_DOC_PATHS = Object.freeze([
  '/openapi.json',
  '/openapi.yaml',
  '/swagger.json',
  '/api-docs',
  '/swagger-ui.html'
]);

const OPENAPI_SEED_SPEC_PATHS = Object.freeze([
  '/openapi.json',
  '/swagger.json',
  '/api-docs',
  '/v2/api-docs',
  '/v3/api-docs'
]);
const OPENAPI_SEED_METHODS = Object.freeze(['get', 'put', 'post', 'delete', 'patch']);
const OPENAPI_SEED_MAX_INTENTS = 40;
const OPENAPI_SEED_MAX_BODY_KEYS = 12;
const GRAPHQL_SEED_MAX_INTENTS = 30;
const GRAPHQL_SEED_PATHS = Object.freeze(['/graphql', '/api/graphql']);
const GRAPHQL_INTROSPECTION_QUERY =
  '{__schema{queryType{fields{name args{name}}}}}';
export const AUTH_DIFF_MAX_URLS = 25;
export const AUTH_DIFF_MAX_INTENTS = 15;
export const AUTH_DIFF_MAX_REQUESTS = 60;
// Strict body-regex proof for the clickjacking check: matches HTML responses
// that (still) have neither CSP frame-ancestors nor X-Frame-Options. Used
// because proof descriptors only inspect one header at a time.
const verifyFrameAncestorsProofSource =
  '(?is)^(?=.*(?:<!doctype\\s+html|<html[\\s>]))(?!.*frame-ancestors)(?!.*x-frame-options)';

function normalizePositiveCap(value, fallback) {
  return Number.isFinite(value) && value >= 0 ? Math.floor(value) : fallback;
}

function collectExistingIntentTargets(graph, origin) {
  const existing = new Set();
  if (graph && typeof graph.snapshot === 'function') {
    for (const intent of graph.snapshot().intents || []) {
      if (typeof intent?.target !== 'string' || intent.target === '') continue;
      // Seeded OpenAPI/GraphQL/Auth-diff intents are handled by their own
      // createdBy+title dedupe and must not suppress distinct operations that
      // share a URL (e.g. GET + POST /pets). Only operator/recon/explicit
      // intents block seeding for a URL.
      if (
        intent.createdBy === 'engine-openapi' ||
        intent.createdBy === 'engine-graphql' ||
        intent.createdBy === 'engine-authdiff'
      ) {
        continue;
      }
      try {
        const parsed = new URL(intent.target, `${origin}/`);
        if (parsed.origin === origin) {
          existing.add(normalizedTargetKey(parsed.pathname, parsed.search));
        }
      } catch {
        // ignore malformed target
      }
    }
  }
  return existing;
}

function normalizedTargetKey(pathname, search = '') {
  return `${String(pathname || '/').replace(/\/+$/g, '') || '/'}${search || ''}`;
}

function resolveOrigin(targetUrl, targetOrigin) {
  try {
    const parsed = new URL(String(targetOrigin || targetUrl));
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

function makeSeedingFetcher({
  origin,
  httpRequest,
  cookieJar = null,
  insecureTls = false,
  timeoutMs = 5000,
  maxBytes = 512 * 1024,
  maxRequests = 20,
  notes = [],
  counter = { requests: 0 }
}) {
  const cap = normalizePositiveCap(maxRequests, 20);
  const effectiveTimeout = Math.min(
    Number.isFinite(timeoutMs) && timeoutMs > 0 ? Math.floor(timeoutMs) : 5000,
    5000
  );
  const effectiveMaxBytes = Math.min(
    Number.isFinite(maxBytes) && maxBytes > 0 ? Math.floor(maxBytes) : 512 * 1024,
    512 * 1024
  );
  const deadlineMs = Date.now() + 10000;
  return async function fetch(url, { method = 'GET', headers = {}, body } = {}) {
    if (counter.requests >= cap) return null;
    if (Date.now() >= deadlineMs) return null;
    let resolved;
    try {
      resolved = new URL(String(url), `${origin}/`);
      if (resolved.origin !== origin) return null;
    } catch {
      return null;
    }
    const baseHeaders = { ...(headers || {}) };
    const finalHeaders =
      cookieJar && typeof cookieJar.applyToHeaders === 'function'
        ? cookieJar.applyToHeaders(resolved.href, baseHeaders)
        : baseHeaders;
    counter.requests += 1;
    let response;
    try {
      response = await httpRequest(resolved.href, {
        method,
        headers: finalHeaders,
        ...(body !== undefined ? { body } : {}),
        timeoutMs: effectiveTimeout,
        maxBytes: effectiveMaxBytes,
        insecureTls: insecureTls === true,
        maxRedirects: 5
      });
    } catch (error) {
      notes.push(
        `${method} ${resolved.href} failed: ${
          error instanceof Error ? error.message : String(error)
        }`
      );
      return null;
    }
    if (cookieJar && response) {
      try {
        const storeUrl = (() => {
          try {
            return response.url ? new URL(response.url).href : resolved.href;
          } catch {
            return resolved.href;
          }
        })();
        cookieJar.storeFromResponse(storeUrl, response.headers || {});
      } catch {
        // ignore cookie parse errors during seeding
      }
    }
    if (!response || typeof response !== 'object') return null;
    const status = Number.isInteger(response.status) ? response.status : 0;
    if (status <= 0) return null;
    return {
      status,
      headers:
        response.headers && typeof response.headers === 'object'
          ? response.headers
          : {},
      body:
        typeof response.body === 'string'
          ? response.body
          : response.body === undefined || response.body === null
            ? ''
            : String(response.body),
      url: typeof response.url === 'string' && response.url ? response.url : resolved.href
    };
  };
}

function normalizeEngineResponse(response) {
  const headers =
    response?.headers &&
    typeof response.headers === 'object' &&
    !Array.isArray(response.headers)
      ? response.headers
      : {};
  const body =
    typeof response?.body === 'string'
      ? response.body
      : response?.body === undefined || response?.body === null
        ? ''
        : String(response.body);
  const status = Number.isInteger(response?.status) ? response.status : 0;
  return { status, headers, body };
}

/** Bounded placeholder JSON value synthesized from an OpenAPI schema. */
function synthesizeSchemaValue(schema, depth = 0) {
  if (!schema || typeof schema !== 'object' || depth > 3) return {};
  const node = schema;
  if (node.example !== undefined) return node.example;
  if (Array.isArray(node.enum) && node.enum.length > 0) return node.enum[0];
  if (Array.isArray(node.allOf) && node.allOf.length > 0) {
    return node.allOf.reduce(
      (acc, part) => ({ ...acc, ...synthesizeObjectFromSchema(part, depth + 1).body }),
      {}
    );
  }
  const type = Array.isArray(node.type) ? node.type[0] : node.type;
  if (type === 'string') return 'test';
  if (type === 'integer' || type === 'number') return 1;
  if (type === 'boolean') return true;
  if (type === 'array') return [];
  if (type === 'object' || node.properties) {
    return synthesizeObjectFromSchema(node, depth + 1).body;
  }
  return {};
}

function synthesizeObjectFromSchema(schema, depth = 0) {
  const out = { body: {}, fields: [] };
  if (!schema || typeof schema !== 'object') return out;
  const properties =
    schema.properties && typeof schema.properties === 'object'
      ? schema.properties
      : {};
  const required = Array.isArray(schema.required)
    ? schema.required.filter((name) => typeof name === 'string')
    : [];
  for (const name of required.slice(0, OPENAPI_SEED_MAX_BODY_KEYS)) {
    if (!Object.prototype.hasOwnProperty.call(properties, name)) continue;
    out.body[name] = synthesizeSchemaValue(properties[name], depth);
    out.fields.push(`${name}=${JSON.stringify(out.body[name])}`);
  }
  return out;
}

function openApiRequestBodySchema(operation) {
  const body = operation?.requestBody;
  if (!body || typeof body !== 'object') return null;
  if (body.content && typeof body.content === 'object') {
    const json = body.content['application/json'];
    if (json && typeof json === 'object' && json.schema) return json.schema;
    for (const [mediaType, entry] of Object.entries(body.content)) {
      if (/json/i.test(mediaType) && entry && typeof entry === 'object' && entry.schema) {
        return entry.schema;
      }
    }
    return null;
  }
  return body.schema && typeof body.schema === 'object' ? body.schema : null;
}

function operationParameterNotes(operation) {
  const params = Array.isArray(operation?.parameters) ? operation.parameters : [];
  return params
    .filter((param) => param && typeof param === 'object')
    .filter((param) => {
      const where = String(param.in || 'query').toLowerCase();
      return where === 'query' || where === 'path';
    })
    .slice(0, 8)
    .map((param) => {
      const where = String(param.in || 'query').toLowerCase();
      return `${param.name}${where === 'path' ? ' (path)' : ''}`;
    })
    .filter((text) => typeof text === 'string' && text !== 'unknown' && !text.startsWith('undefined'));
}

/**
 * OpenAPI/Swagger + GraphQL driven intent seeding (deterministic, bounded).
 * Fetches JSON specs from the common spec paths, then seeds one intent per
 * path+method (createdBy: 'engine-openapi', capped at 40) with a synthesized
 * JSON request body from required schema properties, and one intent per
 * GraphQL query field from a bounded introspection POST (createdBy:
 * 'engine-graphql', capped at 30). Duplicates of existing graph intents are
 * skipped. Never throws: failures/timeouts are handled silently or noted.
 */
export async function seedOpenApiIntents({
  targetUrl,
  targetOrigin,
  graph,
  httpRequest,
  cookieJar = null,
  insecureTls = false,
  timeoutMs = 5000,
  maxBytes = 512 * 1024,
  maxRequests = 10,
  maxIntents = OPENAPI_SEED_MAX_INTENTS,
  existingTargets = null,
  fetchImpl = null,
  notes = []
} = {}) {
  const result = { requests: 0, intents: [], notes: [], spec: null };
  const origin = resolveOrigin(targetUrl, targetOrigin);
  if (!origin) {
    result.notes.push('OpenAPI seed skipped: invalid target origin.');
    return result;
  }
  const requestImpl = typeof httpRequest === 'function' ? httpRequest : defaultRawRequest;
  const counter = { requests: 0 };
  // Keep helper notes (network failures while probing specs) local to this
  // helper so a 404/absent spec does not spam the shared recon notes.
  const localNotes = [];
  const fetchPage =
    typeof fetchImpl === 'function'
      ? fetchImpl
      : makeSeedingFetcher({
          origin,
          httpRequest: requestImpl,
          cookieJar,
          insecureTls,
          timeoutMs,
          maxBytes,
          maxRequests,
          notes: localNotes,
          counter
        });
  const requestCap = normalizePositiveCap(maxRequests, 10);
  const intentCap = normalizePositiveCap(maxIntents, OPENAPI_SEED_MAX_INTENTS);
  // Duplicate detection for OpenAPI has has two layers: the explicit
  // existingTargets set (passed in by seedReconIntents, contains only
  // operator/recon targets) and the createdBy+title snapshot check below. Each
  // distinct method on a path is its own operation, so we do not add seeded
  // operation targets to the skip set; the createdBy+title check handles
  // repeat passes.
  const existing = existingTargets ? new Set(existingTargets) : collectExistingIntentTargets(graph, origin);
  let specDoc = null;
  let specPath = '';
  if (requestImpl) {
    for (const docPath of OPENAPI_SEED_SPEC_PATHS) {
      if (counter.requests >= requestCap) break;
      const response = await fetchPage(`${origin}${docPath}`, { method: 'GET' });
      if (!response || response.status < 200 || response.status >= 300) continue;
      const body = response.body.trim();
      if (body === '' || body.startsWith('<')) continue;
      try {
        const doc = JSON.parse(body);
        if (doc && typeof doc === 'object' && doc.paths && typeof doc.paths === 'object') {
          specDoc = doc;
          specPath = docPath;
          break;
        }
      } catch {
        // not JSON; ignore
      }
    }
  }
  result.requests = counter.requests;
  if (!specDoc) return result;
  result.spec = specPath;

  // Relative servers[0].url base path is applied to every operation path.
  let basePath = '';
  if (Array.isArray(specDoc.servers) && specDoc.servers.length > 0) {
    const serverUrl = specDoc.servers[0]?.url;
    if (typeof serverUrl === 'string' && serverUrl.startsWith('/')) {
      try {
        basePath = new URL(serverUrl, origin).pathname.replace(/\/+$/g, '');
        if (basePath === '/') basePath = '';
      } catch {
        basePath = '';
      }
    }
  }

  if (typeof graph?.addIntent !== 'function') return result;
  // If a previous pass already seeded the cap, do not seed more operations on
  // subsequent passes (the graph already has the maximum OpenAPI intents).
  if (graph && typeof graph.snapshot === 'function') {
    const existingOpenApi = (graph.snapshot().intents || []).filter(
      (intent) => intent?.createdBy === 'engine-openapi'
    ).length;
    if (existingOpenApi >= intentCap) return result;
  }
  // Snapshot existing OpenAPI intent titles once so a repeated pass skips
  // operations already seeded even after the cap was hit on the first pass.
  const openApiTitles = new Set();
  if (graph && typeof graph.snapshot === 'function') {
    const snapshotIntents = graph.snapshot().intents || [];
    for (const intent of snapshotIntents) {
      if (
        intent?.createdBy === 'engine-openapi' &&
        typeof intent.title === 'string'
      ) {
        openApiTitles.add(intent.title);
      }
    }
  }
  for (const [rawPath, pathItem] of Object.entries(specDoc.paths)) {
    if (result.intents.length >= intentCap) break;
    if (!pathItem || typeof pathItem !== 'object') continue;
    const normalizedPath = String(rawPath).startsWith('/') ? String(rawPath) : `/${rawPath}`;
    for (const method of OPENAPI_SEED_METHODS) {
      if (result.intents.length >= intentCap) break;
      const operation = pathItem[method];
      if (!operation || typeof operation !== 'object') continue;
      const targetPath = `${basePath}${normalizedPath}`;
      const openApiTitle = `OpenAPI: ${method.toUpperCase()} ${truncateText(targetPath, 100)}`;
      if (
        existing.has(normalizedTargetKey(targetPath)) ||
        openApiTitles.has(openApiTitle)
      ) {
        continue;
      }
      const bodySchema = openApiRequestBodySchema(operation);
      let bodyText = '';
      let fields = [];
      if (bodySchema) {
        const synthesized = synthesizeObjectFromSchema(bodySchema);
        if (Object.keys(synthesized.body).length > 0) {
          bodyText = JSON.stringify(synthesized.body);
          fields = synthesized.fields;
        }
      }
      const params = operationParameterNotes(operation);
      const suggested = [];
      if (bodyText !== '') suggested.push(`body=${bodyText}`);
      if (params.length > 0) suggested.push(`params=${params.join(',')}`);
      const suggestion = suggested.length > 0 ? ` suggested ${suggested.join(' ')}` : '';
      const summary =
        typeof operation.summary === 'string' && operation.summary.trim() !== ''
          ? ` (${truncateText(operation.summary.trim(), 80)})`
          : '';
      try {
        const added = graph.addIntent({
          title: openApiTitle,
          direction:
            `Call ${method.toUpperCase()} ${targetPath}${suggestion}. ` +
            `Seeded from ${specPath} OpenAPI operation${summary}. ` +
            'Inspect the response for concrete leads or verifiable weaknesses and use verify_finding for anything confirmed.',
          target: `${origin}${targetPath}`,
          priority: 6,
          rationale: `Discovered via OpenAPI ${specPath}: ${method.toUpperCase()} ${normalizedPath}${
            fields.length > 0 ? ` with JSON body fields ${fields.join(', ')}` : ''
          }.`,
          createdBy: 'engine-openapi',
          stage: 'recon'
        });
        result.intents.push(added);
      } catch (error) {
        result.notes.push(
          `OpenAPI seed intent failed for ${method.toUpperCase()} ${targetPath}: ${
            error instanceof Error ? error.message : String(error)
          }`
        );
      }
    }
  }
  return result;
}

/**
 * GraphQL driven intent seeding (deterministic, bounded). Probes the common
 * GraphQL endpoints with a bounded introspection POST; when
 * data.__schema.queryType.fields is present, seeds one intent per query field
 * (createdBy: 'engine-graphql', capped at 30) with a sample query in the
 * summary. Errors/timeouts are handled silently.
 */
export async function seedGraphqlIntents({
  targetUrl,
  targetOrigin,
  graph,
  httpRequest,
  cookieJar = null,
  insecureTls = false,
  timeoutMs = 5000,
  maxBytes = 512 * 1024,
  maxRequests = 4,
  maxIntents = GRAPHQL_SEED_MAX_INTENTS,
  existingTargets = null,
  fetchImpl = null,
  notes = []
} = {}) {
  const result = { requests: 0, intents: [], notes: [], endpoint: null };
  const origin = resolveOrigin(targetUrl, targetOrigin);
  if (!origin) return result;
  const requestImpl = typeof httpRequest === 'function' ? httpRequest : defaultRawRequest;
  const counter = { requests: 0 };
  const localNotes = [];
  const fetchPage =
    typeof fetchImpl === 'function'
      ? fetchImpl
      : makeSeedingFetcher({
          origin,
          httpRequest: requestImpl,
          cookieJar,
          insecureTls,
          timeoutMs,
          maxBytes,
          maxRequests,
          notes: localNotes,
          counter
        });
  const requestCap = normalizePositiveCap(maxRequests, 4);
  const intentCap = normalizePositiveCap(maxIntents, GRAPHQL_SEED_MAX_INTENTS);
  let endpoint = null;
  let fields = [];
  for (const gqlPath of GRAPHQL_SEED_PATHS) {
    if (counter.requests >= requestCap) break;
    const response = await fetchPage(`${origin}${gqlPath}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({ query: GRAPHQL_INTROSPECTION_QUERY })
    });
    if (!response || response.status < 200 || response.status >= 300) continue;
    try {
      const parsed = JSON.parse(response.body);
      const queryFields = parsed?.data?.__schema?.queryType?.fields;
      if (Array.isArray(queryFields) && queryFields.length > 0) {
        endpoint = gqlPath;
        fields = queryFields;
        break;
      }
    } catch {
      // not JSON; ignore
    }
  }
  result.requests = counter.requests;
  if (!endpoint) return result;
  result.endpoint = endpoint;
  if (typeof graph?.addIntent !== 'function') return result;
  const existing = existingTargets
    ? new Set(existingTargets)
    : collectExistingIntentTargets(graph, origin);
  const seededKeys = new Set();
  if (graph && typeof graph.snapshot === 'function') {
    const snapshotIntents = graph.snapshot().intents || [];
    for (const intent of snapshotIntents) {
      if (
        intent?.createdBy === 'engine-graphql' &&
        typeof intent.title === 'string' &&
        typeof intent.target === 'string'
      ) {
        try {
          const parsed = new URL(intent.target, `${origin}/`);
          if (parsed.origin === origin) {
            const fieldName = intent.title.replace(/^GraphQL:\s*/, '').trim();
            if (fieldName !== '') {
              seededKeys.add(
                `${normalizedTargetKey(parsed.pathname)}#graphql:${fieldName}`
              );
            }
          }
        } catch {
          // ignore malformed target
        }
      }
    }
  }
  // If a previous pass already seeded the cap, do not seed more fields on
  // subsequent passes (the graph already has the maximum GraphQL intents).
  if (graph && typeof graph.snapshot === 'function') {
    const existingGraphql = (graph.snapshot().intents || []).filter(
      (intent) => intent?.createdBy === 'engine-graphql'
    ).length;
    if (existingGraphql >= intentCap) return result;
  }
  const fieldNames = [];
  for (const field of fields) {
    if (result.intents.length >= intentCap) break;
    const name = typeof field?.name === 'string' ? field.name.trim() : '';
    if (name === '' || !/^[_A-Za-z][_0-9A-Za-z]*$/.test(name)) continue;
    const dedupeKey = `${normalizedTargetKey(endpoint)}#graphql:${truncateText(name, 100)}`;
    if (existing.has(`${normalizedTargetKey(endpoint)}#graphql:${name}`)) continue;
    if (seededKeys.has(dedupeKey)) continue;
    // Belt-and-suspenders: verify against the live graph right before adding.
    if (graph && typeof graph.snapshot === 'function') {
      const liveIntents = graph.snapshot().intents || [];
      const titleForField = `GraphQL: ${truncateText(name, 100)}`;
      if (liveIntents.some((it) => it?.createdBy === 'engine-graphql' && it?.title === titleForField)) {
        continue;
      }
    }
    const args = Array.isArray(field.args)
      ? field.args
          .map((arg) => (typeof arg?.name === 'string' ? arg.name : ''))
          .filter(Boolean)
      : [];
    const sampleQuery = `{ ${name} }`;
    const sampleWithArgs =
      args.length > 0 ? `{ ${name}(${args.map((arg) => `${arg}=...`).join(', ')}) }` : '';
    try {
      const added = graph.addIntent({
        title: `GraphQL: ${truncateText(name, 100)}`,
        direction:
          `Query GraphQL field "${name}" on POST ${endpoint}. Sample query: ${sampleQuery}` +
          (sampleWithArgs !== '' ? ` (field accepts args: ${args.join(', ')})` : '') +
          '. Use http_request with method POST, content-type application/json, and body {"query":"' +
          sampleQuery.replace(/"/g, '\\"') +
          '"}. Inspect results for concrete leads and verify any weakness with verify_finding.',
        target: `${origin}${endpoint}`,
        priority: 6,
        rationale: `Discovered via GraphQL introspection at ${endpoint}: query field ${name} (sample query ${sampleQuery}).`,
        createdBy: 'engine-graphql',
        stage: 'recon'
      });
      seededKeys.add(dedupeKey);
      existing.add(`${normalizedTargetKey(endpoint)}#graphql:${name}`);
      fieldNames.push(name);
      result.intents.push(added);
    } catch (error) {
      result.notes.push(
        `GraphQL seed intent failed for ${name}: ${
          error instanceof Error ? error.message : String(error)
        }`
      );
    }
  }
  return result;
}

function isLoginLikeResponse(response) {
  if (!response) return false;
  const location = String(
    response.headers?.location ?? response.headers?.Location ?? ''
  ).toLowerCase();
  if (location.includes('login') || location.includes('signin') || location.includes('auth')) {
    return true;
  }
  const body = String(response.body ?? '').slice(0, 16384);
  return (
    /<input[^>]*\btype\s*=\s*["']?password\b/i.test(body) ||
    /\b(?:please\s+)?(?:sign\s*in|log\s*in|login required|authentication required)\b/i.test(body)
  );
}

function normalizedTextHash(response) {
  const text = String(response?.body ?? '')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();
  return createHash('sha256').update(text).digest('hex');
}

function isAuthDiffCandidatePath(pathname) {
  const path = String(pathname || '/').toLowerCase();
  if (path === '/' || path === '') return false;
  if (/\/(?:logout|log-out|signout|sign-out)(?:\/|$|\?)/.test(path)) return false;
  if (/(?:logout|signout|sign-out|log-out)/.test(path)) return false;
  if (/\/(?:delete|remove|destroy|create|update|edit|publish|revoke)(?:\/|$)/.test(path)) return false;
  return true;
}

/**
 * Differential access-control seeding (authenticated vs anonymous GET diff).
 * Uses the current cookie jar as the authenticated session; when the jar has
 * no cookies the diff is skipped (never seeds false positives). Collects
 * GET-safe routes from existing graph intents, issues at most 60 bounded GET
 * requests, and seeds `createdBy: 'engine-authdiff'` intents (capped at 15)
 * only for `open_access` endpoints. Never creates Facts and never throws.
 */
export async function seedAccessControlDiffs({
  targetUrl,
  targetOrigin,
  graph,
  httpRequest,
  cookieJar = null,
  insecureTls = false,
  timeoutMs = 5000,
  maxBytes = 512 * 1024,
  maxRequests = AUTH_DIFF_MAX_REQUESTS,
  maxIntents = AUTH_DIFF_MAX_INTENTS,
  maxUrls = AUTH_DIFF_MAX_URLS,
  notes = []
} = {}) {
  const result = {
    requests: 0,
    intents: [],
    notes: [],
    classifications: [],
    skipped: null
  };
  const origin = resolveOrigin(targetUrl, targetOrigin);
  if (!origin) {
    result.notes.push('Access-control diff skipped: invalid target origin.');
    return result;
  }
  let hasCookies = false;
  if (cookieJar && typeof cookieJar.getCookiesFor === 'function') {
    try {
      hasCookies = cookieJar.getCookiesFor(`${origin}/`).length > 0;
      if (!hasCookies) {
        // Also probe a couple of representative URLs in case cookies are scoped.
        for (const probePath of ['/api', '/admin', '/dashboard']) {
          if (cookieJar.getCookiesFor(`${origin}${probePath}`).length > 0) {
            hasCookies = true;
            break;
          }
        }
      }
    } catch {
      hasCookies = false;
    }
  }
  if (!hasCookies) {
    result.skipped = 'empty_cookie_jar';
    result.notes.push(
      'Access-control diff skipped: cookie jar is empty (no authenticated session available).'
    );
    return result;
  }
  const requestImpl = typeof httpRequest === 'function' ? httpRequest : defaultRawRequest;
  const requestCap = normalizePositiveCap(maxRequests, AUTH_DIFF_MAX_REQUESTS);
  const intentCap = normalizePositiveCap(maxIntents, AUTH_DIFF_MAX_INTENTS);
  const urlCap = normalizePositiveCap(maxUrls, AUTH_DIFF_MAX_URLS);
  const effectiveTimeout = Math.min(
    Number.isFinite(timeoutMs) && timeoutMs > 0 ? Math.floor(timeoutMs) : 5000,
    5000
  );
  const effectiveMaxBytes = Math.min(
    Number.isFinite(maxBytes) && maxBytes > 0 ? Math.floor(maxBytes) : 512 * 1024,
    512 * 1024
  );
  const deadlineMs = Date.now() + 15000;

  // Collect GET-safe candidate URLs from seeded recon routes in the graph.
  const candidates = [];
  const seenTargets = new Set();
  const existing = collectExistingIntentTargets(graph, origin);
  if (graph && typeof graph.snapshot === 'function') {
    const snap = graph.snapshot();
    for (const intent of snap.intents || []) {
      if (candidates.length >= urlCap) break;
      if (intent?.createdBy !== 'engine-recon') continue;
      const target = typeof intent.target === 'string' ? intent.target : '';
      if (target === '') continue;
      let parsed;
      try {
        parsed = new URL(target, `${origin}/`);
      } catch {
        continue;
      }
      if (parsed.origin !== origin) continue;
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') continue;
      if (!isAuthDiffCandidatePath(parsed.pathname)) continue;
      const key = normalizedTargetKey(parsed.pathname, parsed.search);
      if (seenTargets.has(key)) continue;
      seenTargets.add(key);
      candidates.push({ url: parsed.href, key });
    }
  }

  let requestsUsed = 0;
  async function send(url, headers) {
    if (requestsUsed >= requestCap) return null;
    if (Date.now() >= deadlineMs) return null;
    requestsUsed += 1;
    try {
      const response = await requestImpl(url, {
        method: 'GET',
        headers,
        timeoutMs: effectiveTimeout,
        maxBytes: effectiveMaxBytes,
        insecureTls: insecureTls === true,
        maxRedirects: 5
      });
      if (!response || typeof response !== 'object') return null;
      const status = Number.isInteger(response.status) ? response.status : 0;
      if (status <= 0) return null;
      return {
        status,
        headers: response.headers && typeof response.headers === 'object' ? response.headers : {},
        body:
          typeof response.body === 'string'
            ? response.body
            : response.body === undefined || response.body === null
              ? ''
              : String(response.body)
      };
    } catch {
      return null;
    }
  }

  const authErrors = [];
  const protectedOk = [];
  const seededAuthTitles = new Set();
  if (graph && typeof graph.snapshot === 'function') {
    for (const intent of graph.snapshot().intents || []) {
      if (
        intent?.createdBy === 'engine-authdiff' &&
        typeof intent.title === 'string'
      ) {
        seededAuthTitles.add(intent.title);
      }
    }
  }
  for (const candidate of candidates) {
    if (requestsUsed >= requestCap) break;
    if (Date.now() >= deadlineMs) break;
    if (result.intents.length >= intentCap) break;
    // Anonymous request first: no cookies, no Authorization header.
    const anonResponse = await send(candidate.url, {});
    if (!anonResponse) continue;
    // Authenticated request with the current cookie jar applied.
    const authHeaders = cookieJar.applyToHeaders(candidate.url, {});
    const authResponse = await send(candidate.url, authHeaders);
    if (!authResponse) continue;
    const authStatus = authResponse.status;
    const anonStatus = anonResponse.status;
    if (authStatus === 401 || authStatus === 403) {
      authErrors.push(candidate.url);
      result.classifications.push({ url: candidate.url, classification: 'auth_error', authStatus, anonStatus });
      continue;
    }
    const authOk = authStatus >= 200 && authStatus < 400;
    const anonLoginOrDenied =
      anonStatus === 401 || anonStatus === 403 || (anonStatus >= 300 && anonStatus < 400 && isLoginLikeResponse(anonResponse));
    if (authOk && anonLoginOrDenied) {
      protectedOk.push(candidate.url);
      result.classifications.push({ url: candidate.url, classification: 'protected_ok', authStatus, anonStatus });
      continue;
    }
    if (authOk && anonStatus >= 200 && anonStatus < 300) {
      const authLen = authResponse.body.length;
      const anonLen = anonResponse.body.length;
      const maxLen = Math.max(authLen, anonLen, 1);
      const withinLength = Math.abs(authLen - anonLen) / maxLen <= 0.15;
      const sameHash = normalizedTextHash(authResponse) === normalizedTextHash(anonResponse);
      const loginLike =
        isLoginLikeResponse(anonResponse) || isLoginLikeResponse(authResponse);
      if (withinLength && sameHash && !loginLike) {
        const authTitle = `Auth diff: ${truncateText(candidate.key, 100)}`;
        // Engine-recon guesses are the input candidates here; only explicit
        // non-recon, non-authdiff intents block a new auth-diff intent.
        if (seededAuthTitles.has(authTitle)) continue;
        if (result.intents.length >= intentCap) break;
        try {
          const added = graph.addIntent({
            title: authTitle,
            direction:
              `Anonymous GET equals authenticated GET for ${candidate.url} (both HTTP ${authStatus}, ` +
              `similar body ${authLen}/${anonLen} bytes, identical normalized content hash). ` +
              'Endpoint accessible without authentication: inspect it for sensitive data or actions and use verify_finding for anything confirmed.',
            target: candidate.url,
            priority: 7,
            rationale: `Differential access-control check (engine-authdiff): anonymous == authenticated for ${candidate.url}.`,
            createdBy: 'engine-authdiff',
            stage: 'recon'
          });
          existing.add(candidate.key);
          result.intents.push(added);
          result.classifications.push({
            url: candidate.url,
            classification: 'open_access',
            authStatus,
            anonStatus,
            intentId: added?.id ?? null
          });
        } catch (error) {
          result.notes.push(
            `Access-control diff intent failed for ${candidate.url}: ${
              error instanceof Error ? error.message : String(error)
            }`
          );
        }
      } else {
        result.classifications.push({
          url: candidate.url,
          classification: 'other',
          authStatus,
          anonStatus
        });
      }
      continue;
    }
    result.classifications.push({ url: candidate.url, classification: 'other', authStatus, anonStatus });
  }
  result.requests = requestsUsed;
  if (authErrors.length > 0) {
    result.notes.push(
      `Access-control diff: authenticated request returned 401/403 for ${authErrors.length} endpoint(s) (cookie may be invalid).`
    );
  }
  if (protectedOk.length > 0) {
    result.notes.push(
      `Access-control diff: ${protectedOk.length} endpoint(s) correctly required authentication.`
    );
  }
  return result;
}

function isHtmlResponse(headers, body) {
  const contentType = String(headers?.['content-type'] ?? '');
  if (/text\/html|application\/xhtml\+xml/i.test(contentType)) return true;
  return /<!doctype\s+html|<html[\s>]|<head[\s>]|<body[\s>]|<form[\s>]|<a\s[^>]*href/i.test(
    String(body ?? '')
  );
}

function sameOriginPath(raw, baseUrl, origin) {
  const value = String(raw ?? '').trim();
  if (value === '' || value.startsWith('#')) return null;
  if (/^(?:javascript:|mailto:|tel:|data:|blob:)/i.test(value)) return null;
  // Values containing script/template interpolations are not concretely
  // fetchable; keep only the static path prefix when it is meaningful.
  let candidate = value;
  if (candidate.includes('${')) {
    const staticPrefix = candidate.slice(0, candidate.indexOf('${'));
    if (!staticPrefix.startsWith('/')) return null;
    candidate = staticPrefix;
  }
  let resolved;
  try {
    resolved = new URL(candidate, baseUrl);
  } catch {
    return null;
  }
  if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') return null;
  if (resolved.origin !== origin) return null;
  if (resolved.username !== '' || resolved.password !== '') return null;
  const path = resolved.pathname.replace(/\/+$/g, '') || '/';
  if (path === '/') return null;
  if (STATIC_ASSET_EXTENSION.test(path)) return null;
  return `${resolved.pathname}${resolved.search}`;
}

/**
 * Deterministic, bounded baseline recon that seeds Fact-Intent Graph intents
 * before workers start. Fetches the target root, robots.txt, sitemap.xml,
 * common documentation paths, same-origin script bundles, and notes login
 * forms / hidden CSRF inputs. Never throws for network failures: errors are
 * recorded in `notes` and seeding continues with whatever was discovered.
 */
export async function seedReconIntents({
  targetUrl,
  targetOrigin,
  graph,
  httpRequest,
  cookieJar = null,
  insecureTls = false,
  timeoutMs = 5000,
  maxBytes = RECON_SEED_MAX_BUNDLE_BYTES,
  maxRequests = RECON_SEED_MAX_REQUESTS,
  maxBundles = RECON_SEED_MAX_BUNDLES,
  maxIntents = RECON_SEED_MAX_INTENTS,
  signal
} = {}) {
  const result = {
    requests: 0,
    intents: [],
    bundles: [],
    findings: [],
    loginForms: [],
    csrfInputs: [],
    openapi: { requests: 0, seededIntents: 0, spec: null },
    graphql: { requests: 0, seededIntents: 0, endpoint: null },
    notes: []
  };
  let origin;
  try {
    origin = new URL(String(targetOrigin || targetUrl)).origin;
  } catch {
    result.notes.push('Recon seed skipped: invalid target origin.');
    return result;
  }
  let startUrl;
  try {
    startUrl = new URL(String(targetUrl || origin), origin).href;
  } catch {
    startUrl = `${origin}/`;
  }
  let requestImpl = httpRequest;
  if (typeof requestImpl !== 'function' && graph) {
    requestImpl = defaultRawRequest;
  }
  if (typeof requestImpl !== 'function') {
    result.notes.push('Recon seed skipped: no HTTP implementation available.');
    return result;
  }

  const requestCap = Number.isFinite(maxRequests)
    ? Math.max(1, Math.floor(maxRequests))
    : RECON_SEED_MAX_REQUESTS;
  const bundleCap = Number.isFinite(maxBundles)
    ? Math.max(0, Math.floor(maxBundles))
    : RECON_SEED_MAX_BUNDLES;
  const intentCap = Number.isFinite(maxIntents)
    ? Math.max(0, Math.floor(maxIntents))
    : RECON_SEED_MAX_INTENTS;
  const cappedBytes = Math.min(
    Number.isFinite(maxBytes) && maxBytes > 0
      ? Math.floor(maxBytes)
      : RECON_SEED_MAX_BUNDLE_BYTES,
    RECON_SEED_MAX_BUNDLE_BYTES
  );
  const deadlineMs = Date.now() + 30000;
  const fetchOptions = (overrides = {}) => ({
    ...(overrides.headers ? { headers: overrides.headers } : { headers: {} }),
    ...(overrides.body !== undefined ? { body: overrides.body } : {}),
    timeoutMs:
      Number.isFinite(timeoutMs) && timeoutMs > 0
        ? Math.min(timeoutMs, 5000)
        : 5000,
    maxBytes: cappedBytes,
    insecureTls: insecureTls === true,
    maxRedirects: 5
  });
  async function fetchPage(url, options = {}) {
    if (result.requests >= requestCap) return null;
    if (Date.now() >= deadlineMs) {
      if (!result.notes.includes('Recon seed time cap reached.')) {
        result.notes.push('Recon seed time cap reached.');
      }
      return null;
    }
    const method = options.method || 'GET';
    const headers = { ...(options.headers || {}) };
    const finalHeaders = cookieJar
      ? cookieJar.applyToHeaders(url, headers)
      : headers;
    result.requests += 1;
    let response;
    try {
      response = await requestImpl(url, {
        method,
        ...fetchOptions({
          headers: finalHeaders,
          ...(options.body !== undefined ? { body: options.body } : {})
        })
      });
    } catch (error) {
      result.notes.push(
        `Recon seed request failed for ${url}: ${
          error instanceof Error ? error.message : String(error)
        }`
      );
      return null;
    }
    if (cookieJar && response) {
      try {
        const storeUrl = (() => {
          try {
            return response.url ? new URL(response.url).href : url;
          } catch {
            return url;
          }
        })();
        cookieJar.storeFromResponse(storeUrl, response.headers || {});
      } catch {
        // ignore cookie parse errors during recon
      }
    }
    if (!response || typeof response !== 'object') return null;
    const status = Number.isInteger(response.status) ? response.status : 0;
    const headersObj =
      response.headers && typeof response.headers === 'object'
        ? response.headers
        : {};
    return {
      status,
      headers: headersObj,
      body:
        typeof response.body === 'string'
          ? response.body
          : response.body === undefined || response.body === null
            ? ''
            : String(response.body),
      url: typeof response.url === 'string' && response.url ? response.url : url
    };
  }

  const guesses = new Map();
  function recordGuess(rawPath, source, priority = 5) {
    const path = sameOriginPath(rawPath, `${origin}/`, origin);
    if (!path) return;
    if (!guesses.has(path)) {
      guesses.set(path, { target: path, source, priority });
    }
  }

  const scriptUrls = new Set();
  function noteScripts(baseUrl, body, sourcePage) {
    const re = /\bscript\b[^>]*?\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>`]+))/gi;
    let match;
    while ((match = re.exec(body)) !== null) {
      const raw = (match[1] ?? match[2] ?? match[3] ?? '').trim();
      if (raw === '' || raw.startsWith('#')) continue;
      if (/^(?:data:|javascript:|mailto:)/i.test(raw)) continue;
      let resolved;
      try {
        resolved = new URL(raw, baseUrl);
      } catch {
        continue;
      }
      if (resolved.origin !== origin) continue;
      if (resolved.username !== '' || resolved.password !== '') continue;
      scriptUrls.add(resolved.href);
    }
    return sourcePage;
  }

  function noteForms(baseUrl, body) {
    const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
    let match;
    while ((match = formRe.exec(body)) !== null) {
      const attrs = match[1] || '';
      const inner = match[2] || '';
      const actionMatch = attrs.match(/\baction\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>`]+))/i);
      const actionRaw = (actionMatch?.[1] ?? actionMatch?.[2] ?? actionMatch?.[3] ?? '')
        .trim();
      const methodMatch = attrs.match(/\bmethod\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>`]+))/i);
      const method = String(
        methodMatch?.[1] ?? methodMatch?.[2] ?? methodMatch?.[3] ?? 'get'
      ).trim().toUpperCase();
      const hasPassword = /<input\b[^>]*\btype\s*=\s*(?:"password"|'password'|password\b)/i.test(inner);
      const inputRe = /<input\b([^>]*)>/gi;
      const csrfFields = [];
      let inputMatch;
      while ((inputMatch = inputRe.exec(inner)) !== null) {
        const inputAttrs = inputMatch[1] || '';
        const nameMatch = inputAttrs.match(/\bname\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>`]+))/i);
        const name = (nameMatch?.[1] ?? nameMatch?.[2] ?? nameMatch?.[3] ?? '').trim();
        const typeMatch = inputAttrs.match(/\btype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>`]+))/i);
        const type = String(
          typeMatch?.[1] ?? typeMatch?.[2] ?? typeMatch?.[3] ?? 'text'
        ).trim().toLowerCase();
        const valueMatch = inputAttrs.match(/\bvalue\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>`]+))/i);
        const value = (valueMatch?.[1] ?? valueMatch?.[2] ?? valueMatch?.[3] ?? '').trim();
        if (
          name !== '' &&
          type === 'hidden' &&
          /csrf|xsrf|authenticity|_token|requestverification/i.test(name)
        ) {
          csrfFields.push({ name, value, valueLength: value.length });
        }
      }
      if (hasPassword || csrfFields.length > 0) {
        let actionPath = sameOriginPath(actionRaw, baseUrl, origin) || new URL(baseUrl).pathname;
        if (hasPassword) {
          result.loginForms.push({
            page: new URL(baseUrl).pathname,
            action: actionPath,
            method,
            fields: csrfFields.map((field) => field.name)
          });
          recordGuess(actionPath, 'login form', 8);
        }
        for (const field of csrfFields) {
          result.csrfInputs.push({
            page: new URL(baseUrl).pathname,
            action: actionPath,
            name: field.name,
            valueLength: field.valueLength
          });
        }
      }
    }
  }

  // 1. GET target root, honour redirects, parse links/forms/scripts.
  try {
    const rootPath = new URL(startUrl).pathname.replace(/\/+$/g, '') || '/';
    const rootResponse = await fetchPage(startUrl, { method: 'GET' });
    if (rootResponse && rootResponse.status >= 200 && rootResponse.status < 400) {
      const rootBody = rootResponse.body;
      if (isHtmlResponse(rootResponse.headers, rootBody)) {
        const linkRe =
          /\b(?:href|action|data-url)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>`]+))/gi;
        let linkMatch;
        while ((linkMatch = linkRe.exec(rootBody)) !== null) {
          const raw = (linkMatch[1] ?? linkMatch[2] ?? linkMatch[3] ?? '').trim();
          if (raw === '' || raw.startsWith('#') || raw.startsWith('${')) continue;
          recordGuess(raw, 'HTML link', 4);
        }
        noteScripts(rootResponse.url, rootBody);
        noteForms(rootResponse.url, rootBody);
      }
    } else if (rootResponse && rootResponse.status >= 400) {
      result.findings.push({
        source: 'target root',
        path: rootPath,
        status: rootResponse.status
      });
    }
  } catch (error) {
    result.notes.push(
      `Recon seed root fetch failed: ${
        error instanceof Error ? error.message : String(error)
      }`
    );
  }

  // 2. robots.txt Disallow paths.
  const robots = await fetchPage(`${origin}/robots.txt`, { method: 'GET' });
  if (robots && robots.status >= 200 && robots.status < 300) {
    for (const rawLine of robots.body.split(/\r?\n/)) {
      const line = rawLine.replace(/#.*$/, '').trim();
      const match = line.match(/^(?:disallow|allow)\s*:\s*(\S+)/i);
      if (!match) continue;
      const rawPath = match[1];
      if (rawPath === '' || rawPath === '/' || rawPath === '*') continue;
      if (rawPath.includes('*')) continue;
      if (rawPath.includes('$')) continue;
      recordGuess(rawPath, 'robots.txt', 6);
    }
  }

  // 3. sitemap.xml <loc> paths.
  const sitemap = await fetchPage(`${origin}/sitemap.xml`, { method: 'GET' });
  if (sitemap && sitemap.status >= 200 && sitemap.status < 300) {
    const locRe = /<loc>\s*([^<\s]+)\s*<\/loc>/gi;
    let locMatch;
    while ((locMatch = locRe.exec(sitemap.body)) !== null) {
      recordGuess(locMatch[1], 'sitemap.xml', 5);
    }
  }

  // 4. Probe common documentation paths (bounded, skip root/static assets).
  for (const docPath of RECON_SEED_DOC_PATHS) {
    if (result.requests >= requestCap) break;
    if (result.requests >= Math.max(1, Math.floor(requestCap * 0.6))) break;
    const response = await fetchPage(`${origin}${docPath}`, { method: 'GET' });
    if (response && response.status >= 200 && response.status < 400) {
      const body = response.body;
      if (body.trim() !== '' && !/^\s*<!doctype\s+html/i.test(body)) {
        recordGuess(docPath, `docs ${docPath}`, 7);
        // OpenAPI/Swagger definitions list concrete paths.
        try {
          const doc = JSON.parse(body);
          if (doc && typeof doc === 'object' && doc.paths && typeof doc.paths === 'object') {
            for (const docPathKey of Object.keys(doc.paths).slice(0, 15)) {
              recordGuess(docPathKey, `OpenAPI ${docPath}`, 8);
            }
          }
        } catch {
          // not JSON; ignore
        }
      }
    }
  }

  // 5. Fetch same-origin script bundles and mine endpoint strings.
  const bundleLimit = Math.min(bundleCap, RECON_SEED_MAX_BUNDLES);
  let bundlesFetched = 0;
  for (const scriptUrl of scriptUrls) {
    if (bundlesFetched >= bundleLimit || result.requests >= requestCap) break;
    if (Date.now() >= deadlineMs) break;
    const response = await fetchPage(scriptUrl, {
      method: 'GET',
      headers: { accept: 'application/javascript,*/*' }
    });
    if (!response || response.status !== 200) continue;
    bundlesFetched += 1;
    result.bundles.push({
      url: new URL(scriptUrl).pathname,
      bytes: Buffer.byteLength(response.body, 'utf8')
    });
    const bundleEndpoints = extractEndpointLeadsFromText(response.body, {
      allowedOrigins: [origin],
      maxLeads: 60
    });
    for (const endpoint of bundleEndpoints) {
      recordGuess(endpoint, `JS bundle ${new URL(scriptUrl).pathname}`, 6);
    }
    // Match `new URL("/api/...", ...)` and plain string "/api/..." literals.
    const literalRe = /["'](\/[A-Za-z0-9._~/-]+(?:\?[^"'<>]*)?)["']/g;
    let literal;
    while ((literal = literalRe.exec(response.body)) !== null) {
      recordGuess(literal[1], `JS bundle ${new URL(scriptUrl).pathname}`, 5);
    }
  }

  // Seed intents, skipping root, static assets, and duplicates of existing
  // graph intents (by target path).
  const existingTargets = new Set();
  if (graph && typeof graph.snapshot === 'function') {
    for (const intent of graph.snapshot().intents || []) {
      if (typeof intent?.target !== 'string' || intent.target === '') continue;
      try {
        const parsed = new URL(intent.target, `${origin}/`);
        if (parsed.origin === origin) {
          existingTargets.add(
            `${parsed.pathname.replace(/\/+$/g, '') || '/'}${parsed.search}`
          );
        }
      } catch {
        // ignore malformed target
      }
    }
  }
  if (typeof graph?.addIntent === 'function') {
    for (const [path, guess] of guesses) {
      if (result.intents.length >= intentCap) break;
      // Paths already claimed by another graph intent (e.g. seeded by the
      // OpenAPI/GraphQL helpers in an earlier pass) are skipped.
      if (graph && typeof graph.snapshot === 'function') {
        const alreadySeeded = (graph.snapshot().intents || []).some((intent) => {
          if (typeof intent?.target !== 'string' || intent.target === '') return false;
          try {
            const parsed = new URL(intent.target, `${origin}/`);
            return (
              parsed.origin === origin &&
              normalizedTargetKey(parsed.pathname, parsed.search) === path
            );
          } catch {
            return false;
          }
        });
        if (alreadySeeded) continue;
      }
      if (existingTargets.has(path)) continue;
      if (path.length > RECON_SEED_MAX_ORIGIN_PATH) continue;
      const fullTarget = `${origin}${path}`;
      try {
        const added = graph.addIntent({
          title: `Recon: ${truncateText(path, 80)}`,
          direction:
            `Inspect ${path} discovered during deterministic recon (source: ${guess.source}). ` +
            'Fetch it with http_request, look for concrete leads or verifiable weaknesses, and use verify_finding for anything confirmed. ' +
            'Do not stop at HTTP 404/403 without checking redirects or the response body.',
          target: fullTarget,
          priority: guess.priority,
          rationale: `Discovered via ${guess.source}.`,
          createdBy: 'engine-recon',
          stage: 'recon'
        });
        existingTargets.add(path);
        result.intents.push(added);
      } catch (error) {
        result.notes.push(
          `Recon seed intent failed for ${path}: ${
            error instanceof Error ? error.message : String(error)
          }`
        );
      }
    }
  }

  // 6. OpenAPI/Swagger + GraphQL driven seeding (deterministic, bounded, after
  // the recon intents so duplicates are skipped). Never throws.
  const graphWithSeeding = graph && typeof graph.snapshot === 'function' ? graph : null;
  if (graphWithSeeding) {
    try {
      // Recon-seeded targets belong to engine-recon (a recon intent on a path
      // does not block a distinct POST OpenAPI operation on the same path, so
      // keep existingTargets as collected: only explicit graph duplicates are
      // skipped via the helper's createdBy-aware check).
      // Only targets that existed in the graph before recon seeding (explicit
      // operator intents) must block OpenAPI seeding. Recon-owned guesses are
      // createdBy engine-recon and must not suppress OpenAPI operations.
      const explicitTargets = new Set(
        [...collectExistingIntentTargets(graph, origin)].filter((key) => {
          // Keep only targets that came from non-recon/non-seeded intents; recon
          // guesses are engine-recon and must not block OpenAPI operations.
          const matching = (graph.snapshot().intents || []).some((intent) => {
            if (
              typeof intent?.target !== 'string' ||
              intent.createdBy === 'engine-recon' ||
              intent.createdBy === 'engine-openapi' ||
              intent.createdBy === 'engine-graphql' ||
              intent.createdBy === 'engine-authdiff'
            ) {
              return false;
            }
            try {
              const parsed = new URL(intent.target, `${origin}/`);
              return (
                parsed.origin === origin &&
                normalizedTargetKey(parsed.pathname, parsed.search) === key
              );
            } catch {
              return false;
            }
          });
          return matching;
        })
      );
      const openApiSeed = await seedOpenApiIntents({
        targetUrl,
        targetOrigin: origin,
        graph,
        httpRequest: requestImpl,
        cookieJar,
        insecureTls,
        timeoutMs,
        maxBytes: cappedBytes,
        maxRequests: 10,
        maxIntents: OPENAPI_SEED_MAX_INTENTS,
        existingTargets: explicitTargets
      });
      result.openapi = {
        requests: openApiSeed.requests,
        seededIntents: openApiSeed.intents.length,
        spec: openApiSeed.spec
      };
      if (openApiSeed.intents.length > 0) {
        result.intents.push(...openApiSeed.intents);
        // OpenAPI operations replace recon guesses on the same path (POST
        // operations are distinct from the GET recon seed and are now owned
        // by engine-openapi).
        const openApiPaths = new Set();
        for (const intent of openApiSeed.intents) {
          try {
            const parsed = new URL(intent.target, `${origin}/`);
            if (parsed.origin === origin) {
              openApiPaths.add(normalizedTargetKey(parsed.pathname, parsed.search));
            }
          } catch {
            // ignore malformed target
          }
        }
        if (openApiPaths.size > 0) {
          result.intents = result.intents.filter(
            (intent) =>
              intent.createdBy !== 'engine-recon' ||
              !openApiPaths.has(
                (() => {
                  try {
                    const parsed = new URL(intent.target, `${origin}/`);
                    return normalizedTargetKey(parsed.pathname, parsed.search);
                  } catch {
                    return '';
                  }
                })()
              )
          );
        }
      }
    } catch (error) {
      result.notes.push(
        `OpenAPI seed failed: ${error instanceof Error ? error.message : String(error)}`
      );
    }
    try {
      const graphqlSeed = await seedGraphqlIntents({
        targetUrl,
        targetOrigin: origin,
        graph,
        httpRequest: requestImpl,
        cookieJar,
        insecureTls,
        timeoutMs,
        maxBytes: cappedBytes,
        maxRequests: 4,
        maxIntents: GRAPHQL_SEED_MAX_INTENTS
      });
      result.graphql = {
        requests: graphqlSeed.requests,
        seededIntents: graphqlSeed.intents.length,
        endpoint: graphqlSeed.endpoint
      };
      if (graphqlSeed.intents.length > 0) {
        result.intents.push(...graphqlSeed.intents);
      }
    } catch (error) {
      result.notes.push(
        `GraphQL seed failed: ${error instanceof Error ? error.message : String(error)}`
      );
    }
  }

  if (Object.keys(guesses).size === 0 && result.intents.length === 0) {
    if (result.requests > 0) {
      result.notes.push(
        `Recon seed completed ${result.requests} request(s) with no new same-origin routes discovered.`
      );
    } else if (!result.notes.includes('Recon seed time cap reached.')) {
      result.notes.push('Recon seed made no requests.');
    }
  }
  return result;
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
    closed: intent.closed === true,
    ...(intent.stage ? { stage: intent.stage } : {})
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
    },
    {
      type: 'function',
      function: {
        name: 'session',
        description:
          'Manage the per-run in-memory cookie jar shared by all HTTP requests. Cookies returned by Set-Cookie are stored and sent automatically on matching requests. Use action "set" with a cookie string ("name=value; name2=value2") and optional url to scope it, action "list" to see cookie names/domains/paths (values are redacted), or action "clear" to empty the jar.',
        parameters: {
          type: 'object',
          properties: {
            action: {
              type: 'string',
              enum: ['set', 'list', 'clear'],
              description: 'Session action to perform.'
            },
            cookie: {
              type: 'string',
              description:
                'Cookie header style string for action "set", e.g. "sid=abc; theme=dark".'
            },
            url: {
              type: 'string',
              description:
                'Optional URL used to scope cookies set with action "set".'
            }
          },
          required: ['action']
        }
      }
    },
    {
      type: 'function',
      function: {
        name: 'ligolo',
        description:
          'Manage ligolo-ng tunneling/pivoting (post-exploitation lateral/exfil/c2 stages) via the /usr/bin/ligolo-ng wrapper. Actions: "start_proxy" spawns `ligolo-ng proxy -daemon -nobanner -selfcert -laddr <addr>` (default 127.0.0.1:11601) detached and returns its pid + log path; "stop_proxy" stops the tracked proxy; "status" reports proxy/agent running state, pids, and bounded last log lines; "start_agent" spawns `ligolo-ng agent -connect <host:port>` (default: the proxy addr; optional ignoreCert adds -ignore-cert) detached and returns pid + log path; "stop_agent" stops the tracked agent; "command" returns and records the exact proxy/agent commands for a manual pivot without executing them. Addresses must be strict <host>:<port> or [IPv6]:<port> (no shell metacharacters).',
        parameters: {
          type: 'object',
          properties: {
            action: {
              type: 'string',
              enum: ['start_proxy', 'stop_proxy', 'status', 'start_agent', 'stop_agent', 'command'],
              description: 'ligolo-ng action to perform.'
            },
            addr: {
              type: 'string',
              description:
                'Optional <host>:<port> address for the proxy listener (start_proxy) or agent target (start_agent).'
            },
            connect: {
              type: 'string',
              description:
                'Optional <host>:<port> the agent connects to (alias of addr for start_agent).'
            },
            proxyAddr: {
              type: 'string',
              description:
                'Optional <host>:<port> proxy address used by the command action.'
            },
            ignoreCert: {
              type: 'boolean',
              description:
                'For start_agent/command: add -ignore-cert to accept the self-signed proxy certificate.'
            }
          },
          required: ['action']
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
          'Add a new exploration direction (Intent) to the shared Fact-Intent Graph for the active kill-chain stage. Other parallel workers can see and claim it on their next turn. Optional parentFactId links to an existing verified Fact so ranking prioritizes evidence-backed paths; optional retryOf marks a retry of an earlier Intent. Ranking is advisory and never hard-blocks a retry.',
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
    },
    {
      type: 'function',
      function: {
        name: 'prove_goal',
        description:
          'Call ONLY when verified Facts demonstrate the engagement goal. Proves the goal and ends the run (stop reason goal_reached). Every factId must be an existing, strictly verified Fact in the shared graph; unknown or unverified IDs are rejected and the run continues.',
        parameters: {
          type: 'object',
          properties: {
            goal: {
              type: 'string',
              description: 'The engagement goal being proven.'
            },
            summary: {
              type: 'string',
              description: 'Concise plain-English summary of how the verified Facts prove the goal.'
            },
            factIds: {
              type: 'array',
              items: { type: 'string' },
              minItems: 1,
              description: 'IDs of existing verified Facts that prove the goal.'
            }
          },
          required: ['goal', 'summary', 'factIds']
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
  cookieJar: cookieJarOption,
  reconSeed = true,
  reconSeedImpl,
  authDiffImpl,
  webChecksImpl,
  webChecksMaxRequests,
  webChecksMaxChecks,
  webChecks = null,
  authDiff = null,
  goal,
  signal,
  spawnImpl,
  ligoloRunDir: ligoloRunDirOption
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
  // No hard iteration cap: the chain runs until the goal is proven, the token
  // budget is exhausted, or the operator stops the run.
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
  const effectiveGoal =
    typeof goal === 'string' && goal.trim() !== ''
      ? goal.trim()
      : DEFAULT_GOAL;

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
    const cookieJar =
      cookieJarOption && typeof cookieJarOption.applyToHeaders === 'function'
        ? cookieJarOption
        : createCookieJar({ now: nowMs });

    // Deterministic recon seeding runs once before the worker loop (after
    // plan approval, since the report agent only runs after approval).
    let reconSeedResult = {
      requests: 0,
      intents: [],
      bundles: [],
      findings: [],
      loginForms: [],
      csrfInputs: [],
      notes: []
    };
    let reconSeedError = null;
    let authDiffResult = {
      requests: 0,
      intents: [],
      notes: [],
      classifications: [],
      skipped: null
    };
    let authDiffError = null;
    let webCheckResult = {
      requests: 0,
      checks: 0,
      candidates: 0,
      verified: 0,
      facts: [],
      notes: []
    };
    let webCheckError = null;
    let webCheckCap = false;
    const webCheckFactsById = new Set();
    let authDiffIntents = 0;
    let authDiffRequests = 0;
    let authDiffSkipped = null;
    // Deterministic recon seeding only applies to real transports: skip when
    // a caller injected a custom HTTP implementation (offline unit tests).
    const usesDefaultTransport =
      typeof httpRequestImpl !== 'function' || httpRequest === defaultRawRequest;
    // Explicit opt-in flags let callers run the post-recon suites against an
    // injected HTTP transport (e.g. tests); by default they follow transport
    // selection (real transports only), independent of reconSeed.
    const runWebChecksPass =
      webChecks === true || (webChecks !== false && usesDefaultTransport);
    const runAuthDiffPass =
      authDiff === true || (authDiff !== false && usesDefaultTransport);
    if (reconSeed !== false && usesDefaultTransport) {
      try {
        const runSeed =
          typeof reconSeedImpl === 'function' ? reconSeedImpl : seedReconIntents;
        reconSeedResult = await runSeed({
          targetUrl,
          targetOrigin,
          graph,
          httpRequest,
          cookieJar,
          insecureTls: insecureTls === true,
          timeoutMs: effectiveTimeout,
          maxBytes: effectiveMaxBytes
        });
        if (!isPlainObject(reconSeedResult)) {
          reconSeedResult = {
            requests: 0,
            intents: [],
            bundles: [],
            findings: [],
            loginForms: [],
            csrfInputs: [],
            notes: []
          };
        }
        for (const key of ['intents', 'bundles', 'findings', 'loginForms', 'csrfInputs', 'notes']) {
          if (!Array.isArray(reconSeedResult[key])) reconSeedResult[key] = [];
        }
        if (!Number.isFinite(reconSeedResult.requests)) reconSeedResult.requests = 0;
      } catch (error) {
        reconSeedError =
          error instanceof Error ? error.message : String(error);
        reconSeedResult.notes.push(`Recon seed failed: ${reconSeedError}`);
      }
    }
    if (runAuthDiffPass) {
      // Differential access-control seeding runs after recon seeding (uses
      // the seeded recon routes and the current cookie jar). Never throws.
      try {
        const runAuthDiff =
          typeof authDiffImpl === 'function'
            ? authDiffImpl
            : seedAccessControlDiffs;
        const diff = await runAuthDiff({
          targetUrl,
          targetOrigin,
          graph,
          httpRequest,
          cookieJar,
          insecureTls: insecureTls === true,
          timeoutMs: effectiveTimeout,
          maxBytes: effectiveMaxBytes
        });
        if (isPlainObject(diff)) {
          authDiffResult = {
            requests: Number.isFinite(diff.requests) ? diff.requests : 0,
            intents: Array.isArray(diff.intents) ? diff.intents : [],
            notes: Array.isArray(diff.notes) ? diff.notes : [],
            classifications: Array.isArray(diff.classifications) ? diff.classifications : [],
            skipped: diff.skipped ?? null
          };
          authDiffRequests = authDiffResult.requests;
          authDiffIntents = authDiffResult.intents.length;
          authDiffSkipped = authDiffResult.skipped;
        }
      } catch (error) {
        authDiffError = error instanceof Error ? error.message : String(error);
        authDiffResult.notes.push(`Access-control diff failed: ${authDiffError}`);
      }
    }
    if (runWebChecksPass) {
      let checksUsed = 0;
      // Deterministic web-checks suite: bounded, tolerant checks whose
      // candidates are verified through the SAME strict two-run verification
      // function used by verify_finding. Only verified candidates become Facts
      // (createdBy: engine-webcheck); unverified ones become short notes.
      try {
        const runChecks =
          typeof webChecksImpl === 'function' ? webChecksImpl : runWebChecks;
        const webCheckBudget = Number.isFinite(webChecksMaxRequests)
          ? Math.max(1, Math.floor(webChecksMaxRequests))
          : 40;
        const checkCap =
          Number.isFinite(webChecksMaxChecks)
            ? Math.max(0, Math.floor(webChecksMaxChecks))
            : 14;
        // The suite gets at most 12 requests (checks are capped at 12 and each
        // check issues at most one request); the remainder of the total budget
        // (default 40) is reserved for the strict two-run verification
        // exchanges (2 requests per candidate).
        const checksBudget = Math.min(12, webCheckBudget);
        // Small per-send response cache (bounded entries + total bytes) so the
        // verification exchanges reuse the suite's own responses instead of
        // re-fetching identical requests. Requests still go through the same
        // httpRequest transport, cookie jar, and effective caps.
        const sendCache = new Map();
        const sendCacheMaxEntries = 32;
        const sendCacheMaxBytes = 1024 * 1024;
        let sendCacheBytes = 0;
        // Web-check requests never follow cross-origin redirects automatically:
        // Location headers must stay inspectable (open redirect) and redirects
        // must not reach arbitrary external hosts.
        const webCheckRedirects = Number.isFinite(effectiveMaxRedirects)
          ? Math.min(effectiveMaxRedirects, 5)
          : 5;
        const webCheckTimeout = Number.isFinite(effectiveTimeout) && effectiveTimeout > 0
          ? Math.min(effectiveTimeout, 2000)
          : 2000;
        const webCheckMaxBytes = Math.min(effectiveMaxBytes, 1024 * 1024);
        const makeHttpRequest = (trackBudget) => async (url, options = {}) => {
          const cacheKey = JSON.stringify({
            method: options.method || 'GET',
            url,
            headers: options.headers || {},
            body: options.body ?? null
          });
          if (!trackBudget && sendCache.has(cacheKey)) {
            return cloneValue(sendCache.get(cacheKey).response);
          }
          if (trackBudget && checksUsed >= checksBudget) {
            throw new Error('Web-checks request budget exhausted.');
          }
          if (!trackBudget && checksUsed >= webCheckBudget) {
            throw new Error('Web-checks verification request budget exhausted.');
          }
          if (trackBudget) checksUsed += 1;
          // Never auto-follow redirects for web-check requests: Location
          // headers must stay inspectable (open redirect) and redirects must
          // not reach third-party hosts. The suite already enforces
          // maxRedirects <= 5 on its own transport contract.
          const response = await httpRequest(url, {
            ...options,
            timeoutMs: webCheckTimeout,
            maxBytes: webCheckMaxBytes,
            maxBodyBytes: effectiveMaxBodyBytes,
            insecureTls: insecureTls === true,
            maxRedirects: 0
          });
          if (trackBudget && response && typeof response === 'object') {
            // Validate the raw exchange shape BEFORE caching: the strict
            // two-run verifier rejects exchanges with no headers and an empty
            // body, so such responses are never cached/reused as evidence.
            const normalized = normalizeEngineResponse(response);
            if (isValidRawExchange({ request: { method: options.method || 'GET', url }, response: normalized })) {
              const bodyLength = Buffer.byteLength(normalized.body, 'utf8');
              if (bodyLength <= sendCacheMaxBytes) {
                if (sendCache.size >= sendCacheMaxEntries) {
                  const oldestKey = sendCache.keys().next().value;
                  const oldest = sendCache.get(oldestKey);
                  sendCache.delete(oldestKey);
                  if (oldest) sendCacheBytes -= oldest.bytes;
                }
                const copy = cloneValue(normalized);
                sendCache.set(cacheKey, { response: copy, bytes: bodyLength });
                sendCacheBytes += bodyLength;
              }
            }
          }
          return response;
        };
        const trackedHttpRequest = makeHttpRequest(true);
        const cachedVerifyHttpRequest = makeHttpRequest(false);
        const candidates = await runChecks({
          targetUrl,
          targetOrigin,
          cookieJar,
          httpRequest: trackedHttpRequest,
          maxRequests: checksBudget,
          maxChecks: checkCap
        });
        webCheckResult.requests = checksUsed;
        webCheckResult.checks = checksUsed;
        const list = Array.isArray(candidates) ? candidates : [];
        webCheckResult.candidates = list.length;
        // Two-run verification: at most 2 requests per candidate within the
        // total web-checks request budget.
        const verifiableCandidates = Math.floor(
          (webCheckBudget - checksUsed) / 2
        );
        let verificationRequests = 0;
        const verifyFindingWithInstance = async (args) => {
          const countedHttpRequest = async (url, options) => {
            if (verificationRequests >= verifiableCandidates * 2) {
              throw new Error('Web-checks verification request budget exhausted.');
            }
            verificationRequests += 1;
            checksUsed += 1;
            return cachedVerifyHttpRequest(url, options);
          };
          return executeVerifyFinding(args, null, {
            httpRequest: countedHttpRequest
          });
        };
        for (const candidate of list) {
          if (!isPlainObject(candidate)) continue;
          const request = isPlainObject(candidate.request) ? candidate.request : null;
          const proof = isPlainObject(candidate.proof) ? candidate.proof : null;
          if (!request || !proof) continue;
          const resolved = resolveUrl(request.url);
          if (resolved.error) {
            webCheckResult.notes.push(
              `Web check "${truncateText(String(candidate.title || 'candidate'), 120)}" skipped: ${resolved.error}`
            );
            continue;
          }
          if (verificationRequests + 2 > verifiableCandidates * 2) {
            webCheckResult.notes.push(
              `Web check "${truncateText(String(candidate.title || 'candidate'), 120)}" unverified: verification request budget exhausted.`
            );
            continue;
          }
          const normalizedRequest = {
            method:
              typeof request.method === 'string' && request.method.trim() !== ''
                ? request.method.trim().toUpperCase()
                : 'GET',
            url: resolved.url,
            headers: isPlainObject(request.headers) ? { ...request.headers } : {}
          };
          if (typeof request.body === 'string') {
            normalizedRequest.body = request.body;
          }
          const proofDescriptor =
            proof.type === 'header-missing' && proof.name === 'x-frame-options'
              ? {
                  type: 'body-regex',
                  source: verifyFrameAncestorsProofSource,
                  status: 200
                }
              : proof;
          let outcome;
          try {
            outcome = await verifyFindingWithInstance({
              finding: {
                title: candidate.title,
                severity: candidate.severity,
                description: candidate.description,
                evidence: candidate.evidence
              },
              request: normalizedRequest,
              proof: proofDescriptor
            });
          } catch (error) {
            outcome = {
              verified: false,
              reason: error instanceof Error ? error.message : String(error)
            };
          }
          if (outcome?.verified === true && outcome.added === true) {
            webCheckResult.verified += 1;
            const snapAfter = graph.snapshot();
            const addedFact = snapAfter.facts.find(
              (fact) => fact?.id === outcome.findingId
            );
            if (addedFact) {
              // Provenance: the stored Fact is tagged createdBy engine-webcheck.
              addedFact.createdBy = 'engine-webcheck';
              webCheckFactsById.add(addedFact.id);
              webCheckResult.facts.push(outcome.findingId);
            }
          } else if (outcome?.verified === true && outcome.duplicate === true) {
            // Already present as a Fact; count as verified but not new.
          } else {
            const note = `Web check "${truncateText(candidate.title || 'candidate', 120)}" unverified: ${
              outcome?.reason || 'strict two-run verification failed'
            }`;
            webCheckResult.notes.push(note);
            pushTrace({
              type: 'web_check_unverified',
              note,
              title: truncateText(String(candidate.title || 'candidate'), 120)
            });
          }
        }
      } catch (error) {
        webCheckError = error instanceof Error ? error.message : String(error);
        webCheckResult.notes.push(`Web checks failed: ${webCheckError}`);
      }
    }
    const reconSeedNote =
      reconSeedResult.notes.length > 0
        ? reconSeedResult.notes.join(' ')
        : `Deterministic recon seeded ${reconSeedResult.intents.length} intent(s) after ${reconSeedResult.requests} request(s).`;

    if (reconSeedResult.intents.length === 0) {
      graph.addIntent({
        title: 'Initial exploration',
        direction:
          `Explore ${targetUrl} for verifiable security weaknesses using the hardcoded ten-stage kill chain ` +
          '(Recon -> Auth -> Exploitation -> Authz escalation -> Proof of goal -> Persistence -> Privilege escalation -> Lateral movement -> Exfiltration -> Command & control). ' +
          'Follow operator hints, read the shared Fact-Intent Graph every turn, and choose tools dynamically from the runtime arsenal. ' +
          'Prove the goal with prove_goal once verified Facts demonstrate it.',
        target: targetUrl,
        priority: 5,
        rationale: 'Initial open exploration direction created by the graph engine.',
        createdBy: 'engine',
        stage: 'recon'
      });
    }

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
    let goalProof = null;
    const doorHistory = new Set();
    const doorStageRounds = new Map();
    let doorRound = 0;
    let doorTotal = 0;
    const probedFactIds = new Set();

    // Hardcoded ten-stage chain state (enforced by engine code).
    let activeStage = STAGE_ORDER[0];
    const stageHistory = [
      { stage: activeStage, enteredAt: nowIso(), reason: 'initial' }
    ];
    const exhaustedStages = new Set();
    let ligoloRunDir = null;
    let ligoloController = null;
    const elapsedMs = () => Math.max(0, nowMs() - startedAtMs);

    function getLigoloController() {
      if (!ligoloController) {
        ligoloRunDir =
          ligoloRunDir ||
          defaultLigoloRunDir({ stateDir: null, now: nowMs });
        ligoloController = createLigoloController({
          runDir: ligoloRunDir,
          ...(typeof spawnImpl === 'function' ? { spawnImpl } : {}),
          ...(typeof ligoloRunDirOption === 'string' && ligoloRunDirOption !== ''
            ? { runDir: ligoloRunDirOption }
            : {})
        });
      }
      return ligoloController;
    }

    function cleanupLigolo() {
      if (!ligoloController) return;
      try {
        ligoloController.cleanup();
      } catch {
        // cleanup must never break the run result
      }
    }

    function currentActiveStage() {
      return activeStage;
    }

    function setActiveStage(stage, reason = '') {
      if (!isValidStage(stage) || stage === activeStage) return;
      activeStage = stage;
      stageHistory.push({
        stage,
        enteredAt: nowIso(),
        ...(reason ? { reason } : {})
      });
      pushTrace({
        type: 'stage_advance',
        stage,
        ...(reason ? { reason } : {}),
        at: nowIso()
      });
    }

    /**
     * Advance the active stage deterministically (never skipping: only one
     * step at a time) when the stage exit condition is met. Returns true if
     * the active stage changed.
     *
     * Exit conditions:
     *  - recon: seeded recon intents all closed/done, or recon doors exhausted
     *  - auth: auth doors exhausted OR a session/auth Fact closes it
     *  - exploit: an impact Fact is verified OR all exploit doors tried
     *  - authz: escalation Fact verified OR all authz doors tried
     *  - proof: goal proven (stops) or proof doors tried
     *  - post-ex: stage doors exhausted or stage objective verified
     *  - c2 (final): never advances; keeps generating doors until stop
     */
    function stageHasOpenIntent(stage) {
      return (graph.peek().intents || []).some(
        (intent) =>
          (intent.status === 'open' || intent.status === 'claimed') &&
          (intent.stage ?? activeStage) === stage
      );
    }

    function hasVerifiedFactMatching(stage) {
      const facts = graph.peek().facts || [];
      if (facts.length === 0) return false;
      const patterns = STAGE_FACT_PATTERNS[stage] || [];
      if (patterns.length === 0) return false;
      for (const fact of facts) {
        const text = `${fact.title ?? ''} ${fact.description ?? ''} ${fact.evidence ?? ''} ${Array.isArray(fact.cwes) ? fact.cwes.join(' ') : ''}`.toLowerCase();
        if (patterns.some((pattern) => pattern.test(text))) {
          return true;
        }
      }
      return false;
    }

    function stageDoorExhausted(stage) {
      if (exhaustedStages.has(stage)) return true;
      const doors = getStageDoors(stage);
      if (doors.length === 0) return true;
      const { attemptedKeys } = collectDoorDedupe(stage);
      // Every door must have at least its first variation attempted.
      for (const door of doors) {
        const baseVariations =
          Array.isArray(door.variations) && door.variations.length > 0
            ? door.variations
            : ['default'];
        let doorTried = false;
        for (const variation of baseVariations) {
          for (const key of attemptedKeys) {
            if (key.startsWith(`door:${stage}:${door.key}:`)) {
              doorTried = true;
              break;
            }
          }
          if (doorTried) break;
        }
        if (!doorTried) return false;
      }
      return true;
    }

    function evaluateStageExit(stage) {
      if (isFinalStage(stage)) return { exit: false, reason: '' };
      if (stageHasOpenIntent(stage)) {
        return { exit: false, reason: '' };
      }
      if (stage === 'recon') {
        const seededReconOpen = (graph.peek().intents || []).some(
          (intent) =>
            (intent.status === 'open' || intent.status === 'claimed') &&
            (intent.stage ?? activeStage) === 'recon'
        );
        if (!seededReconOpen) {
          return { exit: true, reason: 'recon intents closed/done' };
        }
        return { exit: false, reason: '' };
      }
      if (stage === 'auth') {
        if (hasVerifiedFactMatching('auth') || stageDoorExhausted('auth')) {
          return { exit: true, reason: 'auth doors exhausted or auth Fact closed' };
        }
        return { exit: false, reason: '' };
      }
      if (stage === 'exploit') {
        if (hasVerifiedFactMatching('exploit') || stageDoorExhausted('exploit')) {
          return { exit: true, reason: 'impact Fact verified or exploit doors exhausted' };
        }
        return { exit: false, reason: '' };
      }
      if (stage === 'authz') {
        if (hasVerifiedFactMatching('authz') || stageDoorExhausted('authz')) {
          return { exit: true, reason: 'escalation Fact verified or authz doors exhausted' };
        }
        return { exit: false, reason: '' };
      }
      if (stage === 'proof') {
        if (goalProof) {
          return { exit: true, reason: 'proof objective verified' };
        }
        return { exit: false, reason: '' };
      }
      // Post-ex stages: persistence, privesc, lateral, exfil
      if (hasVerifiedFactMatching(stage) || stageDoorExhausted(stage)) {
        return { exit: true, reason: `${stage} objective verified or doors exhausted` };
      }
      return { exit: false, reason: '' };
    }

    function advanceStageIfReady() {
      if (isFinalStage(activeStage)) return false;
      const evaluation = evaluateStageExit(activeStage);
      if (!evaluation.exit) return false;
      const next = nextStage(activeStage);
      if (!next) return false;
      setActiveStage(next, evaluation.reason);
      return true;
    }

    if (reconSeedError || reconSeedResult.requests > 0) {
      pushTrace({
        type: 'recon_seed_note',
        note: reconSeedError
          ? `Recon seed failed: ${reconSeedError}`
          : reconSeedNote,
        requests: reconSeedResult.requests,
        seededIntents: reconSeedResult.intents.length,
        ...(reconSeedResult.openapi?.seededIntents
          ? { openApiIntents: reconSeedResult.openapi.seededIntents }
          : {}),
        ...(reconSeedResult.graphql?.seededIntents
          ? { graphqlIntents: reconSeedResult.graphql.seededIntents }
          : {})
      });
    }
    if (authDiffError || authDiffRequests > 0 || authDiffIntents > 0 || authDiffSkipped) {
      pushTrace({
        type: 'auth_diff_note',
        note: authDiffError
          ? `Access-control diff failed: ${authDiffError}`
          : authDiffResult.notes.length > 0
            ? authDiffResult.notes.join(' ')
            : `Access-control diff seeded ${authDiffIntents} intent(s) after ${authDiffRequests} request(s).`,
        requests: authDiffRequests,
        seededIntents: authDiffIntents,
        ...(authDiffSkipped ? { skipped: authDiffSkipped } : {})
      });
    }
    if (
      webCheckError ||
      webCheckResult.requests > 0 ||
      webCheckResult.verified > 0
    ) {
      const firstUnverified = webCheckResult.notes[0] ?? '';
      pushTrace({
        type: 'web_checks_note',
        note: webCheckError
          ? `Web checks failed: ${webCheckError}`
          : firstUnverified !== ''
            ? truncateText(
                `${firstUnverified}${
                  webCheckResult.notes.length > 1
                    ? ` (+${webCheckResult.notes.length - 1} more unverified)`
                    : ''
                }`,
                400
              )
            : `Web checks verified ${webCheckResult.verified} of ${webCheckResult.candidates} candidate(s) after ${webCheckResult.requests} request(s).`,
        requests: webCheckResult.requests,
        candidates: webCheckResult.candidates,
        verified: webCheckResult.verified,
        ...(webCheckResult.notes.length > 0
          ? { unverified: webCheckResult.notes.length }
          : {})
      });
    }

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
      const requestHeaders = cookieJar.applyToHeaders(resolved.url, headers);
      const response = await httpRequest(resolved.url, {
        method,
        headers: requestHeaders,
        ...(body !== undefined ? { body } : {}),
        timeoutMs: effectiveTimeout,
        maxBytes: effectiveMaxBytes,
        maxBodyBytes: effectiveMaxBodyBytes,
        insecureTls: insecureTls === true,
        maxRedirects: effectiveMaxRedirects
      });
      const storeUrl = (() => {
        try {
          return response?.url ? new URL(response.url).href : resolved.url;
        } catch {
          return resolved.url;
        }
      })();
      try {
        cookieJar.storeFromResponse(storeUrl, response?.headers || {});
      } catch {
        // Cookie parsing failures must never break a request.
      }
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

    async function executeVerifyFinding(args, intentId, verifyOverrides = {}) {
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
      // HTTP blocks are scoped to the verified payload/proof so distinct
      // findings on the same endpoint (e.g. missing header A then header B)
      // remain verifiable, while an exact retry (same method, URL, body and
      // proof) is still blocked. State-changing methods keep URL+body scope.
      const httpPayloadKey =
        method === 'GET' || method === 'HEAD' || method === 'OPTIONS'
          ? `proof:${JSON.stringify(args.proof ?? null)}\nheaders:${JSON.stringify(
              Object.entries(headers ?? {})
                .map(([key, value]) => [String(key).toLowerCase(), value])
                .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
            )}`
          : '';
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
        body: body ?? '',
        payloadKey: httpPayloadKey
      });
      if (blockedByFact) {
        return {
          verified: false,
          blocked: true,
          reason: `Blocked retry: ${method} ${resolved.url} was already verified as Fact ${blockedByFact}. Move to the next endpoint or payload.`
        };
      }

      const verifyHttpRequest =
        typeof verifyOverrides?.httpRequest === 'function'
          ? verifyOverrides.httpRequest
          : httpRequest;
      const performExchange = async () => {
        const exchangeHeaders = cookieJar.applyToHeaders(
          resolved.url,
          headers
        );
        const response = await verifyHttpRequest(resolved.url, {
          ...requestOptions,
          headers: exchangeHeaders
        });
        try {
          const storeUrl = (() => {
            try {
              return response?.url ? new URL(response.url).href : resolved.url;
            } catch {
              return resolved.url;
            }
          })();
          cookieJar.storeFromResponse(storeUrl, response?.headers || {});
        } catch {
          // ignore cookie parse failures
        }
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
        payloadKey: httpPayloadKey,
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

    function executeSession(args) {
      if (!isPlainObject(args)) {
        return { error: 'session arguments must be an object.' };
      }
      const action =
        typeof args.action === 'string' ? args.action.trim().toLowerCase() : '';
      if (action === 'list') {
        return {
          ok: true,
          action: 'list',
          cookies: cookieJar.list()
        };
      }
      if (action === 'clear') {
        cookieJar.clear();
        return { ok: true, action: 'clear', cookies: [] };
      }
      if (action === 'set') {
        if (typeof args.cookie !== 'string' || args.cookie.trim() === '') {
          return {
            error: 'session set requires a non-empty cookie string ("name=value; name2=value2").'
          };
        }
        let scopeUrl;
        if (args.url !== undefined && args.url !== null && args.url !== '') {
          const resolved = resolveUrl(String(args.url));
          if (resolved.error) {
            return { error: `session url: ${resolved.error}` };
          }
          scopeUrl = resolved.url;
        }
        const result = cookieJar.setCookies(args.cookie, {
          ...(scopeUrl ? { url: scopeUrl } : {})
        });
        return {
          ok: true,
          action: 'set',
          added: result.added,
          cookies: cookieJar.list()
        };
      }
      return {
        error: 'session action must be "set", "list", or "clear".'
      };
    }

    async function executeLigolo(args) {
      const controller = getLigoloController();
      try {
        return await controller.execute(args);
      } catch (error) {
        return {
          error: error instanceof Error ? error.message : String(error)
        };
      }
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
        // Workers can only propose Intents for the active stage; optional
        // stage is validated and otherwise defaults to activeStage.
        const requestedStage = isValidStage(args.stage) ? args.stage : activeStage;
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
            typeof args.retryOf === 'string' ? args.retryOf : undefined,
          stage: requestedStage
        });
        return {
          ok: true,
          intentId: intent.id,
          intent: {
            id: intent.id,
            title: intent.title,
            direction: intent.direction,
            priority: intent.priority,
            status: intent.status,
            stage: intent.stage ?? requestedStage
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

    function executeProveGoal(args, currentIntent) {
      if (!isPlainObject(args)) {
        return { error: 'prove_goal arguments must be an object.' };
      }
      const goalText =
        typeof args.goal === 'string' && args.goal.trim() !== ''
          ? args.goal.trim()
          : effectiveGoal;
      const summary =
        typeof args.summary === 'string' ? args.summary.trim() : '';
      if (summary === '') {
        return { error: 'prove_goal requires a non-empty summary.' };
      }
      const rawFactIds = Array.isArray(args.factIds) ? args.factIds : [];
      const factIds = [...new Set(
        rawFactIds
          .filter((id) => typeof id === 'string' && id.trim() !== '')
          .map((id) => id.trim())
      )];
      if (factIds.length === 0) {
        return {
          error:
            'prove_goal requires factIds with at least one existing verified Fact ID.'
        };
      }
      const snap = graph.snapshot();
      const verifiedFacts = new Map(
        (snap.facts || [])
          .filter((fact) => fact && fact.verified === true)
          .map((fact) => [fact.id, fact])
      );
      const validIds = factIds.filter((id) => verifiedFacts.has(id));
      const invalidIds = factIds.filter((id) => !verifiedFacts.has(id));
      if (validIds.length === 0) {
        return {
          error: `prove_goal rejected: none of the supplied factIds (${
            factIds.join(', ')
          }) are existing verified Facts. Verify the evidence with verify_finding first; the goal is not proven.`
        };
      }
      const at = nowIso();
      goalProof = {
        goal: goalText,
        summary,
        factIds: validIds,
        at
      };
      if (
        currentIntent &&
        typeof currentIntent.id === 'string' &&
        currentIntent.id !== ''
      ) {
        graph.closeIntent(currentIntent.id, {
          summary,
          factId: validIds[0]
        });
      }
      pushTrace({
        type: 'goal_proven',
        goal: goalText,
        summary,
        factIds: validIds,
        ...(invalidIds.length > 0 ? { ignoredFactIds: invalidIds } : {})
      });
      requestStop(
        'goal_reached',
        `Goal proven with verified Fact(s): ${validIds.join(', ')}.`
      );
      return {
        result: {
          ok: true,
          goal: goalText,
          summary,
          factIds: validIds,
          ...(invalidIds.length > 0 ? { ignoredFactIds: invalidIds } : {}),
          goalProven: true,
          stopReason: 'goal_reached'
        },
        goalProof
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
      const followStage = isValidStage(closedIntent?.stage)
        ? closedIntent.stage
        : activeStage;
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
              'Probe this target with http_request for discovered/known routes, API endpoints, robots.txt, sitemap, OpenAPI/Swagger, and GraphQL paths: ' +
              `${probePaths.join(', ')}. ` +
              'Check each path, follow discovered links/redirects, verify any concrete finding with verify_finding. ' +
              `Do not retry ${method} ${factUrl} — that endpoint/payload is already verified and blocked. ` +
              PERSISTENCE_RULE + ' ' +
              'Call prove_goal only when verified Facts demonstrate the engagement goal.',
            target: factUrl,
            priority: 8,
            rationale: `Auto-created fingerprint probe after closing ${closedIntent.id} on verified Fact ${fact.id}; known routes/paths are probed and exploration continues via the chain until the goal is proven.`,
            createdBy: 'engine-chain-probe',
            parentIntentId: closedIntent.id,
            parentFactId: fact.id,
            stage: followStage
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
          parentFactId: fact.id,
          stage: followStage
        });
        if (intent) created.push(intent);
      }
      return created;
    }

    // Per-stage door playbooks: when the active stage dead-ends (no open or
    // claimed Intent exists for that stage), the engine deterministically
    // creates "another door" Intents for the SAME stage from STAGE_DOORS.
    // Doors are deduped per stage by door key + target; exhausted doors rotate
    // to deeper variation cycles (payload/parameter/role/vector) instead of
    // skipping the stage or stopping.
    const DOOR_MAX_PER_ROUND = 4;
    const DOOR_PRIORITY_BASE = 4;
    const doorKeyById = new Map();
    const doorIntentKeys = new WeakMap();
    const stageDoorKeys = new Set();

    function collectDiscoveredEndpoints() {
      const endpoints = [];
      const seen = new Set();
      const add = (raw) => {
        if (typeof raw !== 'string' || raw.trim() === '') return;
        let resolved;
        try {
          resolved = new URL(raw.trim(), `${targetOrigin}/`);
        } catch {
          return;
        }
        if (resolved.origin !== targetOrigin) return;
        if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') return;
        const pathname = resolved.pathname.replace(/\/+$/g, '') || '/';
        if (STATIC_ASSET_EXTENSION.test(pathname)) return;
        const key = normalizedTargetKey(pathname, resolved.search);
        if (seen.has(key)) return;
        seen.add(key);
        endpoints.push({ path: key, url: resolved.href });
      };
      for (const entry of discoveredSurface) {
        add(entry?.url);
        add(entry?.formAction);
      }
      for (const intent of graph.peek().intents || []) {
        if (
          intent?.createdBy !== 'engine-recon' &&
          intent?.createdBy !== 'engine-openapi'
        ) {
          continue;
        }
        add(intent.target);
      }
      for (const form of reconSeedResult.loginForms || []) {
        add(form?.action);
      }
      return endpoints;
    }

    function collectDoorDedupe(stage) {
      const snap = graph.peek();
      const verifiedTargets = new Set();
      for (const fact of snap.facts || []) {
        if (typeof fact?.url !== 'string') continue;
        try {
          const parsed = new URL(fact.url, `${targetOrigin}/`);
          if (parsed.origin === targetOrigin) {
            verifiedTargets.add(normalizedTargetKey(parsed.pathname, parsed.search));
          }
        } catch {
          // ignore malformed fact url
        }
      }
      const attemptedKeys = new Set();
      for (const key of stageDoorKeys) {
        if (key.startsWith(`door:${stage}:`)) attemptedKeys.add(key);
      }
      for (const intent of snap.intents || []) {
        if (!intent || typeof intent !== 'object') continue;
        if (intent.createdBy !== 'engine-door') continue;
        if ((intent.stage ?? stage) !== stage) continue;
        const tracked = doorKeyById.get(intent.id);
        if (typeof tracked === 'string' && tracked !== '') {
          attemptedKeys.add(tracked);
        }
        if (intent.status === 'open' || intent.status === 'claimed') {
          // A still-active door must not be duplicated in the same round.
          const activeKey = tracked ?? `title:${intent.title}`;
          attemptedKeys.add(activeKey);
        }
      }
      return { attemptedKeys, verifiedTargets };
    }

    function createAnotherDoorIntents(stage, limit = DOOR_MAX_PER_ROUND) {
      const activeStage = isValidStage(stage) ? stage : currentActiveStage();
      const cap =
        Number.isFinite(limit) && limit > 0
          ? Math.floor(limit)
          : DOOR_MAX_PER_ROUND;
      const stageDoors = getStageDoors(activeStage);
      if (stageDoors.length === 0) return [];
      const { attemptedKeys, verifiedTargets } = collectDoorDedupe(activeStage);
      const candidates = [];
      const roundForStage = doorStageRounds.get(activeStage) ?? 0;
      const discoveredEndpoints = stageDoors.some((door) => door.endpointDriven)
        ? collectDiscoveredEndpoints()
        : [];

      // Find the first untried door/variation/target combination for this
      // stage. When every base variation of a door has been attempted, rotate
      // to a deeper variation cycle (round-qualified payload/parameter/role/
      // vector) so exhausted doors never stop or skip the stage.
      const findCandidate = (door, cycleOffset) => {
        const baseVariations =
          Array.isArray(door.variations) && door.variations.length > 0
            ? door.variations
            : ['default'];
        for (let cycle = cycleOffset; cycle < cycleOffset + 64; cycle += 1) {
          const variations = baseVariations.map((base) =>
            cycle >= 1 ? `${base} / cycle ${cycle}` : base
          );
          const rotation = (roundForStage + cycle) % variations.length;
          const orderedVariations = [
            ...variations.slice(rotation),
            ...variations.slice(0, rotation)
          ];
          for (const variation of orderedVariations) {
            if (door.endpointDriven) {
              const endpointList =
                discoveredEndpoints.length > 0
                  ? discoveredEndpoints
                  : [{ path: '/', url: `${targetOrigin}/`, root: true }];
              for (const endpoint of endpointList) {
                if (!endpoint.root && verifiedTargets.has(endpoint.path)) continue;
                const targetKey = endpoint.root ? 'root' : endpoint.path;
                const doorKey = buildDoorKey({
                  stage: activeStage,
                  doorKey: door.key,
                  targetKey,
                  variation,
                  cycle
                });
                if (attemptedKeys.has(doorKey)) continue;
                return {
                  door,
                  variation,
                  endpoint: endpoint.root ? null : endpoint,
                  doorKey,
                  targetKey
                };
              }
              continue;
            }
            const doorKey = buildDoorKey({
              stage: activeStage,
              doorKey: door.key,
              targetKey: 'target',
              variation,
              cycle
            });
            if (attemptedKeys.has(doorKey)) continue;
            return { door, variation, endpoint: null, doorKey, targetKey: 'target' };
          }
        }
        return null;
      };

      // Rotate starting door per round so different doors are tried first.
      const orderedDoors = [
        ...stageDoors.slice(roundForStage % stageDoors.length),
        ...stageDoors.slice(0, roundForStage % stageDoors.length)
      ];
      for (const door of orderedDoors) {
        if (candidates.length >= cap) break;
        const found = findCandidate(door, 0);
        if (!found) continue;
        attemptedKeys.add(found.doorKey);
        candidates.push(found);
      }

      const created = [];
      for (const candidate of candidates.slice(0, cap)) {
        const { door, variation, endpoint, doorKey, targetKey } = candidate;
        const target = endpoint ? endpoint.url : targetUrl;
        const endpointNote = endpoint ? ` Target: ${endpoint.path}.` : '';
        const hintNote = door.hint ? ` Suggested tool/action: ${door.hint}.` : '';
        try {
          const intent = graph.addIntent({
            title: `Another door: ${truncateText(door.name, 70)} (${truncateText(variation, 40)})`,
            direction:
              `Work the ${activeStage} stage of the kill chain (${door.name}). ${door.direction}${endpointNote} ` +
              hintNote + ' ' +
              `Variation: ${variation}. ` +
              PERSISTENCE_RULE + ' ' +
              'Record any weakness with verify_finding; do not retry already-verified endpoints/payloads.',
            target,
            priority: DOOR_PRIORITY_BASE,
            rationale: `Engine door playbook (${door.key}) — ${door.rationale} Created after ${roundForStage} round(s) in stage ${activeStage} with no open/claimed intents.`,
            createdBy: 'engine-door',
            stage: activeStage
          });
          if (intent && intent.id) {
            stageDoorKeys.add(doorKey);
            doorHistory.add(doorKey);
            doorKeyById.set(intent.id, doorKey);
            doorIntentKeys.set(intent, doorKey);
            created.push(intent);
          }
        } catch {
          // ignore intent creation failure; next door will be tried
        }
      }
      if (created.length > 0) {
        doorRound += 1;
        doorTotal += created.length;
        doorStageRounds.set(activeStage, roundForStage + 1);
        pushTrace({
          type: 'engine_door',
          stage: activeStage,
          round: doorRound,
          created: created.length,
          intentIds: created.map((intent) => intent.id)
        });
      } else {
        // Exhaustion: advance the stage round so variation cycles rotate and
        // the loop keeps progressing.
        doorStageRounds.set(activeStage, roundForStage + 1);
        doorRound += 1;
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
        goal: effectiveGoal,
        activeStage,
        stageLabel: STAGE_LABELS[activeStage] ?? activeStage,
        stageObjective: getStageObjective(activeStage),
        stageOrder: [...STAGE_ORDER],
        ...(goalProof ? { goalProof } : {}),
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
          : {}),
        ...(reconSeedResult.loginForms.length > 0 ||
        reconSeedResult.csrfInputs.length > 0
          ? {
              reconNotes: {
                loginForms: reconSeedResult.loginForms,
                csrfInputs: reconSeedResult.csrfInputs
              }
            }
          : {}),
        ...(authDiffResult.notes.length > 0 || authDiffIntents > 0
          ? {
              authDiffNotes: {
                seededIntents: authDiffIntents,
                notes: authDiffResult.notes
              }
            }
          : {}),
        ...(webCheckResult.notes.length > 0
          ? { webCheckNotes: webCheckResult.notes }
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
          if (tokenTotals.total >= effectiveTokenBudget) {
            requestStop(
              'token_budget',
              `Token budget reached (${tokenTotals.total}/${effectiveTokenBudget} tokens).`
            );
            break;
          }
          // Hardcoded stage state machine: workers may only claim Intents
          // from the active stage. The active stage advances deterministically
          // only when its exit condition is met; stages are never skipped.
          let intent = graph.claimNextIntent(workerId, { stage: activeStage });
          if (!intent) {
            const claimedInStage = (graph.peek().intents || []).some(
              (item) =>
                item.status === 'claimed' &&
                (item.stage ?? activeStage) === activeStage
            );
            if (claimedInStage) {
              await delay(25);
              continue;
            }
            // Dead-ended in the active stage: try a deterministic stage exit
            // first (advance at most one stage, never skip). Stage facts and
            // recon completion can close a stage; door exhaustion is only
            // recorded after the playbook has been fully worked.
            if (advanceStageIfReady()) {
              continue;
            }
            if (checkOperatorStop() || stopInfo) {
              break;
            }
            if (tokenTotals.total >= effectiveTokenBudget) {
              requestStop(
                'token_budget',
                `Token budget reached (${tokenTotals.total}/${effectiveTokenBudget} tokens).`
              );
              break;
            }
            if (totalToolCallsUsed >= effectiveMaxToolCalls) {
              requestStop(
                'token_budget',
                Number.isFinite(effectiveMaxToolCalls)
                  ? `Reached the global maximum of ${effectiveMaxToolCalls} tool call(s).`
                  : 'Tool-call budget reached.'
              );
              break;
            }
            // Dead-end rule in every stage: deterministically create "another
            // door" Intents FOR THE SAME STAGE from the per-stage playbook.
            const createdDoors = createAnotherDoorIntents(activeStage);
            if (createdDoors.length > 0) {
              continue;
            }
            // Exhausted doors rotate to deeper variations; record the stage as
            // exhausted so the exit condition (or final-stage looping) applies
            // on the next pass. The final stage (c2) never exits and keeps
            // generating doors/variations until goal_reached or token_budget.
            if (!isFinalStage(activeStage)) {
              exhaustedStages.add(activeStage);
              if (advanceStageIfReady()) {
                continue;
              }
            }
            await delay(25);
            continue;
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
              requestStop('token_budget', limitNote);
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
                let goalProved = false;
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
                  } else if (slot.name === 'session') {
                    result = executeSession(slot.args);
                  } else if (slot.name === 'ligolo') {
                    result = await executeLigolo(slot.args);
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
                  } else if (slot.name === 'prove_goal') {
                    const outcome = executeProveGoal(slot.args, intent);
                    result = outcome.result ?? { error: outcome.error };
                    if (outcome.goalProof) {
                      goalProved = true;
                      completion = {
                        status: 'done',
                        summary: outcome.goalProof.summary
                      };
                    }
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
                if (slot.name === 'session' && result && typeof result === 'object') {
                  result = {
                    ...result,
                    ...(Array.isArray(result.cookies)
                      ? {
                          cookies: result.cookies.map((cookie) => ({
                            ...cookie,
                            value: '[REDACTED]'
                          }))
                        }
                      : {})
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
                  goalProved,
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
                summary = `Closed on verified Fact ${primaryId}${
                  primaryTitle !== '' ? ` (${primaryTitle})` : ''
                }; no concrete lead (endpoint/path/token) in the finding; exploration continues via another door.`;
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
              requestStop('token_budget', limitNote);
              break;
            }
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
    try {
      await Promise.all(workerIds.map((workerId) => runWorker(workerId)));
    } finally {
      cleanupLigolo();
    }

    const finalGraph = graph.snapshot();
    const finalStats = graph.stats();
    const allowedStopReasons = new Set([
      'goal_reached',
      'token_budget',
      'stopped_by_operator'
    ]);
    const stopReason =
      stopInfo && allowedStopReasons.has(stopInfo.reason)
        ? stopInfo.reason
        : goalProof
          ? 'goal_reached'
          : 'token_budget';
    const stopDetail =
      stopInfo?.detail ??
      (goalProof ? '' : 'Run ended before the goal was proven.');
    if (!stopInfo) {
      stopInfo = { reason: stopReason, detail: stopDetail };
    }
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
    if (reconSeedError) {
      summary = `${summary} Recon seeding failed and was skipped: ${reconSeedError}`.trim();
    } else if (reconSeedResult.intents.length > 0) {
      summary = `${summary} Deterministic recon seeded ${reconSeedResult.intents.length} intent(s) (${reconSeedResult.requests} request(s)).`.trim();
    }
    if (authDiffError) {
      summary = `${summary} Access-control diff failed and was skipped: ${authDiffError}`.trim();
    } else if (authDiffIntents > 0) {
      summary = `${summary} Access-control diff seeded ${authDiffIntents} intent(s).`.trim();
    }
    if (webCheckError) {
      summary = `${summary} Web checks failed and were skipped: ${webCheckError}`.trim();
    } else if (webCheckResult.verified > 0) {
      summary = `${summary} Web checks verified ${webCheckResult.verified} finding(s).`.trim();
    }

    for (const fact of finalGraph.facts) {
      if (fact && webCheckFactsById.has(fact.id)) {
        fact.createdBy = 'engine-webcheck';
      }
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
      goal: effectiveGoal,
      ...(goalProof ? { goalProof } : {}),
      activeStage,
      stageHistory: stageHistory.map((entry) => ({ ...entry })),
      aiTrace,
      telemetry: {
        goal: effectiveGoal,
        ...(goalProof ? { goalProof } : {}),
        doorRound,
        doorTotal,
        workers: effectiveWorkers,
        iterations: totalIterations,
        toolCalls: totalToolCallsUsed,
        activeStage,
        stageHistory: stageHistory.map((entry) => ({ ...entry })),
        stages: [...STAGE_ORDER],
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
        maxToolCalls: Number.isFinite(effectiveMaxToolCalls)
          ? effectiveMaxToolCalls
          : null,
        stopReason,
        ...(stopDetail !== '' ? { stopDetail } : {}),
        recon: {
          requests: reconSeedResult.requests,
          seededIntents: reconSeedResult.intents.length,
          bundles: reconSeedResult.bundles.length,
          loginForms: reconSeedResult.loginForms.length,
          csrfInputs: reconSeedResult.csrfInputs.length,
          openapi: {
            requests: reconSeedResult.openapi?.requests ?? 0,
            seededIntents: reconSeedResult.openapi?.seededIntents ?? 0
          },
          graphql: {
            requests: reconSeedResult.graphql?.requests ?? 0,
            seededIntents: reconSeedResult.graphql?.seededIntents ?? 0
          },
          ...(reconSeedError ? { error: reconSeedError } : {})
        },
        authDiff: {
          requests: authDiffRequests,
          seededIntents: authDiffIntents,
          ...(authDiffSkipped ? { skipped: authDiffSkipped } : {}),
          ...(authDiffError ? { error: authDiffError } : {})
        },
        webChecks: {
          requests: webCheckResult.requests,
          checks: webCheckResult.checks,
          candidates: webCheckResult.candidates,
          verified: webCheckResult.verified,
          facts: webCheckResult.facts.length,
          ...(webCheckCap ? { budgetReached: true } : {}),
          ...(webCheckError ? { error: webCheckError } : {})
        },
        reconSeededIntents: reconSeedResult.intents.length,
        ...(reconSeedResult.notes.length > 0
          ? { reconNotes: reconSeedResult.notes }
          : {}),
        ...(authDiffResult.notes.length > 0
          ? { authDiffNotes: authDiffResult.notes }
          : {}),
        ...(webCheckResult.notes.length > 0
          ? { webCheckNotes: webCheckResult.notes }
          : {}),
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
  cookieJar,
  reconSeed,
  reconSeedImpl,
  authDiffImpl,
  webChecksImpl,
  webChecksMaxRequests,
  webChecksMaxChecks,
  webChecks = null,
  authDiff = null,
  goal,
  signal,
  spawnImpl,
  ligoloRunDir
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
        cookieJar,
        reconSeed,
        reconSeedImpl,
        authDiffImpl,
        webChecksImpl,
        webChecksMaxRequests,
        webChecksMaxChecks,
        webChecks,
        authDiff,
        goal,
        signal,
        ...(typeof spawnImpl === 'function' ? { spawnImpl } : {}),
        ...(typeof ligoloRunDir === 'string' && ligoloRunDir !== ''
          ? { ligoloRunDir }
          : {})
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
      return getReportAgent()(context);
    }
    return fallback(context);
  };
}

export default createAiEngine;
