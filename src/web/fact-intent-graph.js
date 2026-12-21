import { createHash } from 'node:crypto';
import { findingStrictlyVerified } from './strict-evidence.js';
import { validateIntentStage } from './stage-chain.js';

export const FACT_INTENT_GRAPH_SCHEMA = 'revenant.fact-intent-graph.v1';

const STOP_WORDS = new Set([
  'the', 'and', 'for', 'from', 'with', 'this', 'that', 'these', 'those',
  'into', 'over', 'under', 'about', 'after', 'before', 'while', 'where',
  'when', 'what', 'which', 'who', 'how', 'are', 'was', 'were', 'has', 'have',
  'had', 'not', 'but', 'its', 'our', 'your', 'their', 'they', 'them', 'then',
  'than', 'also', 'only', 'more', 'most', 'very', 'can', 'could', 'should',
  'would', 'will', 'just', 'use', 'using', 'via', 'per', 'one', 'two', 'all',
  'any', 'each', 'both', 'some', 'such', 'other', 'onto', 'within', 'without',
  'you', 'may', 'must', 'does', 'did', 'doing', 'been', 'being', 'there'
]);

function cloneValue(value) {
  if (value === undefined) {
    return undefined;
  }
  return JSON.parse(JSON.stringify(value));
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function padId(counter) {
  return String(counter).padStart(3, '0');
}

function normalizePriority(value) {
  const parsed = typeof value === 'number' ? value : Number(value);
  return Number.isFinite(parsed) ? parsed : 0;
}

function tokenize(value) {
  const tokens = new Set();
  const raw = String(value ?? '').toLowerCase();
  const matches = raw.match(/[a-z0-9][a-z0-9_./:-]{2,}/g) || [];
  for (const token of matches) {
    const cleaned = token.replace(/^[./:-]+|[./:-]+$/g, '');
    if (cleaned.length < 3 || STOP_WORDS.has(cleaned)) continue;
    tokens.add(cleaned);
    if (cleaned.includes('/')) {
      for (const segment of cleaned.split('/')) {
        if (segment.length >= 3 && !STOP_WORDS.has(segment)) {
          tokens.add(segment);
        }
      }
    }
  }
  return tokens;
}

function targetStrings(value) {
  if (typeof value === 'string' && value.trim() !== '') {
    return [value.trim()];
  }
  if (Array.isArray(value)) {
    return value.flatMap((entry) => targetStrings(entry));
  }
  if (isPlainObject(value)) {
    const out = [];
    for (const key of ['url', 'origin', 'target', 'host']) {
      if (typeof value[key] === 'string' && value[key].trim() !== '') {
        out.push(value[key].trim());
      }
    }
    return out;
  }
  return [];
}

function normalizeUrl(value) {
  const text = typeof value === 'string' ? value.trim() : '';
  if (text === '') return '';
  try {
    const parsed = new URL(text);
    return `${parsed.origin}${parsed.pathname.replace(/\/+$/, '') || '/'}${parsed.search}`;
  } catch {
    return text.replace(/\/+$/, '') || text;
  }
}

function urlParts(value) {
  try {
    const parsed = new URL(String(value));
    return {
      origin: parsed.origin,
      path: parsed.pathname.replace(/\/+$/, '') || '/'
    };
  } catch {
    return null;
  }
}

function factTitleUrlKey(fact) {
  const title =
    typeof fact?.title === 'string' ? fact.title.trim().toLowerCase() : '';
  const url = typeof fact?.url === 'string' ? fact.url.trim().toLowerCase() : '';
  if (title === '' || url === '') {
    return null;
  }
  return `${title}\u0000${url}`;
}

function normalizeBlockedRequest({ method, url, body, payloadKey } = {}) {
  const normalizedMethod =
    typeof method === 'string' && method.trim() !== ''
      ? method.trim().toUpperCase()
      : 'GET';
  const normalizedUrl = typeof url === 'string' ? url.trim() : '';
  const normalizedBody =
    body === undefined || body === null ? '' : String(body);
  const bodyHash = createHash('sha256').update(normalizedBody).digest('hex');
  // Callers may scope the block to a specific payload/proof (e.g. a request
  // header pair) instead of the whole method+URL+body tuple. Without a
  // payloadKey the key is exactly the legacy method+URL+bodyHash tuple.
  const payloadSuffix =
    typeof payloadKey === 'string' && payloadKey !== ''
      ? `\n${payloadKey}`
      : '';
  return {
    method: normalizedMethod,
    url: normalizedUrl,
    bodyHash,
    bodyLength: normalizedBody.length,
    key: `${normalizedMethod}\n${normalizedUrl}\n${bodyHash}${payloadSuffix}`
  };
}

function intentText(intent) {
  return [intent?.title, intent?.direction, intent?.rationale]
    .filter((value) => typeof value === 'string' && value !== '')
    .join(' ');
}

function intentTokens(intent) {
  return tokenize(intentText(intent));
}

function factTokens(fact) {
  const parts = [
    fact?.title,
    fact?.description,
    fact?.evidence,
    fact?.url,
    fact?.tool,
    fact?.verification?.proof?.matched_snippet,
    fact?.verification?.proof?.snippet,
    fact?.verification?.proof?.key,
    fact?.verification?.proof?.source,
    fact?.verification?.raw?.first?.response?.body,
    fact?.raw_evidence?.response?.body
  ];
  if (Array.isArray(fact?.cwes)) parts.push(...fact.cwes);
  return tokenize(
    parts
      .filter((value) => typeof value === 'string' && value !== '')
      .join(' ')
      .slice(0, 20000)
  );
}

/**
 * Score how strongly an intent connects to the currently verified Facts and
 * their raw evidence. This is advisory ranking only: zero-score intents stay
 * open and claimable, and retries are never hard-blocked.
 */
export function scoreIntentEvidence(intent, facts = []) {
  const safeIntent = isPlainObject(intent) ? intent : {};
  const factList = Array.isArray(facts) ? facts.filter(isPlainObject) : [];
  if (factList.length === 0) {
    return { score: 0, linkedFactIds: [], evidenceReasons: [] };
  }

  const iTokens = intentTokens(safeIntent);
  const text = intentText(safeIntent).toLowerCase();
  const intentUrls = targetStrings(safeIntent.target);
  const normalizedIntentUrls = intentUrls
    .map((value) => ({ raw: value, normalized: normalizeUrl(value), parts: urlParts(value) }))
    .filter((entry) => entry.normalized !== '');

  let total = 0;
  const linkedFactIds = [];
  const reasons = new Set();

  for (const fact of factList) {
    const factId =
      typeof fact.id === 'string' && fact.id.trim() !== '' ? fact.id.trim() : '';
    let points = 0;
    const factReasons = [];

    if (
      typeof safeIntent.parentFactId === 'string' &&
      factId !== '' &&
      safeIntent.parentFactId === factId
    ) {
      points += 12;
      factReasons.push(`explicit parent Fact ${factId}`);
    }

    if (
      typeof safeIntent.retryOf === 'string' &&
      typeof fact.intentId === 'string' &&
      fact.intentId !== '' &&
      safeIntent.retryOf === fact.intentId
    ) {
      points += 3;
      factReasons.push(`retry of evidence-producing Intent ${fact.intentId}`);
    }

    const factUrl = typeof fact.url === 'string' ? fact.url : '';
    const factParts = urlParts(factUrl);
    if (factUrl !== '' && normalizedIntentUrls.length > 0) {
      const normalizedFact = normalizeUrl(factUrl);
      for (const entry of normalizedIntentUrls) {
        if (normalizedFact === entry.normalized && (entry.parts?.path ?? '/') !== '/') {
          points += 6;
          factReasons.push(`target URL matches Fact ${factId || factUrl}`);
          break;
        }
        if (
          entry.parts &&
          factParts &&
          entry.parts.origin === factParts.origin &&
          entry.parts.path !== '/' &&
          (factParts.path === entry.parts.path ||
            factParts.path.startsWith(`${entry.parts.path}/`))
        ) {
          points += 4;
          factReasons.push(`target path overlaps Fact ${factId || factUrl}`);
          break;
        }
      }
    }

    const fTokens = factTokens(fact);
    const shared = [...iTokens].filter((token) => fTokens.has(token));
    if (shared.length > 0) {
      points += Math.min(4, shared.length);
      factReasons.push(`shared evidence terms: ${shared.slice(0, 4).join(', ')}`);
    }

    if (factId !== '' && text.includes(factId.toLowerCase())) {
      points += 4;
      factReasons.push(`mentions Fact ${factId}`);
    }
    if (factUrl !== '' && text.includes(factUrl.toLowerCase())) {
      points += 4;
      factReasons.push(`mentions Fact URL ${factUrl}`);
    }
    const snippet =
      typeof fact.verification?.proof?.matched_snippet === 'string'
        ? fact.verification.proof.matched_snippet.trim()
        : '';
    if (snippet.length >= 4 && text.includes(snippet.toLowerCase())) {
      points += 5;
      factReasons.push('mentions matched proof snippet');
    }

    if (points > 0) {
      total += points;
      if (factId !== '') linkedFactIds.push(factId);
      for (const reason of factReasons) reasons.add(reason);
    }
  }

  return {
    score: total,
    linkedFactIds: [...new Set(linkedFactIds)],
    evidenceReasons: [...reasons]
  };
}

function enrichIntent(intent, facts) {
  const evidence = scoreIntentEvidence(intent, facts);
  return {
    ...cloneValue(intent),
    evidenceScore: evidence.score,
    linkedFactIds: evidence.linkedFactIds,
    evidenceReasons: evidence.evidenceReasons
  };
}

/**
 * Create the shared Fact-Intent Graph used by parallel AI workers.
 *
 * Facts are strictly verified findings (only `findingStrictlyVerified` findings
 * can be added). Intents are exploration directions. Hints are operator
 * guidance supplied through the CLI (`--hint`) or options.
 *
 * Open intents are ranked by how strongly they connect to existing verified
 * Facts/evidence (explicit parentFactId, parent intent provenance, URL/path
 * overlap, shared evidence terms, mentioned fact IDs/URLs/proof snippets).
 * Ranking is advisory: zero-score intents remain claimable and retries are
 * never hard-blocked.
 *
 * All mutations are synchronous, so they are atomic within the JS event loop
 * even when async workers call them concurrently. `snapshot()` returns a fully
 * detached, serializable deep clone.
 */
export function createFactIntentGraph({
  target,
  hints = [],
  now = () => new Date().toISOString(),
  idPrefix = ''
} = {}) {
  const readNow =
    typeof now === 'function'
      ? () => {
          const value = now();
          if (typeof value === 'string') {
            return value;
          }
          if (value instanceof Date) {
            return value.toISOString();
          }
          if (typeof value === 'number') {
            return new Date(value).toISOString();
          }
          return new Date().toISOString();
        }
      : () => new Date().toISOString();
  const prefix = typeof idPrefix === 'string' ? idPrefix : '';

  const graph = {
    schema: FACT_INTENT_GRAPH_SCHEMA,
    target: cloneValue(target ?? null),
    hints: [],
    facts: [],
    intents: [],
    workers: [],
    blockedRequests: []
  };
  const blockedRequestFacts = new Map();

  function blockRequest({ method, url, body, factId, payloadKey } = {}) {
    const request = normalizeBlockedRequest({ method, url, body, payloadKey });
    if (request.url === '') return null;
    const existing = blockedRequestFacts.get(request.key);
    if (existing) return cloneValue(existing);
    const entry = {
      method: request.method,
      url: request.url,
      bodyHash: request.bodyHash,
      bodyLength: request.bodyLength,
      ...(typeof payloadKey === 'string' && payloadKey !== ''
        ? { payloadKey }
        : {}),
      factId: typeof factId === 'string' ? factId : null,
      blockedAt: readNow()
    };
    blockedRequestFacts.set(request.key, entry);
    graph.blockedRequests.push(entry);
    return cloneValue(entry);
  }

  function isRequestBlocked({ method, url, body, payloadKey } = {}) {
    const request = normalizeBlockedRequest({ method, url, body, payloadKey });
    if (request.url === '') return null;
    const entry = blockedRequestFacts.get(request.key);
    return entry ? entry.factId ?? true : null;
  }

  function registerBlockFromFact(fact) {
    const rawRequest = fact?.verification?.raw?.first?.request;
    if (!rawRequest || typeof rawRequest !== 'object') return;
    blockRequest({
      method: rawRequest.method,
      url: rawRequest.url,
      body:
        rawRequest.body === undefined || rawRequest.body === null
          ? ''
          : rawRequest.body,
      payloadKey: rawRequest.payloadKey,
      factId: fact.id
    });
  }

  let hintCounter = 0;
  let intentCounter = 0;

  function addHint(text, options = {}) {
    const value = typeof text === 'string' ? text.trim() : '';
    if (value === '') {
      return null;
    }
    hintCounter += 1;
    const hint = {
      id: `${prefix}hint-${padId(hintCounter)}`,
      text: value,
      source:
        typeof options?.source === 'string' && options.source !== ''
          ? options.source
          : 'operator',
      addedAt: readNow()
    };
    graph.hints.push(hint);
    return cloneValue(hint);
  }

  for (const hint of Array.isArray(hints) ? hints : []) {
    if (typeof hint === 'string') {
      addHint(hint);
    } else if (isPlainObject(hint) && typeof hint.text === 'string') {
      addHint(hint.text, hint);
    }
  }

  function snapshot() {
    const copy = cloneValue(graph);
    copy.intents = graph.intents.map((intent) => enrichIntent(intent, graph.facts));
    return copy;
  }

  /**
   * Lightweight read-only view used by internal engine loops that ask many
   * times per round. Unlike snapshot() it does not deep-clone facts or
   * re-enrich intents; callers must not mutate the returned objects.
   */
  function peek() {
    return {
      facts: graph.facts,
      intents: graph.intents,
      hints: graph.hints,
      workers: graph.workers,
      blockedRequests: graph.blockedRequests
    };
  }

  function addIntent({
    title,
    direction,
    target: intentTarget,
    priority,
    rationale,
    createdBy,
    parentIntentId,
    parentFactId,
    retryOf,
    stage
  } = {}) {
    const directionText =
      typeof direction === 'string' ? direction.trim() : '';
    if (directionText === '') {
      throw new Error('addIntent requires a non-empty direction.');
    }
    const normalizedStage = validateIntentStage(stage);
    intentCounter += 1;
    const timestamp = readNow();
    const id = `${prefix}intent-${padId(intentCounter)}`;
    const intent = {
      id,
      title:
        typeof title === 'string' && title.trim() !== ''
          ? title.trim()
          : directionText,
      direction: directionText,
      target:
        intentTarget === undefined || intentTarget === null
          ? cloneValue(target ?? null)
          : cloneValue(intentTarget),
      priority: normalizePriority(priority),
      rationale: typeof rationale === 'string' ? rationale : '',
      ...(normalizedStage !== null ? { stage: normalizedStage } : {}),
      status: 'open',
      attempts: 1,
      closed: false,
      createdBy:
        typeof createdBy === 'string' && createdBy.trim() !== ''
          ? createdBy.trim()
          : 'operator',
      claimedBy: null,
      createdAt: timestamp,
      updatedAt: timestamp,
      completedAt: null,
      summary: ''
    };
    if (typeof parentIntentId === 'string' && parentIntentId !== '') {
      intent.parentIntentId = parentIntentId;
    }
    if (typeof parentFactId === 'string' && parentFactId !== '') {
      intent.parentFactId = parentFactId;
    }
    if (typeof retryOf === 'string' && retryOf !== '') {
      intent.retryOf = retryOf;
    }
    graph.intents.push(intent);
    return enrichIntent(intent, graph.facts);
  }

  /**
   * Open intents ordered by evidence connection first, then numeric priority,
   * then insertion order. Zero-score intents are included — never filtered.
   */
  function rankOpenIntents() {
    const ranked = [];
    for (let index = 0; index < graph.intents.length; index += 1) {
      const intent = graph.intents[index];
      if (intent.status !== 'open') continue;
      ranked.push({
        index,
        enriched: enrichIntent(intent, graph.facts),
        priority: normalizePriority(intent.priority)
      });
    }
    ranked.sort((a, b) => {
      if (b.enriched.evidenceScore !== a.enriched.evidenceScore) {
        return b.enriched.evidenceScore - a.enriched.evidenceScore;
      }
      if (b.priority !== a.priority) {
        return b.priority - a.priority;
      }
      return a.index - b.index;
    });
    return ranked.map((entry) => entry.enriched);
  }

  function claimNextIntent(workerId, { stage } = {}) {
    const worker =
      typeof workerId === 'string' && workerId.trim() !== ''
        ? workerId.trim()
        : '';
    if (worker === '') {
      return null;
    }
    const stageFilter =
      typeof stage === 'string' && stage.trim() !== '' ? stage.trim() : null;
    let ranked = rankOpenIntents();
    if (stageFilter !== null) {
      // Workers may only claim Intents whose stage matches the active stage.
      // Untagged legacy Intents are treated as belonging to the active stage.
      ranked = ranked.filter(
        (intent) => intent.stage === undefined || intent.stage === null || intent.stage === stageFilter
      );
    }
    if (ranked.length === 0) {
      return null;
    }
    const targetId = ranked[0].id;
    const intent = graph.intents.find((item) => item.id === targetId);
    if (!intent) {
      return null;
    }
    intent.status = 'claimed';
    intent.claimedBy = worker;
    intent.updatedAt = readNow();
    return enrichIntent(intent, graph.facts);
  }

  function completeIntent(intentId, { status = 'done', summary = '' } = {}) {
    const normalizedStatus = status === 'blocked' ? 'blocked' : 'done';
    const intent = graph.intents.find((item) => item.id === intentId);
    if (!intent) {
      return null;
    }
    if (intent.status === 'done' || intent.status === 'blocked') {
      return null;
    }
    const timestamp = readNow();
    intent.status = normalizedStatus;
    intent.summary = typeof summary === 'string' ? summary : '';
    intent.completedAt = timestamp;
    intent.updatedAt = timestamp;
    return enrichIntent(intent, graph.facts);
  }

  /**
   * Close an intent immediately after a verified Fact is added. Closed intents
   * end the worker loop for that chain step; follow-up evidence intents are
   * created by the graph engine.
   */
  function closeIntent(
    intentId,
    { summary = '', factId = null, status = 'done' } = {}
  ) {
    const intent = graph.intents.find((item) => item.id === intentId);
    if (!intent) {
      return null;
    }
    const timestamp = readNow();
    intent.status = status === 'blocked' ? 'blocked' : 'done';
    intent.closed = true;
    intent.closedByFactId = typeof factId === 'string' ? factId : null;
    intent.summary = typeof summary === 'string' ? summary : '';
    intent.completedAt = timestamp;
    intent.updatedAt = timestamp;
    return enrichIntent(intent, graph.facts);
  }

  /**
   * Re-open a finished/blocked intent for retry. Retrying is never hard-blocked
   * by evidence ranking; the retry competes in the normal ranked queue.
   */
  function reopenIntent(intentId) {
    const intent = graph.intents.find((item) => item.id === intentId);
    if (!intent) {
      return null;
    }
    const timestamp = readNow();
    intent.status = 'open';
    intent.claimedBy = null;
    intent.completedAt = null;
    intent.summary = '';
    intent.attempts = Number.isFinite(intent.attempts) ? intent.attempts + 1 : 2;
    intent.reopenedAt = timestamp;
    intent.updatedAt = timestamp;
    return enrichIntent(intent, graph.facts);
  }

  function addFact(finding) {
    if (!isPlainObject(finding)) {
      return { added: false, reason: 'Finding must be a plain object.' };
    }
    if (!findingStrictlyVerified(finding)) {
      return {
        added: false,
        reason:
          'Finding is not strictly verified: real first and second raw request/run exchanges with matching proof are required.'
      };
    }
    const id =
      typeof finding.id === 'string' && finding.id.trim() !== ''
        ? finding.id.trim()
        : `fact-${padId(graph.facts.length + 1)}`;
    const duplicateById = graph.facts.find((fact) => fact.id === id);
    if (duplicateById) {
      return {
        added: false,
        duplicate: true,
        reason: `Duplicate fact id: ${id}`,
        fact: cloneValue(duplicateById)
      };
    }
    const key = factTitleUrlKey(finding);
    const duplicateByTitleUrl =
      key === null
        ? undefined
        : graph.facts.find((fact) => factTitleUrlKey(fact) === key);
    if (duplicateByTitleUrl) {
      return {
        added: false,
        duplicate: true,
        reason:
          'Duplicate fact: a fact with the same title and URL already exists.',
        fact: cloneValue(duplicateByTitleUrl)
      };
    }
    const fact = cloneValue(finding);
    fact.id = id;
    fact.verified = true;
    fact.synthetic = false;
    fact.verifiedAt = readNow();
    graph.facts.push(fact);
    registerBlockFromFact(fact);
    return { added: true, duplicate: false, fact: cloneValue(fact) };
  }

  function ensureWorker(workerId) {
    const id = typeof workerId === 'string' ? workerId.trim() : '';
    if (id === '') {
      throw new Error('A worker id is required.');
    }
    let worker = graph.workers.find((item) => item.id === id);
    if (!worker) {
      const timestamp = readNow();
      worker = {
        id,
        status: 'idle',
        currentIntentId: null,
        startedAt: timestamp,
        finishedAt: null,
        toolsUsed: 0,
        factsAdded: 0
      };
      graph.workers.push(worker);
    }
    return worker;
  }

  function recordWorkerStart(workerId, { status = 'idle' } = {}) {
    const worker = ensureWorker(workerId);
    worker.status = status === 'working' ? 'working' : 'idle';
    worker.currentIntentId = null;
    worker.startedAt = readNow();
    worker.finishedAt = null;
    worker.toolsUsed = 0;
    worker.factsAdded = 0;
    return cloneValue(worker);
  }

  function recordWorkerUpdate(workerId, patch = {}) {
    const worker = ensureWorker(workerId);
    if (isPlainObject(patch)) {
      if (
        patch.status === 'idle' ||
        patch.status === 'working' ||
        patch.status === 'done' ||
        patch.status === 'error'
      ) {
        worker.status = patch.status;
      }
      if (patch.currentIntentId !== undefined) {
        worker.currentIntentId =
          typeof patch.currentIntentId === 'string' && patch.currentIntentId !== ''
            ? patch.currentIntentId
            : null;
      }
      if (Number.isFinite(patch.toolsUsed) && patch.toolsUsed >= 0) {
        worker.toolsUsed = Math.floor(patch.toolsUsed);
      }
      if (Number.isFinite(patch.factsAdded) && patch.factsAdded >= 0) {
        worker.factsAdded = Math.floor(patch.factsAdded);
      }
    }
    return cloneValue(worker);
  }

  function recordWorkerFinish(workerId, { status = 'done' } = {}) {
    const worker = ensureWorker(workerId);
    worker.status = status === 'error' ? 'error' : 'done';
    worker.currentIntentId = null;
    worker.finishedAt = readNow();
    return cloneValue(worker);
  }

  function stats() {
    const intents = {
      total: graph.intents.length,
      open: 0,
      claimed: 0,
      done: 0,
      blocked: 0
    };
    for (const intent of graph.intents) {
      if (intents[intent.status] !== undefined) {
        intents[intent.status] += 1;
      }
    }
    return {
      facts: graph.facts.length,
      intents,
      hints: graph.hints.length,
      workers: graph.workers.length
    };
  }

  return {
    schema: FACT_INTENT_GRAPH_SCHEMA,
    snapshot,
    peek,
    addHint,
    addIntent,
    rankOpenIntents,
    claimNextIntent,
    completeIntent,
    closeIntent,
    reopenIntent,
    blockRequest,
    isRequestBlocked,
    addFact,
    recordWorkerStart,
    recordWorkerUpdate,
    recordWorkerFinish,
    stats
  };
}

export default createFactIntentGraph;
