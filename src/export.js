/**
 * Evidence exports: SARIF 2.1.0 + structured JSON evidence report.
 *
 * Both exporters redact secrets and only mark findings verified when they are
 * strictly verified by two matching raw requests/tool runs. A bare
 * `verified: true` label never counts.
 */
import { createHash } from 'node:crypto';
import {
  findingStrictlyVerified,
  redactText
} from './web/strict-evidence.js';
import { validateReportState } from './report.js';

export const EVIDENCE_SCHEMA = 'revenant.evidence.v1';
export const SARIF_SCHEMA =
  'https://json.schemastore.org/sarif-2.1.0.json';

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function normalizeSeverity(value) {
  const raw = typeof value === 'string' ? value.trim().toLowerCase() : '';
  return SEVERITIES.includes(raw) ? raw : 'info';
}

function sarifLevelForSeverity(severity) {
  const s = normalizeSeverity(severity);
  if (s === 'critical' || s === 'high') return 'error';
  if (s === 'medium') return 'warning';
  return 'note';
}

function slug(value) {
  return String(value ?? '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'finding';
}

function hashShort(value) {
  return createHash('sha256').update(JSON.stringify(value ?? null)).digest('hex').slice(0, 12);
}

function exchangeHash(exchange) {
  if (!isPlainObject(exchange)) return '';
  return hashShort({
    request: exchange.request,
    status: exchange.response?.status ?? null,
    headers: exchange.response?.headers ?? {},
    body: exchange.response?.body ?? ''
  });
}

function proofHashes(finding) {
  const raw = isPlainObject(finding?.verification?.raw)
    ? finding.verification.raw
    : {};
  const first = raw.first ?? (raw.request ? { request: raw.request, response: raw.response } : null);
  const second = raw.second ?? (raw.second_request ? { request: raw.second_request, response: raw.second_response } : null);
  return {
    firstHash: hashShort(first ?? null),
    secondHash: hashShort(second ?? null),
    firstShort: exchangeHash(first),
    secondShort: exchangeHash(second)
  };
}

function targetFromState(state) {
  if (typeof state.target === 'string') return state.target;
  if (isPlainObject(state.target)) {
    return state.target.url || state.target.origin || state.target.host || 'unknown';
  }
  return 'unknown';
}

function scopeFromState(state) {
  if (isPlainObject(state.scope)) {
    return {
      engagement: state.scope.engagement ?? '',
      authorizedBy: state.scope.authorizedBy ?? '',
      authorizationNote: state.scope.authorizationNote ?? '',
      targets: Array.isArray(state.scope.targets) ? [...state.scope.targets] : []
    };
  }
  return null;
}

function authorizationLine(state) {
  const scope = scopeFromState(state);
  if (scope && scope.authorizationNote) return scope.authorizationNote;
  return 'Authorized testing only - use exclusively on systems you own or have written permission to test.';
}

function sanitizeFinding(finding) {
  const severity = normalizeSeverity(finding.severity);
  const raw = finding.verification?.raw ?? {};
  return {
    id: typeof finding.id === 'string' ? finding.id : '',
    title: redactText(finding.title ?? finding.id ?? 'Finding'),
    severity,
    description: redactText(finding.description ?? ''),
    evidence: redactText(
      typeof finding.evidence === 'string'
        ? finding.evidence
        : finding.evidence !== undefined
          ? JSON.stringify(finding.evidence)
          : ''
    ),
    method: String(finding.method ?? finding.request?.method ?? 'GET').toUpperCase(),
    url: redactText(finding.url ?? finding.endpoint ?? finding.request?.url ?? ''),
    status: Number.isInteger(finding.status)
      ? finding.status
      : Number.isInteger(finding.responseStatus)
        ? finding.responseStatus
        : null,
    verified: findingStrictlyVerified(finding),
    firstHash: hashShort(raw.first ?? null),
    secondHash: hashShort(raw.second ?? null)
  };
}

function redactDeep(value) {
  if (typeof value === 'string') return redactText(value);
  if (Array.isArray(value)) return value.map(redactDeep);
  if (isPlainObject(value)) {
    const out = {};
    for (const [key, entry] of Object.entries(value)) {
      if (/^(authorization|proxy-authorization|cookie|set-cookie)$/i.test(key) || /password|secret|api_?key|token|session/i.test(key)) {
        out[key] = '[REDACTED]';
      } else {
        out[key] = redactDeep(entry);
      }
    }
    return out;
  }
  return value;
}

export function toSarif(state, options = {}) {
  validateReportState(state);
  const generatedAt = options.generatedAt || new Date().toISOString();
  const findings = Array.isArray(state.findings) ? state.findings.filter(isPlainObject) : [];
  const scope = scopeFromState(state);

  const rulesById = new Map();
  const results = [];

  for (const finding of findings) {
    const safe = sanitizeFinding(finding);
    const ruleId = `REVENANT-${slug(safe.id || safe.title)}`;
    if (!rulesById.has(ruleId)) {
      rulesById.set(ruleId, {
        id: ruleId,
        name: safe.title,
        shortDescription: { text: safe.title },
        fullDescription: { text: safe.description || safe.title },
        defaultConfiguration: { level: sarifLevelForSeverity(safe.severity) },
        properties: { tags: ['security', 'web', safe.severity] }
      });
    }
    const uri = safe.url || targetFromState(state);
    results.push({
      ruleId,
      level: sarifLevelForSeverity(safe.severity),
      message: {
        text: `${safe.title}${safe.description ? `: ${safe.description}` : ''}`
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri }
          }
        }
      ],
      properties: {
        verified: safe.verified === true,
        severity: safe.severity,
        proof: {
          firstHash: safe.firstHash,
          secondHash: safe.secondHash,
          matched: safe.verified === true
        }
      }
    });
  }

  return {
    version: '2.1.0',
    $schema: SARIF_SCHEMA,
    runs: [
      {
        tool: {
          driver: {
            name: 'Revenant',
            version: options.version || undefined,
            informationUri: 'https://github.com/revenant',
            rules: [...rulesById.values()]
          }
        },
        properties: {
          scope,
          authorizationNote: authorizationLine(state),
          generatedAt,
          strictTwoRunProof: true
        },
        results
      }
    ]
  };
}

export function toEvidenceJson(state, options = {}) {
  validateReportState(state);
  const generatedAt = options.generatedAt || new Date().toISOString();
  const scope = scopeFromState(state);
  const findings = Array.isArray(state.findings) ? state.findings.filter(isPlainObject) : [];
  const graphFacts = Array.isArray(state.graph?.facts)
    ? state.graph.facts.filter(isPlainObject)
    : [];
  const verifications = Array.isArray(state.verifications)
    ? state.verifications.filter(isPlainObject)
    : [];

  const safeFindings = findings.map(sanitizeFinding);
  const verifiedFacts = safeFindings.filter((finding) => finding.verified);
  const strictFacts = graphFacts
    .filter((fact) => findingStrictlyVerified(fact))
    .map((fact) => {
      const hashes = proofHashes(fact);
      const verification = isPlainObject(fact.verification) ? fact.verification : {};
      return {
        id: fact.id,
        title: redactText(fact.title ?? fact.id ?? 'Verified fact'),
        severity: normalizeSeverity(fact.severity),
        description: redactText(fact.description ?? ''),
        evidence: redactText(fact.evidence ?? ''),
        method: String(fact.method ?? fact.request?.method ?? 'GET').toUpperCase(),
        url: redactText(fact.url ?? fact.endpoint ?? ''),
        verification: redactDeep(verification),
        proof: {
          firstHash: hashes.firstHash,
          secondHash: hashes.secondHash,
          matched: true,
          checkedAt: verification.checkedAt ?? null
        },
        timestamps: {
          first: fact.firstSeenAt ?? verification.checkedAt ?? null,
          second: fact.verifiedAt ?? verification.checkedAt ?? null
        }
      };
    });

  const safeVerifications = verifications.map((record) => {
    const derived = {
      verified: record.verified === true,
      verification: record
    };
    const hashes = proofHashes(derived);
    return redactDeep({
      id: record.id,
      findingId: record.findingId,
      attempts: record.attempts ?? 2,
      reproduced: record.reproduced === true,
      verified: findingStrictlyVerified(derived),
      checkedAt: record.checkedAt ?? null,
      proof: record.proof ?? null,
      reason: record.reason ?? null,
      firstHash: hashes.firstHash,
      secondHash: hashes.secondHash,
      evidence: Array.isArray(record.evidence) ? record.evidence : []
    });
  });

  return redactDeep({
    schema: EVIDENCE_SCHEMA,
    engagement: scope?.engagement ?? '',
    scope,
    authorizationNote: authorizationLine(state),
    authorizationLine: authorizationLine(state),
    target: targetFromState(state),
    generatedAt,
    summary: {
      findings: findings.length,
      verified: verifiedFacts.length,
      reproduced: safeVerifications.filter((record) => record.reproduced).length
    },
    facts: strictFacts,
    verifications: safeVerifications
  });
}
