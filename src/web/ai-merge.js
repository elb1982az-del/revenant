import { createHash } from 'node:crypto';

const VALID_SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

export function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

export function shortHash(value) {
  return createHash('sha256').update(String(value)).digest('hex').slice(0, 12);
}

export function normalizeStatus(value) {
  if (Number.isInteger(value)) {
    return value;
  }
  if (typeof value === 'string' && /^\d{3}$/.test(value.trim())) {
    return Number.parseInt(value.trim(), 10);
  }
  return 0;
}

export function evidenceText(value) {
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

export function normalizeSeverity(value, fallback = 'info') {
  if (typeof value !== 'string' || value.trim() === '') {
    return fallback;
  }
  const normalized = value.trim().toLowerCase();
  return VALID_SEVERITIES.includes(normalized) ? normalized : fallback;
}

export function resolveHttpUrl(value, baseUrl) {
  if (typeof value !== 'string' || value.trim() === '') {
    return '';
  }
  const candidate = value.trim();
  try {
    const parsed = baseUrl ? new URL(candidate, baseUrl) : new URL(candidate);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      if (parsed.username !== '' || parsed.password !== '') {
        return '';
      }
      return parsed.href;
    }
  } catch {
    return candidate;
  }
  return candidate;
}

/**
 * Normalize an AI-supplied finding into the observation shape used by the
 * web agents. Returns null for entries that are not objects or carry no
 * usable finding content.
 */
export function normalizeAiFinding(raw, options = {}) {
  const {
    index = 0,
    targetUrl = '',
    source = 'ai',
    forceSource = false,
    defaultCategory = 'ai',
    defaultKind = 'ai',
    defaultSeverity = 'info',
    defaultEndpointType,
    idPrefix = 'ai'
  } = options;
  if (!isPlainObject(raw)) {
    return null;
  }

  const rawTitle = typeof raw.title === 'string' ? raw.title.trim() : '';
  const rawId = typeof raw.id === 'string' ? raw.id.trim() : '';
  const rawUrl = typeof raw.url === 'string' ? raw.url.trim() : '';
  const description = typeof raw.description === 'string' ? raw.description : '';
  const evidence = evidenceText(raw.evidence);
  if (
    rawTitle === '' &&
    description === '' &&
    evidence === '' &&
    rawUrl === ''
  ) {
    // An identifier alone is not enough to form a finding.
    return null;
  }

  const url = resolveHttpUrl(rawUrl, targetUrl) || targetUrl;
  const title = rawTitle || rawId || `AI finding ${index + 1}`;
  const method =
    typeof raw.method === 'string' && raw.method.trim() !== ''
      ? raw.method.trim().toUpperCase()
      : 'GET';
  const id =
    rawId ||
    `${idPrefix}-${shortHash(
      `${title}|${url}|${method}|${description}|${evidence}|${index}`
    )}`;

  const finding = {
    id,
    category:
      typeof raw.category === 'string' && raw.category.trim() !== ''
        ? raw.category.trim()
        : defaultCategory,
    title,
    severity: normalizeSeverity(raw.severity, defaultSeverity),
    description,
    evidence,
    url,
    method,
    status: normalizeStatus(raw.status),
    synthetic: false,
    source:
      !forceSource && typeof raw.source === 'string' && raw.source.trim() !== ''
        ? raw.source.trim()
        : source
  };

  if (typeof raw.kind === 'string' && raw.kind.trim() !== '') {
    finding.kind = raw.kind.trim();
  } else if (typeof defaultKind === 'string' && defaultKind !== '') {
    finding.kind = defaultKind;
  }
  if (typeof raw.endpointType === 'string' && raw.endpointType.trim() !== '') {
    finding.endpointType = raw.endpointType.trim();
  } else if (
    typeof defaultEndpointType === 'string' &&
    defaultEndpointType !== ''
  ) {
    finding.endpointType = defaultEndpointType;
  }
  if (typeof raw.playbookId === 'string' && raw.playbookId.trim() !== '') {
    finding.playbookId = raw.playbookId.trim();
  }
  if (typeof raw.confidence === 'string' && raw.confidence.trim() !== '') {
    finding.confidence = raw.confidence.trim();
  }
  if (typeof raw.param === 'string' && raw.param !== '') {
    finding.param = raw.param;
  }
  if (typeof raw.signature === 'string' && raw.signature !== '') {
    finding.signature = raw.signature;
  }
  // Model-provided verification claims are never trusted. AI findings stay
  // unverified until code attaches raw request/response proof from real HTTP
  // exchanges through computeStrictVerification.
  finding.verified = null;
  finding.verification = null;
  return finding;
}

/**
 * Deduplicate AI additions against existing findings using URL combined with
 * matching id, kind, or title.
 */
export function isDuplicateFinding(existing, candidate) {
  if (!candidate) {
    return true;
  }
  const candidateTitle =
    typeof candidate.title === 'string' ? candidate.title.toLowerCase() : '';
  return existing.some((finding) => {
    if (!finding || typeof finding !== 'object') {
      return false;
    }
    if (candidate.id && finding.id === candidate.id) {
      return true;
    }
    if (candidate.url && finding.url && candidate.url !== finding.url) {
      return false;
    }
    const sameKind =
      typeof candidate.kind === 'string' &&
      candidate.kind !== '' &&
      finding.kind === candidate.kind;
    const findingTitle =
      typeof finding.title === 'string' ? finding.title.toLowerCase() : '';
    const sameTitle =
      candidateTitle !== '' && findingTitle !== '' && candidateTitle === findingTitle;
    return sameKind || sameTitle;
  });
}
