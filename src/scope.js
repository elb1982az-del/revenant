/**
 * Engagement scope framing.
 *
 * A scope file is opt-in (`--scope <file>`). When supplied it is validated
 * BEFORE any approval prompt, network request, LLM call, or tool execution.
 * This module is pure: it performs no I/O beyond reading the supplied file.
 *
 * Schema (JSON object):
 *   {
 *     "engagement": "Local lab demo",
 *     "authorizedBy": "Lab owner",
 *     "authorizationNote": "Authorized lab testing only - local loopback demo target.",
 *     "targets": ["http://127.0.0.1:PORT", "127.0.0.1", "example.test"]
 *   }
 *
 * `targets` entries may be:
 *   - a full http:// or https:// URL origin (matched against target origin)
 *   - a bare hostname or IP (matched against the target hostname)
 *   - a hostname with :port or an IPv4/IPv6 CIDR range
 */
import { readFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import { validateTarget } from './plan.js';

export const SCOPE_SCHEMA = 'revenant.scope.v1';

export class ScopeError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ScopeError';
  }
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function parseCidrEntry(raw) {
  const slash = raw.lastIndexOf('/');
  if (slash <= 0 || slash !== raw.indexOf('/')) return null;
  const address = raw.slice(0, slash);
  const prefixRaw = raw.slice(slash + 1);
  const family = isIP(address);
  if (family !== 4 && family !== 6) return null;
  if (!/^\d{1,3}$/.test(prefixRaw)) return null;
  const prefix = Number.parseInt(prefixRaw, 10);
  const max = family === 4 ? 32 : 128;
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > max) return null;
  return { family, address, prefix };
}

function ipv4ToInt(address) {
  return address
    .split('.')
    .reduce((acc, part) => (acc << 8) + Number.parseInt(part, 10), 0) >>> 0;
}

function ipv6ToBigInt(address) {
  const [head, tail = ''] = address.split('::');
  const headParts = head === '' ? [] : head.split(':');
  const tailParts = tail === '' ? [] : tail.split(':');
  const missing = 8 - headParts.length - tailParts.length;
  const parts = [...headParts, ...Array(Math.max(0, missing)).fill('0'), ...tailParts];
  return parts.reduce((acc, part) => {
    const value = Number.parseInt(part === '' ? '0' : part, 16);
    return (acc << 16n) + BigInt(Number.isFinite(value) ? value : 0);
  }, 0n);
}

function cidrContains(cidr, host) {
  const family = isIP(host);
  if (family === 0 || family !== cidr.family) return false;
  if (family === 4) {
    const bits = 32;
    const mask = cidr.prefix === 0 ? 0 : (~0 << (bits - cidr.prefix)) >>> 0;
    return (ipv4ToInt(host) & mask) === (ipv4ToInt(cidr.address) & mask);
  }
  const bits = 128;
  const hostVal = ipv6ToBigInt(host);
  const netVal = ipv6ToBigInt(cidr.address);
  const shift = BigInt(bits - cidr.prefix);
  return (hostVal >> shift) === (netVal >> shift);
}

function normalizeHost(host) {
  return String(host ?? '')
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '');
}

function targetDescription(target) {
  if (typeof target === 'string') return target;
  if (target && typeof target === 'object') {
    return target.url || target.raw || target.host || 'unknown';
  }
  return 'unknown';
}

/**
 * Parse and validate a scope object. Throws ScopeError on malformed input.
 */
export function normalizeScope(input) {
  if (!isPlainObject(input)) {
    throw new ScopeError('scope file must contain a JSON object.');
  }
  const engagement =
    typeof input.engagement === 'string' ? input.engagement.trim() : '';
  const authorizedBy =
    typeof input.authorizedBy === 'string' ? input.authorizedBy.trim() : '';
  const authorizationNote =
    typeof input.authorizationNote === 'string'
      ? input.authorizationNote.trim()
      : '';
  if (engagement === '') {
    throw new ScopeError('scope file is missing a non-empty "engagement" string.');
  }
  if (authorizedBy === '') {
    throw new ScopeError('scope file is missing a non-empty "authorizedBy" string.');
  }
  if (authorizationNote === '') {
    throw new ScopeError(
      'scope file is missing a non-empty "authorizationNote" string.'
    );
  }
  if (!Array.isArray(input.targets) || input.targets.length === 0) {
    throw new ScopeError(
      'scope file must include a non-empty "targets" array.'
    );
  }
  const targets = [];
  for (const entry of input.targets) {
    if (typeof entry !== 'string' || entry.trim() === '') {
      throw new ScopeError('scope "targets" entries must be non-empty strings.');
    }
    targets.push(entry.trim());
  }
  return {
    schema: SCOPE_SCHEMA,
    engagement,
    authorizedBy,
    authorizationNote,
    targets
  };
}

/**
 * Load and validate a scope file from disk. Reads the file only; performs no
 * network, approval, or tool activity.
 */
export async function loadScopeFile(scopePath) {
  let raw;
  try {
    raw = await readFile(scopePath, 'utf8');
  } catch (error) {
    const code = error && typeof error === 'object' ? error.code : undefined;
    if (code === 'ENOENT') {
      throw new ScopeError(`scope file not found: ${scopePath}`);
    }
    throw new ScopeError(
      `could not read scope file ${scopePath}: ${
        error instanceof Error ? error.message : String(error)
      }`
    );
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    throw new ScopeError(
      `invalid JSON in scope file ${scopePath}: ${
        error instanceof Error ? error.message : String(error)
      }`
    );
  }
  return normalizeScope(parsed);
}

function entryMatchesTarget(entry, target) {
  const raw = String(entry).trim();
  if (raw === '') return false;

  const targetHost = normalizeHost(
    target.kind === 'host' ? target.host : new URL(target.url).hostname
  );
  const targetPort =
    target.kind === 'host'
      ? target.port ?? null
      : (() => {
          const parsed = new URL(target.url);
          if (parsed.port !== '') return Number.parseInt(parsed.port, 10);
          return parsed.protocol === 'https:' ? 443 : 80;
        })();

  // CIDR entries apply to host targets and URL hostnames that are IPs.
  const cidr = parseCidrEntry(raw);
  if (cidr) {
    return cidrContains(cidr, targetHost);
  }

  if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(raw)) {
    let entryTarget;
    try {
      entryTarget = validateTarget(raw);
    } catch {
      return false;
    }
    if (entryTarget.kind !== 'url' || target.kind !== 'url') {
      return false;
    }
    const targetUrl = new URL(target.url);
    const entryUrl = new URL(entryTarget.url);
    if (normalizeHost(entryUrl.hostname) !== normalizeHost(targetUrl.hostname)) {
      return false;
    }
    const entryPort =
      entryUrl.port !== ''
        ? Number.parseInt(entryUrl.port, 10)
        : entryUrl.protocol === 'https:'
          ? 443
          : 80;
    const actualPort =
      targetPort ??
      (targetUrl.port !== ''
        ? Number.parseInt(targetUrl.port, 10)
        : targetUrl.protocol === 'https:'
          ? 443
          : 80);
    return entryPort === actualPort && entryUrl.protocol === targetUrl.protocol;
  }

  // Bare host or host:port entry.
  let entryHost = raw;
  let entryPort = null;
  if (raw.startsWith('[')) {
    const match = /^\[([^\]]+)\](?::(\d{1,5}))?$/.exec(raw);
    if (!match) return false;
    entryHost = match[1];
    if (match[2] !== undefined) entryPort = Number.parseInt(match[2], 10);
  } else if (isIP(raw) === 6) {
    entryHost = raw;
  } else if (raw.includes(':')) {
    const colon = raw.lastIndexOf(':');
    const maybePort = raw.slice(colon + 1);
    if (!/^\d{1,5}$/.test(maybePort)) return false;
    entryHost = raw.slice(0, colon);
    entryPort = Number.parseInt(maybePort, 10);
  }

  if (normalizeHost(entryHost) !== targetHost) {
    return false;
  }
  if (entryPort !== null && targetPort !== null && entryPort !== targetPort) {
    return false;
  }
  return true;
}

/**
 * Return true when the validated target is covered by at least one scope
 * entry. Throws ScopeError when the target is outside the scope.
 */
export function assertTargetInScope(scope, target) {
  const normalized = normalizeScope(scope);
  const matched = normalized.targets.some((entry) =>
    entryMatchesTarget(entry, target)
  );
  if (!matched) {
    throw new ScopeError(
      `target ${targetDescription(target)} is outside the engagement scope file targets (${normalized.targets.join(', ')}).`
    );
  }
  return true;
}

export function formatScopeSummary(scope) {
  if (!scope || typeof scope !== 'object') return '';
  const targets = Array.isArray(scope.targets) ? scope.targets : [];
  return [
    `Engagement : ${scope.engagement ?? ''}`,
    `Authorized : ${scope.authorizedBy ?? ''}`,
    `Targets    : ${targets.join(', ')}`,
    `Authorization: ${scope.authorizationNote ?? ''}`
  ].join('\n');
}
