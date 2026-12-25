import { isIP } from 'node:net';

export const VERSION = '4.2.0';

export const BANNER =
  'Revenant — Authorized Web Application Security Assessment Planner\n' +
  'Use only on systems you own or have explicit written permission to test.';

export const NO_REQUESTS_STATEMENT =
  'No requests have been sent. This is a preview only.';

export class TargetError extends Error {
  constructor(message) {
    super(message);
    this.name = 'TargetError';
  }
}

export class PlanError extends Error {
  constructor(message) {
    super(message);
    this.name = 'PlanError';
  }
}

/**
 * Validate a target. Accepted forms:
 *   - http:// and https:// URLs without embedded credentials (kind: 'url')
 *   - bare hostnames, IPv4/IPv6 (plain or bracketed) with optional :port, and
 *     IPv4/IPv6 CIDR ranges (kind: 'host')
 *
 * No network access or hostname resolution occurs. Targets beginning with a
 * leading "-" and targets containing whitespace, credentials, or shell
 * metacharacters are rejected so they are safe to pass to execFile-based tools.
 */
const HOSTNAME_LABEL = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;

function isHostname(value) {
  if (typeof value !== 'string' || value === '' || value.length > 253) {
    return false;
  }
  const trimmed = value.endsWith('.') ? value.slice(0, -1) : value;
  if (trimmed === '') {
    return false;
  }
  const labels = trimmed.split('.');
  return labels.every((label) => HOSTNAME_LABEL.test(label));
}

function parsePort(rawPort) {
  if (!/^\d{1,5}$/.test(rawPort)) {
    return null;
  }
  const port = Number.parseInt(rawPort, 10);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return null;
  }
  return port;
}

function parseCidr(raw) {
  const slash = raw.lastIndexOf('/');
  if (slash <= 0 || slash !== raw.indexOf('/')) {
    return null;
  }
  const address = raw.slice(0, slash);
  const prefixRaw = raw.slice(slash + 1);
  const family = isIP(address);
  if (family !== 4 && family !== 6) {
    return null;
  }
  if (!/^\d{1,3}$/.test(prefixRaw)) {
    return null;
  }
  const prefix = Number.parseInt(prefixRaw, 10);
  const maxPrefix = family === 4 ? 32 : 128;
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > maxPrefix) {
    return null;
  }
  return { address, cidr: `${address}/${prefix}` };
}

export function validateTarget(input) {
  if (typeof input !== 'string' || input.trim() === '') {
    throw new TargetError('A target URL or host is required.');
  }

  const raw = input.trim();

  if (raw.startsWith('-')) {
    throw new TargetError('Target must not start with "-".');
  }

  const looksLikeUrl = /^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(raw);
  if (looksLikeUrl) {
    // Preserve URL query/path syntax (including ? and &) while still rejecting
    // whitespace, control characters, and shell-dangerous characters.
    if (/[\s\x00-\x1f\x7f]/.test(raw)) {
      throw new TargetError('Target contains disallowed whitespace or shell characters.');
    }
    if (/[<>"'`\\|;$]/.test(raw)) {
      throw new TargetError('Target contains disallowed whitespace or shell characters.');
    }

    let parsed;
    try {
      parsed = new URL(raw);
    } catch {
      throw new TargetError(`Invalid target URL: ${raw}`);
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new TargetError('Only http:// and https:// URLs are allowed.');
    }

    if (parsed.username !== '' || parsed.password !== '') {
      throw new TargetError('Credentials in the target URL are not allowed.');
    }

    if (parsed.hostname === '') {
      throw new TargetError('The target URL must include a hostname.');
    }

    return {
      kind: 'url',
      url: parsed.href,
      origin: parsed.origin,
      protocol: parsed.protocol
    };
  }

  if (/[\s;|&$`<>\\'"()*?{}!]/.test(raw)) {
    throw new TargetError('Target contains disallowed whitespace or shell characters.');
  }

  if (raw.includes('@')) {
    throw new TargetError('Credentials in the target are not allowed.');
  }

  if (raw.includes('/')) {
    const parsedCidr = parseCidr(raw);
    if (!parsedCidr) {
      throw new TargetError(`Invalid target: ${raw}`);
    }
    return {
      kind: 'host',
      host: parsedCidr.address,
      port: null,
      cidr: parsedCidr.cidr,
      raw
    };
  }

  if (raw.startsWith('[') || raw.includes(']')) {
    const match = /^\[([^\]]+)\](?::(\d{1,5}))?$/.exec(raw);
    if (!match || isIP(match[1]) !== 6) {
      throw new TargetError(`Invalid IPv6 target: ${raw}`);
    }
    let port = null;
    if (match[2] !== undefined) {
      port = parsePort(match[2]);
      if (port === null) {
        throw new TargetError(`Invalid port in target: ${raw}`);
      }
    }
    return { kind: 'host', host: match[1], port, cidr: null, raw };
  }

  if (isIP(raw) === 6) {
    return { kind: 'host', host: raw, port: null, cidr: null, raw };
  }

  let host = raw;
  let port = null;
  if (raw.includes(':')) {
    const colon = raw.lastIndexOf(':');
    if (raw.indexOf(':') !== colon) {
      throw new TargetError(`Invalid IPv6 target: ${raw}`);
    }
    host = raw.slice(0, colon);
    const rawPort = raw.slice(colon + 1);
    port = parsePort(rawPort);
    if (port === null) {
      throw new TargetError(`Invalid port in target: ${raw}`);
    }
  }

  if (isIP(host) === 4 || isHostname(host)) {
    return { kind: 'host', host, port, cidr: null, raw };
  }

  throw new TargetError(`Invalid target: ${raw}`);
}

// Canonical ten-stage kill chain. The title and description pairs concatenate
// to the exact plain-English lines used by the plan preview. Each stage
// depends on the immediately preceding stage (linear chain, never skipped):
// recon -> auth -> exploit -> authz -> proof -> persistence -> privesc ->
// lateral -> exfil -> c2.
const STAGE_DEFINITIONS = [
  {
    id: 'recon',
    title: 'Recon — attack surface',
    description:
      'find the surface: map endpoints, APIs, and login entry points before any exploitation.',
    dependsOn: []
  },
  {
    id: 'auth',
    title: 'Auth — get in',
    description:
      'get in: bypass login, attack JWT/session weaknesses, and test default or weak credentials.',
    dependsOn: ['recon']
  },
  {
    id: 'exploit',
    title: 'Exploitation — prove impact',
    description:
      'actually exploit what was found (SQLi, XSS, RCE, SSTI, command injection, file upload, path traversal) to prove real impact and get further access.',
    dependsOn: ['auth']
  },
  {
    id: 'authz',
    title: 'Authz escalation — reach higher privilege',
    description:
      'use exploit results to reach higher privilege through IDOR, admin endpoints, and role escalation.',
    dependsOn: ['exploit']
  },
  {
    id: 'proof',
    title: 'Proof of goal — verify the objective with evidence, then stop',
    description:
      'demonstrate the objective with a verified Fact, record the goal proof, and then stop.',
    dependsOn: ['authz']
  },
  {
    id: 'persistence',
    title: 'Persistence — maintain access',
    description:
      'maintain access through a webshell or backdoor, cron/startup/service persistence, account creation, SSH keys, or token/session persistence.',
    dependsOn: ['proof']
  },
  {
    id: 'privesc',
    title: 'Privilege escalation — host and OS root',
    description:
      'escalate privilege on the host/OS with SUID/sudo checks, kernel and service misconfigurations, credential reuse, and token stealing.',
    dependsOn: ['persistence']
  },
  {
    id: 'lateral',
    title: 'Lateral movement — pivoting',
    description:
      'discover internal ports and routes, pivot via a ligolo-ng tunnel, and reuse credentials across hosts.',
    dependsOn: ['privesc']
  },
  {
    id: 'exfil',
    title: 'Exfiltration — bounded data extraction',
    description:
      'extract bounded data through verified access, confirm blind/out-of-band channels, and exfiltrate over the tunnel.',
    dependsOn: ['lateral']
  },
  {
    id: 'c2',
    title: 'Command & control — ligolo-ng',
    description:
      'establish command and control with a ligolo-ng proxy/agent tunnel, a listener, and session control.',
    dependsOn: ['exfil']
  }
];

/**
 * Return a fresh copy of the structured ten-stage kill-chain plan.
 */
export function getStructuredPlan() {
  return STAGE_DEFINITIONS.map((step) => ({
    id: step.id,
    title: step.title,
    description: step.description,
    dependsOn: [...step.dependsOn]
  }));
}

export const getPlanSteps = getStructuredPlan;
export const generateStructuredPlan = getStructuredPlan;
export const createStructuredPlan = getStructuredPlan;
export const getPlan = getStructuredPlan;
export const createPlan = getStructuredPlan;
export const structuredPlan = getStructuredPlan;

/**
 * Validate a structured plan DAG.
 * Rejects non-arrays, missing/duplicate ids, unknown dependencies, and cycles.
 */
export function validatePlan(plan) {
  if (!Array.isArray(plan)) {
    throw new PlanError('Plan must be an array of steps.');
  }
  if (plan.length === 0) {
    throw new PlanError('Plan must contain at least one step.');
  }

  const ids = new Set();
  const normalized = [];

  for (const step of plan) {
    if (!step || typeof step !== 'object') {
      throw new PlanError('Each plan step must be an object.');
    }
    if (typeof step.id !== 'string' || step.id.trim() === '') {
      throw new PlanError('Each plan step must have a non-empty string id.');
    }
    if (ids.has(step.id)) {
      throw new PlanError(`Duplicate plan step id: ${step.id}`);
    }
    ids.add(step.id);

    if (step.dependsOn !== undefined && !Array.isArray(step.dependsOn)) {
      throw new PlanError(`Step "${step.id}" dependsOn must be an array.`);
    }
    const deps = step.dependsOn ?? [];
    for (const dep of deps) {
      if (typeof dep !== 'string' || dep.trim() === '') {
        throw new PlanError(`Step "${step.id}" has an invalid dependency id.`);
      }
    }
    normalized.push({ id: step.id, dependsOn: [...deps] });
  }

  for (const step of normalized) {
    for (const dep of step.dependsOn) {
      if (!ids.has(dep)) {
        throw new PlanError(`Step "${step.id}" depends on unknown step: ${dep}`);
      }
    }
  }

  // Kahn's algorithm to detect cycles.
  const indegree = new Map();
  const dependents = new Map();
  for (const id of ids) {
    indegree.set(id, 0);
    dependents.set(id, []);
  }
  for (const step of normalized) {
    for (const dep of new Set(step.dependsOn)) {
      indegree.set(step.id, indegree.get(step.id) + 1);
      dependents.get(dep).push(step.id);
    }
  }

  const queue = [...ids].filter((id) => indegree.get(id) === 0);
  let visited = 0;
  while (queue.length > 0) {
    const id = queue.shift();
    visited += 1;
    for (const child of dependents.get(id)) {
      const next = indegree.get(child) - 1;
      indegree.set(child, next);
      if (next === 0) {
        queue.push(child);
      }
    }
  }

  if (visited !== ids.size) {
    throw new PlanError('Plan contains a dependency cycle.');
  }

  return plan;
}

export const validateDAG = validatePlan;

/**
 * Group plan step ids into topological readiness waves.
 * The dispatcher itself computes readiness from dependencies at runtime;
 * this helper is useful for validation and documentation.
 */
export function buildWaves(plan) {
  validatePlan(plan);

  const orderIndex = new Map(plan.map((step, index) => [step.id, index]));
  const byId = new Map(plan.map((step) => [step.id, step]));
  const remaining = new Set(plan.map((step) => step.id));
  const waves = [];
  let previousWave = [];

  while (remaining.size > 0) {
    let ready;

    if (waves.length === 0) {
      ready = plan
        .filter((step) => (step.dependsOn ?? []).length === 0)
        .map((step) => step.id);
    } else {
      const previousOrder = new Map(previousWave.map((id, index) => [id, index]));
      const candidates = [...remaining]
        .map((id) => byId.get(id))
        .filter((step) => (step.dependsOn ?? []).every((dep) => !remaining.has(dep)));

      candidates.sort((a, b) => {
        const parentRank = (step) => {
          const deps = step.dependsOn ?? [];
          if (deps.length === 0) {
            return Number.POSITIVE_INFINITY;
          }
          return Math.min(
            ...deps.map((dep) =>
              previousOrder.has(dep) ? previousOrder.get(dep) : Number.POSITIVE_INFINITY
            )
          );
        };
        const rankA = parentRank(a);
        const rankB = parentRank(b);
        if (rankA !== rankB) {
          return rankA - rankB;
        }
        return orderIndex.get(a.id) - orderIndex.get(b.id);
      });

      ready = candidates.map((step) => step.id);
    }

    if (ready.length === 0) {
      throw new PlanError('Plan contains a dependency cycle.');
    }

    waves.push(ready);
    for (const id of ready) {
      remaining.delete(id);
    }
    previousWave = ready;
  }

  return waves;
}

/**
 * Deterministically render a plain-English assessment plan preview.
 * This is a pure function: it performs no I/O and no network activity.
 */
export function generatePlan(target, options = {}) {
  const isHost = target?.kind === 'host' || (target?.url === undefined && typeof target?.host === 'string');
  const lines = [
    'Assessment plan preview',
    '------------------------'
  ];
  const scope = options?.scope && typeof options.scope === 'object' ? options.scope : null;
  if (scope) {
    lines.push(`Engagement: ${scope.engagement ?? '-'}`);
    lines.push(`Authorized by: ${scope.authorizedBy ?? '-'}`);
    lines.push(`Authorization: ${scope.authorizationNote ?? '-'}`);
    const scopeTargets = Array.isArray(scope.targets) ? scope.targets : [];
    lines.push(`Scope targets: ${scopeTargets.join(', ')}`);
  }

  if (isHost) {
    const hostLabel = target.host ?? target.raw ?? 'unknown';
    lines.push(`Target: ${hostLabel} (network)`);
    if (target.cidr) {
      lines.push(`CIDR: ${target.cidr}`);
    }
    if (target.port !== null && target.port !== undefined) {
      lines.push(`Port: ${target.port}`);
    }
  } else {
    lines.push(`Target: ${target.url}`);
    lines.push(`Origin: ${target.origin}`);
  }

  lines.push('');
  lines.push(NO_REQUESTS_STATEMENT);
  lines.push('');
  lines.push('Steps:');

  const steps = STAGE_DEFINITIONS.map(
    (step) => `${step.title}: ${step.description}`
  );
  steps.forEach((step, index) => {
    lines.push(`${index + 1}. ${step}`);
  });

  const label = isHost ? (target.host ?? target.raw ?? 'target') : target.origin;
  lines.push('');
  lines.push('------------------------');
  lines.push(
    `Plan preview complete for ${label}. This milestone performs no scanning, crawling, fingerprinting, or request sending.`
  );

  return lines.join('\n');
}
