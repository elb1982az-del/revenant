export const VERSION = '1.0.3';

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
 * Validate a target using the WHATWG URL parser.
 * Only http: and https: URLs without embedded credentials are accepted.
 * No network access or hostname resolution occurs.
 */
export function validateTarget(input) {
  if (typeof input !== 'string' || input.trim() === '') {
    throw new TargetError('A target URL is required.');
  }

  let parsed;
  try {
    parsed = new URL(input.trim());
  } catch {
    throw new TargetError(`Invalid target URL: ${input.trim()}`);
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
    url: parsed.href,
    origin: parsed.origin,
    protocol: parsed.protocol
  };
}

// Canonical stage definitions. The title and description pairs concatenate to
// the exact plain-English lines used by the Milestone 0 plan preview.
const STAGE_DEFINITIONS = [
  {
    id: 'scope',
    title: 'Scope and authorization confirmation',
    description:
      'verify written authorization, define the in-scope hosts and paths, and confirm testing windows and exclusions before any future action.',
    dependsOn: []
  },
  {
    id: 'baseline',
    title: 'Baseline and technology review',
    description:
      'document the observed application entry points and compare stated technologies against the agreed scope.',
    dependsOn: ['scope']
  },
  {
    id: 'routes',
    title: 'Route and asset inventory',
    description:
      'map in-scope pages, routes, and referenced assets into a review checklist.',
    dependsOn: ['baseline']
  },
  {
    id: 'transport',
    title: 'Transport and browser security review',
    description:
      'examine HTTPS usage, security headers, cookie flags, and browser-facing protections.',
    dependsOn: ['baseline']
  },
  {
    id: 'auth',
    title: 'Authentication and session review',
    description:
      'review login flows, session management, logout behavior, and credential handling requirements.',
    dependsOn: ['baseline']
  },
  {
    id: 'authz',
    title: 'Authorization boundary review',
    description:
      'plan checks for role and permission separation and for access to objects outside the intended context.',
    dependsOn: ['auth']
  },
  {
    id: 'input',
    title: 'Input handling review',
    description:
      'plan checks for validation, encoding, and safe handling of untrusted input across request and response surfaces.',
    dependsOn: ['routes']
  },
  {
    id: 'report',
    title: 'Findings and reporting',
    description:
      'consolidate observations, assign severity, document evidence, and prepare remediation guidance.',
    dependsOn: ['scope', 'baseline', 'routes', 'transport', 'auth', 'authz', 'input']
  }
];

/**
 * Return a fresh copy of the structured eight-stage plan.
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
export function generatePlan(target) {
  const { url, origin } = target;

  const steps = STAGE_DEFINITIONS.map(
    (step) => `${step.title}: ${step.description}`
  );

  const lines = [
    'Assessment plan preview',
    '------------------------',
    `Target: ${url}`,
    `Origin: ${origin}`,
    '',
    NO_REQUESTS_STATEMENT,
    '',
    'Steps:'
  ];

  steps.forEach((step, index) => {
    lines.push(`${index + 1}. ${step}`);
  });

  lines.push('');
  lines.push('------------------------');
  lines.push(
    `Plan preview complete for ${origin}. This milestone performs no scanning, crawling, fingerprinting, or request sending.`
  );

  return lines.join('\n');
}
