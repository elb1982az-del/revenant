function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const key of Object.keys(value)) {
      deepFreeze(value[key]);
    }
  }
  return value;
}

const CATALOG = [
  {
    id: 'rest.openapi.authz',
    title: 'REST/OpenAPI authorization & object-access review',
    description:
      'Review REST and OpenAPI endpoints for authorization boundaries, object-level access controls, and role separation.',
    appliesTo: ['rest', 'openapi']
  },
  {
    id: 'rest.input-validation',
    title: 'REST input validation & error-handling review',
    description:
      'Review REST request surfaces for input validation expectations, safe error handling, and consistent response behavior without sending exploit payloads.',
    appliesTo: ['rest']
  },
  {
    id: 'graphql.schema-authz',
    title: 'GraphQL schema & field authorization review',
    description:
      'Review GraphQL schema exposure and field-level authorization expectations without executing GraphQL queries against the target.',
    appliesTo: ['graphql']
  },
  {
    id: 'websocket.handshake-origin',
    title: 'WebSocket handshake, Origin & authentication review',
    description:
      'Review WebSocket handshake behavior, Origin validation expectations, and authentication requirements without sending WebSocket frames.',
    appliesTo: ['websocket']
  },
  {
    id: 'login.session',
    title: 'Login/session & cookie handling review',
    description:
      'Review login flows, session management, and cookie security flags without submitting credentials or attempting authentication.',
    appliesTo: ['login', 'session']
  },
  {
    id: 'transport.tls-headers',
    title: 'HTTPS transport & security-header review',
    description:
      'Review HTTPS transport configuration and browser-facing security headers for the target.',
    appliesTo: ['https', 'transport']
  }
];

export const PLAYBOOKS = deepFreeze(CATALOG);

const PLAYBOOK_BY_ID = new Map(PLAYBOOKS.map((playbook) => [playbook.id, playbook]));

export function getPlaybook(id) {
  if (typeof id !== 'string') {
    return undefined;
  }
  return PLAYBOOK_BY_ID.get(id);
}

function collectFindingTokens(finding) {
  const tokens = [];
  if (!finding || typeof finding !== 'object') {
    return tokens;
  }
  for (const key of ['endpointType', 'kind', 'category']) {
    if (typeof finding[key] === 'string') {
      tokens.push(finding[key].toLowerCase());
    }
  }
  if (Array.isArray(finding.tags)) {
    for (const tag of finding.tags) {
      if (typeof tag === 'string') {
        tokens.push(tag.toLowerCase());
      }
    }
  }
  return tokens;
}

function isHttpsTarget(target) {
  if (typeof target === 'string') {
    return target.trim().toLowerCase().startsWith('https://');
  }
  if (!target || typeof target !== 'object') {
    return false;
  }
  if (typeof target.protocol === 'string' && target.protocol.toLowerCase() === 'https:') {
    return true;
  }
  if (typeof target.url === 'string' && target.url.trim().toLowerCase().startsWith('https://')) {
    return true;
  }
  if (
    typeof target.origin === 'string' &&
    target.origin.trim().toLowerCase().startsWith('https://')
  ) {
    return true;
  }
  return false;
}

function summarizeObservations(findings) {
  const labels = [];
  const seen = new Set();
  for (const finding of findings) {
    if (!finding || typeof finding !== 'object') {
      continue;
    }
    const label =
      typeof finding.url === 'string' && finding.url !== ''
        ? finding.url
        : typeof finding.id === 'string' && finding.id !== ''
          ? finding.id
          : null;
    if (label && !seen.has(label)) {
      seen.add(label);
      labels.push(label);
    }
  }
  return labels.slice(0, 5);
}

/**
 * Deterministically select assessment playbooks from findings and the target.
 * The returned list always preserves catalog order and never includes IDs
 * outside the frozen catalog.
 */
export function selectPlaybooks(findings, target) {
  const list = Array.isArray(findings) ? findings : [];
  const reasons = new Map();

  const addReason = (id, reason) => {
    if (!reasons.has(id)) {
      reasons.set(id, reason);
    }
  };

  const restFindings = [];
  const graphqlFindings = [];
  const websocketFindings = [];
  const loginFindings = [];

  for (const finding of list) {
    const tokens = collectFindingTokens(finding);
    if (tokens.length === 0) {
      continue;
    }
    if (tokens.includes('rest') || tokens.includes('openapi')) {
      restFindings.push(finding);
    }
    if (tokens.includes('graphql')) {
      graphqlFindings.push(finding);
    }
    if (tokens.includes('websocket')) {
      websocketFindings.push(finding);
    }
    if (tokens.includes('login')) {
      loginFindings.push(finding);
    }
  }

  if (restFindings.length > 0) {
    const refs = summarizeObservations(restFindings);
    const suffix = refs.length > 0 ? ` (${refs.join(', ')})` : '';
    addReason(
      'rest.openapi.authz',
      `Observed REST/OpenAPI endpoint or specification findings require authorization and object-access review${suffix}.`
    );
    addReason(
      'rest.input-validation',
      `Observed REST/OpenAPI findings require input-validation and error-handling review${suffix}.`
    );
  }

  if (graphqlFindings.length > 0) {
    const refs = summarizeObservations(graphqlFindings);
    const suffix = refs.length > 0 ? ` (${refs.join(', ')})` : '';
    addReason(
      'graphql.schema-authz',
      `Observed GraphQL endpoint or GraphiQL findings require schema and field-authorization review${suffix}.`
    );
  }

  if (websocketFindings.length > 0) {
    const refs = summarizeObservations(websocketFindings);
    const suffix = refs.length > 0 ? ` (${refs.join(', ')})` : '';
    addReason(
      'websocket.handshake-origin',
      `Observed WebSocket handshake findings require Origin and authentication review${suffix}.`
    );
  }

  if (loginFindings.length > 0) {
    const refs = summarizeObservations(loginFindings);
    const suffix = refs.length > 0 ? ` (${refs.join(', ')})` : '';
    addReason(
      'login.session',
      `Observed login-page or authentication-challenge findings require login and session handling review${suffix}.`
    );
  }

  if (isHttpsTarget(target)) {
    const targetLabel =
      typeof target === 'string'
        ? target
        : typeof target?.url === 'string' && target.url
          ? target.url
          : typeof target?.origin === 'string' && target.origin
            ? target.origin
            : 'the target';
    addReason(
      'transport.tls-headers',
      `Target uses HTTPS (${targetLabel}); review transport security and security headers.`
    );
  }

  const selected = [];
  for (const playbook of PLAYBOOKS) {
    if (!reasons.has(playbook.id)) {
      continue;
    }
    selected.push({
      id: playbook.id,
      title: playbook.title,
      description: playbook.description,
      appliesTo: [...playbook.appliesTo],
      reason: reasons.get(playbook.id)
    });
  }

  return selected;
}
