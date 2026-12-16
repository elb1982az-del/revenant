import test from 'node:test';
import assert from 'node:assert/strict';
import {
  NO_REQUESTS_STATEMENT,
  PlanError,
  TargetError,
  validateTarget,
  generatePlan,
  getStructuredPlan,
  validatePlan,
  buildWaves
} from '../src/plan.js';

test('validateTarget accepts http and https URLs', () => {
  const secure = validateTarget('https://example.test');
  assert.equal(secure.origin, 'https://example.test');
  assert.equal(secure.protocol, 'https:');

  const plain = validateTarget('http://example.test/path');
  assert.equal(plain.origin, 'http://example.test');
  assert.equal(plain.url, 'http://example.test/path');
});

test('validateTarget rejects missing, invalid, non-http(s), and credentialed URLs', () => {
  for (const input of [
    '',
    '   ',
    'not-a-url',
    'ftp://example.test',
    'javascript:alert(1)',
    'https://user:pass@example.test',
    'https://user@example.test',
    'http://'
  ]) {
    assert.throws(() => validateTarget(input), TargetError, `expected rejection: ${JSON.stringify(input)}`);
  }
});

test('generatePlan is deterministic and includes target and required coverage', () => {
  const target = validateTarget('https://example.test');
  const first = generatePlan(target);
  const second = generatePlan(target);

  assert.equal(first, second);
  assert.match(first, /https:\/\/example\.test/);
  assert.ok(first.includes(NO_REQUESTS_STATEMENT));
  assert.match(first, /no requests/i);

  const numbered = first.match(/^\d+\. /gm) ?? [];
  assert.ok(numbered.length >= 7, `expected at least 7 numbered steps, got ${numbered.length}`);

  for (const topic of [
    /scope and authorization/i,
    /baseline and technology/i,
    /route and asset inventory/i,
    /transport and browser security/i,
    /authentication and session/i,
    /authorization boundary/i,
    /input handling/i,
    /findings and reporting/i
  ]) {
    assert.match(first, topic);
  }

  const expectedLines = [
    '1. Scope and authorization confirmation: verify written authorization, define the in-scope hosts and paths, and confirm testing windows and exclusions before any future action.',
    '2. Baseline and technology review: document the observed application entry points and compare stated technologies against the agreed scope.',
    '3. Route and asset inventory: map in-scope pages, routes, and referenced assets into a review checklist.',
    '4. Transport and browser security review: examine HTTPS usage, security headers, cookie flags, and browser-facing protections.',
    '5. Authentication and session review: review login flows, session management, logout behavior, and credential handling requirements.',
    '6. Authorization boundary review: plan checks for role and permission separation and for access to objects outside the intended context.',
    '7. Input handling review: plan checks for validation, encoding, and safe handling of untrusted input across request and response surfaces.',
    '8. Findings and reporting: consolidate observations, assign severity, document evidence, and prepare remediation guidance.'
  ];
  for (const line of expectedLines) {
    assert.ok(first.includes(line), `missing line: ${line}`);
  }
});

test('structured plan has eight stages with expected dependency graph and fresh copies', () => {
  const plan = getStructuredPlan();
  assert.equal(plan.length, 8);
  const byId = new Map(plan.map((step) => [step.id, step]));

  assert.deepEqual(byId.get('scope').dependsOn, []);
  assert.deepEqual(byId.get('baseline').dependsOn, ['scope']);
  assert.deepEqual(byId.get('routes').dependsOn, ['baseline']);
  assert.deepEqual(byId.get('transport').dependsOn, ['baseline']);
  assert.deepEqual(byId.get('auth').dependsOn, ['baseline']);
  assert.deepEqual(byId.get('authz').dependsOn, ['auth']);
  assert.deepEqual(byId.get('input').dependsOn, ['routes']);
  assert.deepEqual(
    [...byId.get('report').dependsOn].sort(),
    ['auth', 'authz', 'baseline', 'input', 'routes', 'scope', 'transport']
  );

  for (const step of plan) {
    assert.equal(typeof step.id, 'string');
    assert.equal(typeof step.title, 'string');
    assert.equal(typeof step.description, 'string');
    assert.ok(Array.isArray(step.dependsOn));
  }

  plan[0].dependsOn.push('mutated');
  plan[0].title = 'changed';
  const fresh = getStructuredPlan();
  assert.deepEqual(fresh[0].dependsOn, []);
  assert.notEqual(fresh[0].title, 'changed');
});

test('buildWaves returns the required independent waves', () => {
  const waves = buildWaves(getStructuredPlan());
  assert.deepEqual(waves, [
    ['scope'],
    ['baseline'],
    ['routes', 'transport', 'auth'],
    ['input', 'authz'],
    ['report']
  ]);
});

test('validatePlan rejects missing/duplicate ids, unknown dependencies, and cycles', () => {
  validatePlan(getStructuredPlan());

  assert.throws(() => validatePlan('not-an-array'), PlanError);
  assert.throws(() => validatePlan([]), PlanError);
  assert.throws(() => validatePlan([{ title: 'no id', dependsOn: [] }]), PlanError);
  assert.throws(
    () =>
      validatePlan([
        { id: 'a', dependsOn: [] },
        { id: 'a', dependsOn: [] }
      ]),
    PlanError
  );
  assert.throws(
    () => validatePlan([{ id: 'a', dependsOn: ['missing'] }]),
    PlanError
  );
  assert.throws(
    () =>
      validatePlan([
        { id: 'a', dependsOn: ['b'] },
        { id: 'b', dependsOn: ['a'] }
      ]),
    PlanError
  );
  assert.throws(
    () => buildWaves([{ id: 'a', dependsOn: ['a'] }]),
    PlanError
  );
});
