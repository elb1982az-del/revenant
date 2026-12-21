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
    'not a url',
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
  assert.equal(numbered.length, 10, `expected 10 numbered steps, got ${numbered.length}`);

  for (const topic of [
    /recon — attack surface/i,
    /auth — get in/i,
    /exploitation — prove impact/i,
    /authz escalation — reach higher privilege/i,
    /proof of goal/i,
    /persistence — maintain access/i,
    /privilege escalation — host and os root/i,
    /lateral movement — pivoting/i,
    /exfiltration — bounded data extraction/i,
    /command & control — ligolo-ng/i
  ]) {
    assert.match(first, topic);
  }

  const expectedLines = [
    '1. Recon — attack surface: find the surface: map endpoints, APIs, and login entry points before any exploitation.',
    '2. Auth — get in: get in: bypass login, attack JWT/session weaknesses, and test default or weak credentials.',
    '3. Exploitation — prove impact: actually exploit what was found (SQLi, XSS, RCE, SSTI, command injection, file upload, path traversal) to prove real impact and get further access.',
    '4. Authz escalation — reach higher privilege: use exploit results to reach higher privilege through IDOR, admin endpoints, and role escalation.',
    '5. Proof of goal — verify the objective with evidence, then stop: demonstrate the objective with a verified Fact, record the goal proof, and then stop.',
    '6. Persistence — maintain access: maintain access through a webshell or backdoor, cron/startup/service persistence, account creation, SSH keys, or token/session persistence.',
    '7. Privilege escalation — host and OS root: escalate privilege on the host/OS with SUID/sudo checks, kernel and service misconfigurations, credential reuse, and token stealing.',
    '8. Lateral movement — pivoting: discover internal ports and routes, pivot via a ligolo-ng tunnel, and reuse credentials across hosts.',
    '9. Exfiltration — bounded data extraction: extract bounded data through verified access, confirm blind/out-of-band channels, and exfiltrate over the tunnel.',
    '10. Command & control — ligolo-ng: establish command and control with a ligolo-ng proxy/agent tunnel, a listener, and session control.'
  ];
  for (const line of expectedLines) {
    assert.ok(first.includes(line), `missing line: ${line}`);
  }
});

test('structured plan has ten stages with expected dependency graph and fresh copies', () => {
  const plan = getStructuredPlan();
  assert.equal(plan.length, 10);
  const byId = new Map(plan.map((step) => [step.id, step]));

  assert.deepEqual(
    plan.map((step) => step.id),
    ['recon', 'auth', 'exploit', 'authz', 'proof', 'persistence', 'privesc', 'lateral', 'exfil', 'c2']
  );
  assert.deepEqual(byId.get('recon').dependsOn, []);
  assert.deepEqual(byId.get('auth').dependsOn, ['recon']);
  assert.deepEqual(byId.get('exploit').dependsOn, ['auth']);
  assert.deepEqual(byId.get('authz').dependsOn, ['exploit']);
  assert.deepEqual(byId.get('proof').dependsOn, ['authz']);
  assert.deepEqual(byId.get('persistence').dependsOn, ['proof']);
  assert.deepEqual(byId.get('privesc').dependsOn, ['persistence']);
  assert.deepEqual(byId.get('lateral').dependsOn, ['privesc']);
  assert.deepEqual(byId.get('exfil').dependsOn, ['lateral']);
  assert.deepEqual(byId.get('c2').dependsOn, ['exfil']);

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
    ['recon'],
    ['auth'],
    ['exploit'],
    ['authz'],
    ['proof'],
    ['persistence'],
    ['privesc'],
    ['lateral'],
    ['exfil'],
    ['c2']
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
