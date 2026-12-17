import test from 'node:test';
import assert from 'node:assert/strict';

import {
  computeStrictVerification,
  findingStrictlyVerified,
  proofInResponse
} from '../src/web/strict-evidence.js';
import { generateReportHtml } from '../src/report.js';
import { computeFindingsSummary } from '../src/menu.js';

function exchange(method, url, status, body, headers = { 'content-type': 'text/html' }) {
  return {
    request: { method, url, headers: {} },
    response: { status, headers, body }
  };
}

test('strict verification requires the proof in both raw responses', () => {
  const first = exchange('GET', 'https://example.test/search?q=%27', 500, 'SQLITE_ERROR: syntax error');
  const second = exchange('GET', 'https://example.test/search?q=%27', 500, 'SQLITE_ERROR: syntax error');
  const proof = { type: 'body-includes', snippet: 'SQLITE_ERROR', status: 500 };

  const verified = computeStrictVerification({ first, second, proof });
  assert.equal(verified.attempts, 2);
  assert.equal(verified.reproduced, true);
  assert.equal(verified.verified, true);
  assert.equal(verified.raw.first.request.method, 'GET');
  assert.equal(verified.raw.first.response.status, 500);
  assert.equal(verified.raw.second.response.body, 'SQLITE_ERROR: syntax error');
  assert.equal(verified.proof.matched_snippet, 'SQLITE_ERROR');

  const mismatched = computeStrictVerification({
    first,
    second: exchange('GET', 'https://example.test/search?q=%27', 200, 'no error here'),
    proof
  });
  assert.equal(mismatched.reproduced, false);
  assert.equal(mismatched.verified, false);
  assert.match(mismatched.reason, /second raw response/i);
});

test('strict verification rejects missing, placeholder and mismatched raw exchanges', () => {
  const proof = { type: 'status', status: 200 };
  const missingRaw = computeStrictVerification({ first: null, second: null, proof });
  assert.equal(missingRaw.verified, false);
  assert.match(missingRaw.reason, /first raw/i);

  const placeholder = computeStrictVerification({
    first: { request: { method: 'GET', url: 'https://example.test/' }, response: null },
    second: exchange('GET', 'https://example.test/', 200, 'ok'),
    proof
  });
  assert.equal(placeholder.verified, false);

  const differentUrl = computeStrictVerification({
    first: exchange('GET', 'https://example.test/a', 200, 'ok'),
    second: exchange('GET', 'https://example.test/b', 200, 'ok'),
    proof
  });
  assert.equal(differentUrl.verified, false);
  assert.match(differentUrl.reason, /same method and URL/i);
});

test('strict verification redacts secrets from raw evidence while keeping proof status', () => {
  const first = exchange(
    'GET',
    'https://example.test/.env',
    200,
    'API_KEY=secret-value\nDEBUG=true\n',
    { 'content-type': 'text/plain' }
  );
  const second = {
    ...first,
    response: { ...first.response }
  };
  const proof = {
    type: 'body-regex',
    source: '^[ \\t]*(?:export[ \\t]+)?[A-Za-z_][A-Za-z0-9_]*[ \\t]*=[ \\t]*\\S+',
    flags: 'm',
    status: 200
  };
  const result = computeStrictVerification({ first, second, proof });
  assert.equal(result.verified, true);
  const serialized = JSON.stringify(result);
  assert.equal(serialized.includes('secret-value'), false);
  assert.ok(serialized.includes('API_KEY=[REDACTED]'));
  assert.equal(result.proof.matched_snippet.includes('secret-value'), false);
  assert.equal(proofInResponse(result.proof, result.raw.first.response).matched, true);
});

test('a hardcoded verified label without raw request/response is displayed as Unverified', () => {
  const fakeVerified = {
    id: 'fake',
    title: 'Fake verified claim',
    severity: 'high',
    description: 'Claimed verified without raw evidence.',
    evidence: 'HTTP 200 observed.',
    verified: true,
    verification: { attempts: 2, reproduced: true, verified: true, evidence: ['a', 'b'] }
  };
  assert.equal(findingStrictlyVerified(fakeVerified), false);
  assert.equal(computeFindingsSummary([fakeVerified]).verified, 0);

  const html = generateReportHtml({
    target: { url: 'https://example.test/', origin: 'https://example.test' },
    engine: 'exploit',
    status: 'completed',
    findings: [fakeVerified],
    steps: {},
    playbooks: [],
    verifications: []
  });
  assert.equal(html.includes('Verified 2/2'), false);
  assert.ok(html.includes('Unverified'));
});

test('tampered proof on the second raw response cannot stay verified', () => {
  const first = exchange('GET', 'https://example.test/', 200, 'vulnerable proof marker');
  const second = exchange('GET', 'https://example.test/', 200, 'patched clean response');
  const proof = { type: 'body-includes', snippet: 'vulnerable proof marker', status: 200 };
  const verification = computeStrictVerification({ first, second, proof });
  const finding = { id: 'f', title: 'Tampered', severity: 'high', verified: true, verification };
  assert.equal(findingStrictlyVerified(finding), false);
});
