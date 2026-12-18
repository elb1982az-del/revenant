import test from 'node:test';
import assert from 'node:assert/strict';
import { createFactIntentGraph } from '../src/web/fact-intent-graph.js';
import { computeStrictVerification } from '../src/web/strict-evidence.js';

function exchange(method, url, status, body, headers = { 'content-type': 'text/html' }) {
  return {
    request: { method, url, headers: {} },
    response: { status, headers, body }
  };
}

function strictFinding(overrides = {}) {
  const first = exchange('GET', 'https://example.test/proof', 200, 'VULN_MARKER present');
  const second = exchange('GET', 'https://example.test/proof', 200, 'VULN_MARKER present');
  const verification = computeStrictVerification({
    first,
    second,
    proof: { type: 'body-includes', snippet: 'VULN_MARKER', status: 200 },
    checkedAt: '2026-01-01T00:00:00.000Z'
  });
  return {
    id: 'fact-proof-1',
    title: 'Verified marker exposure',
    severity: 'high',
    description: 'Marker appears in the raw response.',
    evidence: 'HTTP 200 VULN_MARKER present',
    url: 'https://example.test/proof',
    method: 'GET',
    status: 200,
    source: 'ai-verified',
    verified: true,
    verification,
    raw_evidence: verification.raw.first,
    synthetic: false,
    confirmed: true,
    ...overrides
  };
}

test('Fact-Intent Graph initializes hints, creates intents, claims atomically, and completes', () => {
  const graph = createFactIntentGraph({
    target: { url: 'https://example.test/', origin: 'https://example.test' },
    hints: ['focus admin', 'check headers'],
    now: () => '2026-01-01T00:00:00.000Z'
  });
  const snap = graph.snapshot();
  assert.equal(snap.schema, 'revenant.fact-intent-graph.v1');
  assert.equal(snap.target.url, 'https://example.test/');
  assert.equal(snap.hints.length, 2);
  assert.equal(snap.hints[0].text, 'focus admin');
  assert.equal(snap.hints[0].source, 'operator');
  assert.deepEqual(snap.facts, []);
  assert.deepEqual(snap.intents, []);

  const addedHint = graph.addHint('look at login');
  assert.equal(addedHint.text, 'look at login');
  assert.equal(graph.stats().hints, 3);

  const low = graph.addIntent({
    direction: 'low priority direction',
    priority: 1,
    createdBy: 'test'
  });
  const high = graph.addIntent({
    direction: 'high priority direction',
    title: 'High priority',
    priority: 9,
    rationale: 'test rationale',
    createdBy: 'test'
  });
  assert.equal(low.id, 'intent-001');
  assert.equal(high.id, 'intent-002');
  assert.equal(high.status, 'open');
  assert.equal(high.title, 'High priority');

  const firstClaim = graph.claimNextIntent('worker-1');
  assert.equal(firstClaim.id, high.id);
  assert.equal(firstClaim.status, 'claimed');
  assert.equal(firstClaim.claimedBy, 'worker-1');

  const secondClaim = graph.claimNextIntent('worker-2');
  assert.equal(secondClaim.id, low.id);
  assert.equal(secondClaim.claimedBy, 'worker-2');

  assert.equal(graph.claimNextIntent('worker-3'), null);

  const completed = graph.completeIntent(high.id, {
    status: 'blocked',
    summary: 'blocked by test'
  });
  assert.equal(completed.status, 'blocked');
  assert.equal(completed.summary, 'blocked by test');
  assert.equal(graph.completeIntent(high.id, { status: 'done' }), null);
  assert.equal(graph.completeIntent('missing-intent', { status: 'done' }), null);

  const stats = graph.stats();
  assert.equal(stats.facts, 0);
  assert.equal(stats.hints, 3);
  assert.deepEqual(stats.intents, {
    total: 2,
    open: 0,
    claimed: 1,
    done: 0,
    blocked: 1
  });
});

test('addFact rejects unverified claims and accepts strictly verified findings with dedupe and snapshot isolation', () => {
  const graph = createFactIntentGraph({
    target: 'https://example.test/',
    now: () => '2026-01-02T03:04:05.000Z'
  });

  const fakeVerified = {
    id: 'fake',
    title: 'Fake',
    url: 'https://example.test/fake',
    verified: true,
    verification: { attempts: 2, reproduced: true, verified: true }
  };
  const rejectedFake = graph.addFact(fakeVerified);
  assert.equal(rejectedFake.added, false);
  assert.match(rejectedFake.reason, /not strictly verified|required/i);

  const verified = strictFinding();
  const accepted = graph.addFact(verified);
  assert.equal(accepted.added, true);
  assert.equal(accepted.duplicate, false);
  assert.equal(accepted.fact.verified, true);
  assert.equal(accepted.fact.synthetic, false);
  assert.equal(accepted.fact.verifiedAt, '2026-01-02T03:04:05.000Z');
  assert.equal(
    accepted.fact.verification.raw.first.response.body,
    'VULN_MARKER present'
  );

  const duplicateId = graph.addFact(strictFinding({ title: 'Different title' }));
  assert.equal(duplicateId.added, false);
  assert.equal(duplicateId.duplicate, true);

  const duplicateTitleUrl = graph.addFact(
    strictFinding({ id: 'fact-proof-2', evidence: 'different evidence' })
  );
  assert.equal(duplicateTitleUrl.added, false);
  assert.equal(duplicateTitleUrl.duplicate, true);

  const syntheticInput = strictFinding({
    id: 'fact-synthetic-input',
    title: 'Another verified fact',
    url: 'https://example.test/other',
    synthetic: true
  });
  const acceptedSynthetic = graph.addFact(syntheticInput);
  assert.equal(acceptedSynthetic.added, true);
  assert.equal(acceptedSynthetic.fact.synthetic, false);

  // Mutating the input and a snapshot must not affect graph state.
  syntheticInput.title = 'mutated input';
  syntheticInput.verification.raw.first.response.body = 'mutated raw';
  const snap = graph.snapshot();
  assert.equal(snap.facts.length, 2);
  snap.facts[0].title = 'mutated snapshot';
  snap.hints.push({ text: 'injected' });
  const fresh = graph.snapshot();
  assert.equal(fresh.facts[0].title, 'Verified marker exposure');
  assert.equal(fresh.facts[1].title, 'Another verified fact');
  assert.equal(fresh.hints.length, 0);
  assert.notEqual(snap, fresh);
  assert.equal(graph.stats().facts, 2);
});

test('worker records reflect lifecycle and stats', () => {
  const graph = createFactIntentGraph({
    target: 'https://example.test/',
    now: () => '2026-01-02T03:04:05.000Z'
  });
  graph.recordWorkerStart('worker-1');
  graph.recordWorkerUpdate('worker-1', {
    status: 'working',
    currentIntentId: 'intent-001',
    toolsUsed: 2,
    factsAdded: 1
  });
  graph.recordWorkerFinish('worker-1', { status: 'error' });
  const worker = graph.snapshot().workers[0];
  assert.equal(worker.id, 'worker-1');
  assert.equal(worker.status, 'error');
  assert.equal(worker.currentIntentId, null);
  assert.equal(worker.toolsUsed, 2);
  assert.equal(worker.factsAdded, 1);
  assert.equal(typeof worker.finishedAt, 'string');
});

test('intents rank evidence-backed paths first while zero-evidence intents and retries stay claimable', () => {
  const graph = createFactIntentGraph({
    target: { url: 'https://example.test/', origin: 'https://example.test' },
    now: () => '2026-01-03T00:00:00.000Z'
  });
  const addedFact = graph.addFact(strictFinding());
  assert.equal(addedFact.added, true);

  const unrelated = graph.addIntent({
    direction: 'Check unrelated administration area',
    title: 'Unrelated direction',
    priority: 9,
    createdBy: 'test'
  });
  const linked = graph.addIntent({
    direction: 'Retest the VULN_MARKER exposure at https://example.test/proof',
    title: 'Evidence-backed follow-up',
    priority: 1,
    parentFactId: 'fact-proof-1',
    createdBy: 'test'
  });

  const snapshot = graph.snapshot();
  const linkedSnap = snapshot.intents.find((intent) => intent.id === linked.id);
  assert.ok(linkedSnap.evidenceScore > 0);
  assert.ok(linkedSnap.linkedFactIds.includes('fact-proof-1'));
  assert.ok(linkedSnap.evidenceReasons.some((reason) => /parent Fact/i.test(reason)));
  const unrelatedSnap = snapshot.intents.find((intent) => intent.id === unrelated.id);
  assert.equal(unrelatedSnap.evidenceScore, 0);

  const ranked = graph.rankOpenIntents();
  assert.equal(ranked[0].id, linked.id);
  assert.equal(ranked[1].id, unrelated.id);

  const first = graph.claimNextIntent('worker-1');
  assert.equal(first.id, linked.id);
  assert.ok(first.evidenceScore > 0);

  // Zero-evidence intents are still claimable: ranking is never a hard block.
  const second = graph.claimNextIntent('worker-2');
  assert.equal(second.id, unrelated.id);
  assert.equal(second.evidenceScore, 0);

  // A blocked intent can be re-opened for retry, and a retry Intent can be
  // proposed with the same direction; neither is hard-blocked by ranking.
  const blocked = graph.completeIntent(linked.id, {
    status: 'blocked',
    summary: 'needs retry'
  });
  assert.equal(blocked.status, 'blocked');
  const reopened = graph.reopenIntent(linked.id);
  assert.equal(reopened.status, 'open');
  assert.equal(reopened.attempts, 2);
  const retry = graph.addIntent({
    direction: 'Retry evidence-backed follow-up on VULN_MARKER',
    retryOf: linked.id,
    priority: 0,
    createdBy: 'test'
  });
  assert.equal(retry.status, 'open');
  assert.equal(retry.retryOf, linked.id);
  assert.equal(graph.claimNextIntent('worker-3').id, linked.id);
  graph.completeIntent(linked.id, { status: 'done', summary: 'retry one done' });
  const retryClaim = graph.claimNextIntent('worker-4');
  assert.equal(retryClaim.id, retry.id);
  assert.equal(retryClaim.status, 'claimed');
});

test('verified Facts block endpoint/payload retries and closeIntent marks the intent closed', () => {
  const graph = createFactIntentGraph({
    target: { url: 'https://example.test/', origin: 'https://example.test' },
    now: () => '2026-01-04T00:00:00.000Z'
  });
  const added = graph.addFact(strictFinding());
  assert.equal(added.added, true);

  assert.equal(
    graph.isRequestBlocked({
      method: 'GET',
      url: 'https://example.test/proof',
      body: ''
    }),
    'fact-proof-1'
  );
  assert.equal(
    graph.isRequestBlocked({
      method: 'GET',
      url: 'https://example.test/proof',
      body: 'different payload'
    }),
    null
  );
  assert.equal(
    graph.isRequestBlocked({
      method: 'POST',
      url: 'https://example.test/proof',
      body: ''
    }),
    null
  );
  assert.equal(
    graph.isRequestBlocked({
      method: 'GET',
      url: 'https://example.test/other',
      body: ''
    }),
    null
  );
  const snap = graph.snapshot();
  assert.equal(snap.blockedRequests.length, 1);
  assert.equal(snap.blockedRequests[0].method, 'GET');
  assert.equal(snap.blockedRequests[0].url, 'https://example.test/proof');
  assert.equal(snap.blockedRequests[0].factId, 'fact-proof-1');
  assert.equal(typeof snap.blockedRequests[0].bodyHash, 'string');

  const intent = graph.addIntent({
    direction: 'Verify the proof endpoint',
    createdBy: 'test'
  });
  assert.equal(intent.closed, false);
  const claimed = graph.claimNextIntent('worker-1');
  assert.equal(claimed.id, intent.id);
  const closed = graph.closeIntent(intent.id, {
    factId: 'fact-proof-1',
    summary: 'Closed on verified Fact fact-proof-1'
  });
  assert.equal(closed.status, 'done');
  assert.equal(closed.closed, true);
  assert.equal(closed.closedByFactId, 'fact-proof-1');
  assert.match(closed.summary, /Closed on verified Fact/);
  assert.equal(graph.rankOpenIntents().length, 0);
});
