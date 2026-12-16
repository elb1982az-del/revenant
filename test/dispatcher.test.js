import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { getStructuredPlan, validateTarget } from '../src/plan.js';
import { createDummyAgent } from '../src/agents.js';
import { runDispatcher, STATE_SCHEMA } from '../src/dispatcher.js';

async function tempStatePath(prefix = 'revenant-dispatcher-') {
  const dir = await mkdtemp(path.join(tmpdir(), prefix));
  return { dir, statePath: path.join(dir, 'revenant-state.json') };
}

function syntheticResult(stepId, title = `Synthetic ${stepId}`) {
  return {
    summary: `Summary for ${stepId}`,
    findings: [
      {
        id: `${stepId}-finding`,
        title,
        severity: 'info',
        description: 'Synthetic test finding.',
        evidence: 'Synthetic only; no network activity.',
        synthetic: true
      }
    ]
  };
}

test('dummy full dispatcher run at concurrency 3 completes all steps with valid state and ordering', async () => {
  const { dir, statePath } = await tempStatePath();
  const target = validateTarget('https://example.test');
  const plan = getStructuredPlan();
  const inner = createDummyAgent({ delayMs: 15 });

  let active = 0;
  let maxActive = 0;
  const contexts = [];
  const events = [];

  const agent = async (context) => {
    contexts.push(context);
    active += 1;
    maxActive = Math.max(maxActive, active);
    try {
      return await inner(context);
    } finally {
      active -= 1;
    }
  };

  const result = await runDispatcher({
    target,
    plan,
    agent,
    statePath,
    concurrency: 3,
    engine: 'dummy',
    onEvent: (event) => events.push(event)
  });

  assert.equal(result.success, true);
  assert.equal(result.statePath, statePath);
  assert.equal(result.state.schema, STATE_SCHEMA);
  assert.equal(result.state.status, 'completed');
  assert.equal(result.state.engine, 'dummy');
  assert.equal(result.state.concurrency, 3);
  assert.equal(result.state.plan.length, 8);

  const stepStatuses = Object.values(result.state.steps);
  assert.equal(stepStatuses.length, 8);
  assert.ok(stepStatuses.every((step) => step.status === 'completed'));
  assert.ok(stepStatuses.every((step) => typeof step.startedAt === 'string'));
  assert.ok(stepStatuses.every((step) => typeof step.finishedAt === 'string'));
  assert.ok(stepStatuses.every((step) => typeof step.summary === 'string'));

  assert.ok(result.state.findings.length >= 8);
  for (const finding of result.state.findings) {
    assert.equal(finding.synthetic, true);
    assert.equal(typeof finding.stepId, 'string');
  }
  for (const step of stepStatuses) {
    assert.ok(step.findings.length >= 1);
    assert.ok(step.findings.every((finding) => finding.synthetic === true));
  }

  assert.equal(maxActive, 3);
  assert.deepEqual(events, result.state.events);
  assert.ok(events.some((event) => event.type === 'step_completed'));

  const indexOf = (type, stepId) =>
    events.findIndex((event) => event.type === type && event.stepId === stepId);

  assert.ok(indexOf('step_completed', 'scope') < indexOf('step_started', 'baseline'));
  assert.ok(indexOf('step_completed', 'baseline') < indexOf('step_started', 'routes'));

  const starts = events.filter((event) => event.type === 'step_started');
  assert.equal(starts.at(-1).stepId, 'report');
  const reportStartIndex = events.indexOf(starts.at(-1));
  for (const other of ['scope', 'baseline', 'routes', 'transport', 'auth', 'authz', 'input']) {
    assert.ok(indexOf('step_completed', other) < reportStartIndex, `${other} completed before report started`);
  }

  const raw = await readFile(statePath, 'utf8');
  const parsed = JSON.parse(raw);
  assert.deepEqual(parsed, JSON.parse(JSON.stringify(result.state)));
  const files = await readdir(dir);
  assert.deepEqual(files, ['revenant-state.json']);
});

test('context isolation contains only direct prerequisites and no forbidden fields', async () => {
  const { statePath } = await tempStatePath();
  const target = validateTarget('https://example.test');
  const plan = getStructuredPlan();
  const inner = createDummyAgent({ delayMs: 5 });
  const recorded = new Map();

  const agent = async (context) => {
    recorded.set(context.step.id, context);
    return inner(context);
  };

  const result = await runDispatcher({
    target,
    plan,
    agent,
    statePath,
    concurrency: 3,
    engine: 'dummy'
  });
  assert.equal(result.success, true);
  assert.equal(recorded.size, 8);

  const prereqIds = (id) => recorded.get(id).prerequisites.map((p) => p.id);

  assert.deepEqual(prereqIds('scope'), []);
  assert.deepEqual(prereqIds('baseline'), ['scope']);
  assert.deepEqual(prereqIds('routes'), ['baseline']);
  assert.deepEqual(prereqIds('transport'), ['baseline']);
  assert.deepEqual(prereqIds('auth'), ['baseline']);
  assert.deepEqual(prereqIds('input'), ['routes']);
  assert.deepEqual(prereqIds('authz'), ['auth']);
  assert.deepEqual(
    [...prereqIds('report')].sort(),
    ['auth', 'authz', 'baseline', 'input', 'routes', 'scope', 'transport']
  );

  for (const context of recorded.values()) {
    assert.deepEqual(Object.keys(context).sort(), ['prerequisites', 'step', 'target']);
    assert.deepEqual(Object.keys(context.target).sort(), ['origin', 'url']);
    assert.deepEqual(Object.keys(context.step).sort(), ['description', 'id', 'title']);

    for (const prerequisite of context.prerequisites) {
      assert.deepEqual(
        Object.keys(prerequisite).sort(),
        ['findings', 'id', 'summary', 'title']
      );
      assert.ok(Array.isArray(prerequisite.findings));
    }

    const serialized = JSON.stringify(context);
    for (const forbidden of ['"messages"', '"state"', '"apiKey"', 'DEEPSEEK_API_KEY', 'Bearer ']) {
      assert.ok(!serialized.includes(forbidden), `context must not include ${forbidden}`);
    }
  }

  assert.equal(recorded.get('input').prerequisites[0].id, 'routes');
  assert.ok(recorded.get('input').prerequisites[0].summary.includes('routes'));
  assert.ok(recorded.get('report').prerequisites.every((p) => typeof p.summary === 'string'));
});

test('a failing routes step blocks input and report while independent branches complete', async () => {
  const { statePath } = await tempStatePath();
  const target = validateTarget('https://example.test');
  const plan = getStructuredPlan();

  const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const agent = async (context) => {
    if (context.step.id === 'routes') {
      await delay(5);
      throw new Error('synthetic routes failure');
    }
    await delay(10);
    return syntheticResult(context.step.id);
  };

  const result = await runDispatcher({
    target,
    plan,
    agent,
    statePath,
    concurrency: 3,
    engine: 'dummy'
  });

  assert.equal(result.success, false);
  assert.equal(result.state.status, 'failed');
  assert.equal(result.state.steps.routes.status, 'failed');
  assert.match(result.state.steps.routes.error, /synthetic routes failure/);
  assert.equal(result.state.steps.input.status, 'blocked');
  assert.equal(result.state.steps.report.status, 'blocked');

  for (const completedId of ['scope', 'baseline', 'transport', 'auth', 'authz']) {
    assert.equal(result.state.steps[completedId].status, 'completed', completedId);
  }

  const eventTypes = result.state.events.map((event) => `${event.type}:${event.stepId}`);
  assert.ok(eventTypes.includes('step_failed:routes'));
  assert.ok(eventTypes.includes('step_blocked:input'));
  assert.ok(eventTypes.includes('step_blocked:report'));
  assert.ok(!eventTypes.includes('step_started:input'));
  assert.ok(!eventTypes.includes('step_started:report'));

  const parsed = JSON.parse(await readFile(statePath, 'utf8'));
  assert.equal(parsed.status, 'failed');
  assert.equal(parsed.steps.input.status, 'blocked');
});

test('dispatcher validates concurrency bounds', async () => {
  const target = validateTarget('https://example.test');
  const plan = getStructuredPlan();
  const agent = createDummyAgent();

  for (const concurrency of [0, 9, 1.5, '3']) {
    await assert.rejects(
      () =>
        runDispatcher({
          target,
          plan,
          agent,
          statePath: '/tmp/never-written-revenant-test.json',
          concurrency,
          engine: 'dummy'
        }),
      /Concurrency/
    );
  }
});
