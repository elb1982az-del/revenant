import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createAiEngine } from '../src/web/ai-engine.js';
import {
  STAGE_ORDER,
  STAGE_LABELS,
  STAGE_DOORS,
  FINAL_STAGE,
  isValidStage,
  normalizeStage,
  stageIndex,
  nextStage,
  isFinalStage,
  validateIntentStage,
  getStageDoors,
  getStageObjective,
  isStageIntentsExhausted,
  buildDoorKey,
  listAllDoorKeys
} from '../src/web/stage-chain.js';

test('ten-stage chain order, labels, and helpers match the kill chain', () => {
  assert.deepEqual(STAGE_ORDER, [
    'recon',
    'auth',
    'exploit',
    'authz',
    'proof',
    'persistence',
    'privesc',
    'lateral',
    'exfil',
    'c2'
  ]);
  assert.equal(FINAL_STAGE, 'c2');
  for (const stage of STAGE_ORDER) {
    assert.equal(isValidStage(stage), true);
    assert.equal(typeof STAGE_LABELS[stage], 'string');
    assert.ok(STAGE_LABELS[stage].length > 0);
    assert.equal(typeof getStageObjective(stage), 'string');
    assert.ok(getStageObjective(stage).length > 0);
  }
  assert.equal(isValidStage('scan'), false);
  assert.equal(normalizeStage('scan'), null);
  assert.equal(normalizeStage('auth'), 'auth');
  assert.equal(stageIndex('recon'), 0);
  assert.equal(stageIndex('c2'), 9);
  assert.equal(stageIndex('nope'), -1);
  assert.equal(nextStage('recon'), 'auth');
  assert.equal(nextStage('exfil'), 'c2');
  assert.equal(nextStage('c2'), null);
  assert.equal(isFinalStage('c2'), true);
  assert.equal(isFinalStage('exfil'), false);
  assert.equal(validateIntentStage(undefined), null);
  assert.equal(validateIntentStage(''), null);
  assert.equal(validateIntentStage('persistence'), 'persistence');
  assert.throws(() => validateIntentStage('bogus'), /Invalid stage/);
});

test('every stage has a door playbook with complete template fields', () => {
  for (const stage of STAGE_ORDER) {
    const doors = getStageDoors(stage);
    assert.ok(doors.length >= 1, `${stage} must have at least one door`);
    for (const door of doors) {
      assert.equal(typeof door.key, 'string');
      assert.ok(door.key.length > 0);
      assert.equal(typeof door.name, 'string');
      assert.ok(door.name.length > 0);
      assert.equal(typeof door.rationale, 'string');
      assert.ok(door.rationale.length > 0);
      assert.equal(typeof door.direction, 'string');
      assert.ok(door.direction.length > 0);
      assert.equal(typeof door.hint, 'string');
      assert.ok(door.hint.length > 0);
      assert.ok(Array.isArray(door.variations) && door.variations.length >= 1);
      const keys = doors.map((entry) => entry.key);
    }
    const keys = doors.map((entry) => entry.key);
    assert.equal(new Set(keys).size, keys.length, `${stage} door keys must be unique`);
  }
  assert.deepEqual(getStageDoors('nope'), []);
  assert.equal(getStageObjective('nope'), '');
  assert.equal(Object.keys(STAGE_DOORS).length, STAGE_ORDER.length);
  const allKeys = listAllDoorKeys();
  assert.equal(allKeys.length, STAGE_ORDER.reduce((sum, stage) => sum + STAGE_DOORS[stage].length, 0));
  assert.ok(allKeys.every((key) => STAGE_ORDER.some((stage) => key.startsWith(`${stage}:`))));
});

test('stage exhaustion and door key helpers behave deterministically', () => {
  const intents = [
    { id: 'i1', stage: 'recon', status: 'open' },
    { id: 'i2', stage: 'auth', status: 'done' }
  ];
  assert.equal(isStageIntentsExhausted(intents, 'recon'), false);
  assert.equal(isStageIntentsExhausted(intents, 'auth'), true);
  assert.equal(isStageIntentsExhausted(intents, 'exploit'), true);
  assert.equal(isStageIntentsExhausted([{ status: 'open' }], 'recon'), false, 'untagged intents are treated as the active stage');
  assert.equal(isStageIntentsExhausted([{ status: 'open' }], 'auth'), false, 'untagged intents are treated as whatever stage is active');
  assert.equal(isStageIntentsExhausted(null, 'recon'), true);
  assert.equal(
    buildDoorKey({ stage: 'auth', doorKey: 'login-bypass', targetKey: '/login', variation: 'v1' }),
    'door:auth:login-bypass:v1:/login'
  );
  assert.equal(
    buildDoorKey({ stage: 'auth', doorKey: 'login-bypass', targetKey: '/login', variation: 'v1', cycle: 2 }),
    'door:auth:login-bypass:v1:/login:cycle2'
  );
});

test('engine enforces the hardcoded stage chain: recon -> auth, doors tagged to the active stage, prove_goal stops', async () => {
  const requests = [];
  const server = http.createServer((req, res) => {
    requests.push(req.url);
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    res.writeHead(200, { 'content-type': 'text/plain' });
    if (url.pathname === '/leak-a') {
      res.end('LEAK_A_PROOF marker');
      return;
    }
    res.end('ok');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    let calls = 0;
    const seen = [];
    const fetchImpl = async (_url, options) => {
      const body = JSON.parse(options.body);
      const userMessage = [...body.messages].reverse().find((m) => m.role === 'user');
      const context = JSON.parse(userMessage.content);
      calls += 1;
      seen.push({ stage: context.activeStage, intent: context.currentIntent, context });
      const usage = { prompt_tokens: 60, completion_tokens: 40, total_tokens: 100 };
      if (calls === 1) {
        assert.equal(context.activeStage, 'recon');
        assert.equal(context.currentIntent.stage, 'recon');
        return fake({ verify: true, server: base, usage });
      }
      if (calls === 2) {
        assert.equal(context.activeStage, 'recon');
        assert.match(context.currentIntent.title, /^Fingerprint probe:/);
        assert.equal(context.currentIntent.stage, 'recon');
        return fake({ complete: 'Known-route probes found nothing concrete.', usage });
      }
      assert.equal(context.activeStage, 'auth', 'stage must advance to auth one step at a time');
      assert.equal(context.currentIntent.stage, 'auth');
      assert.equal(context.currentIntent.createdBy, 'engine-door');
      return fake({
        prove: {
          goal: context.goal,
          summary: 'Verified leak proves the goal.',
          factIds: [context.facts[0].id]
        },
        usage
      });
    };
    const agent = createAiEngine({
      apiKey: 'test-key-not-real',
      fetchImpl,
      workers: 1,
      tokenBudget: 450,
      reconSeed: false,
      webChecks: false,
      authDiff: false,
      listKaliAdaptersImpl: async () => [],
      env: {}
    });
    const result = await agent({
      target: { url: `${base}/`, origin: base },
      step: { id: 'report', title: 'Report', description: 'Report.' },
      prerequisites: []
    });
    assert.equal(calls, 3);
    assert.equal(result.telemetry.stopReason, 'goal_reached');
    assert.equal(result.telemetry.activeStage, 'auth');
    assert.deepEqual(result.telemetry.stages, [...STAGE_ORDER]);
    assert.equal(result.telemetry.stageHistory[0].stage, 'recon');
    assert.equal(result.telemetry.stageHistory.at(-1).stage, 'auth');
    assert.equal(result.telemetry.stageHistory.length, 2, 'stages must never be skipped');
    assert.ok(result.aiTrace.some((entry) => entry.type === 'stage_advance' && entry.stage === 'auth'));
    assert.ok(result.graph.intents.every((intent) => STAGE_ORDER.includes(intent.stage)));
    const probe = result.graph.intents.find((intent) => intent.createdBy === 'engine-chain-probe');
    assert.equal(probe.stage, 'recon');
    const authDoor = result.graph.intents.find((intent) => intent.createdBy === 'engine-door');
    assert.ok(authDoor);
    assert.equal(authDoor.stage, 'auth');
    assert.match(authDoor.direction, /If the path is permanently closed, look for another door/);
    // Workers only ever saw the active stage, and the auth door was claimed only after recon closed.
    assert.deepEqual(seen.map((entry) => entry.stage), ['recon', 'recon', 'auth']);
  } finally {
    await server.close();
  }
});

function fake({ verify, complete, prove, server, usage }) {
  let toolCalls;
  if (verify) {
    toolCalls = [
      {
        id: 'call_verify',
        type: 'function',
        function: {
          name: 'verify_finding',
          arguments: JSON.stringify({
            finding: {
              title: 'Leak A finding',
              severity: 'high',
              description: 'Raw response contains the proof marker.',
              evidence: 'Proof LEAK_A_PROOF'
            },
            request: { method: 'GET', url: `${server}/leak-a` },
            proof: { type: 'body-includes', snippet: 'LEAK_A_PROOF', status: 200 }
          })
        }
      }
    ];
  } else if (complete) {
    toolCalls = [
      {
        id: 'call_complete',
        type: 'function',
        function: {
          name: 'complete_intent',
          arguments: JSON.stringify({ status: 'done', summary: complete })
        }
      }
    ];
  } else if (prove) {
    toolCalls = [
      {
        id: 'call_prove',
        type: 'function',
        function: { name: 'prove_goal', arguments: JSON.stringify(prove) }
      }
    ];
  }
  return {
    ok: true,
    status: 200,
    async json() {
      return {
        choices: [{ message: { role: 'assistant', content: null, tool_calls: toolCalls } }],
        usage
      };
    }
  };
}
