import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createDummyAgent,
  createDeepSeekAgent,
  createFreeAiHookAgent,
  DEEPSEEK_ENDPOINT
} from '../src/agents.js';

function fakeResponse({ ok = true, status = 200, payload }) {
  return {
    ok,
    status,
    async json() {
      return payload;
    }
  };
}

function completion(content) {
  return {
    choices: [
      {
        message: {
          content
        }
      }
    ]
  };
}

const sampleContext = {
  target: { url: 'https://example.test/', origin: 'https://example.test' },
  step: { id: 'routes', title: 'Route and asset inventory', description: 'Map routes.' },
  prerequisites: [
    { id: 'baseline', title: 'Baseline', summary: 'Synthetic baseline summary', findings: [] }
  ]
};

const validPayload = {
  summary: 'Assessment summary',
  findings: [
    {
      id: 'f1',
      title: 'Observed assessment item',
      severity: 'info',
      description: 'Observed assessment observation.',
      evidence: 'HTTP 200 evidence.',
      synthetic: false
    }
  ]
};

test('dummy agent is offline, uses clean context, and returns synthetic findings', async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = () => {
    throw new Error('dummy agent must not call fetch');
  };
  try {
    const agent = createDummyAgent({ delayMs: 1 });
    const result = await agent(sampleContext);
    assert.equal(typeof result.summary, 'string');
    assert.ok(result.summary.includes('routes'));
    assert.ok(Array.isArray(result.findings));
    assert.ok(result.findings.length >= 1);
    const finding = result.findings[0];
    assert.equal(finding.synthetic, true);
    assert.ok(finding.id.includes('routes'));
    assert.match(finding.title, /Synthetic/i);
    assert.match(finding.evidence, /no network activity/i);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('DeepSeek adapter builds stateless fresh requests and parses fenced JSON', async () => {
  const calls = [];
  const fetchImpl = async (url, options) => {
    calls.push({ url, options, body: JSON.parse(options.body) });
    const content =
      calls.length === 1
        ? '```json\n' + JSON.stringify(validPayload) + '\n```'
        : JSON.stringify({
            summary: 'Second summary',
            findings: [
              {
                id: 'f2',
                title: 'Second observed item',
                severity: 'low',
                description: 'Another observed item.',
                evidence: 'Observed evidence.'
              }
            ]
          });
    return fakeResponse({ payload: completion(content) });
  };

  const agent = createDeepSeekAgent({
    apiKey: 'test-key-not-real',
    model: 'deepseek-test-model',
    fetchImpl
  });

  const first = await agent(sampleContext);
  const secondContext = {
    ...sampleContext,
    step: { id: 'input', title: 'Input handling review', description: 'Check input.' },
    prerequisites: [
      { id: 'routes', title: 'Route and asset inventory', summary: 'Summary for routes', findings: [] }
    ]
  };
  const second = await agent(secondContext);

  assert.equal(first.summary, 'Assessment summary');
  assert.equal(first.findings[0].synthetic, false);
  assert.equal(second.summary, 'Second summary');
  assert.equal(second.findings[0].synthetic, false);

  assert.equal(calls.length, 2);
  for (const call of calls) {
    assert.equal(call.url, DEEPSEEK_ENDPOINT);
    assert.equal(call.options.method, 'POST');
    assert.equal(call.options.headers.Authorization, 'Bearer test-key-not-real');
    assert.match(call.options.headers['Content-Type'], /application\/json/);
    assert.equal(call.body.model, 'deepseek-test-model');
    assert.deepEqual(call.body.response_format, { type: 'json_object' });
    assert.equal(call.body.temperature, 0.2);
    assert.equal(call.body.messages.length, 2);
    assert.equal(call.body.messages[0].role, 'system');
    assert.equal(call.body.messages[1].role, 'user');
    assert.match(call.body.messages[0].content, /authorized web application security assessment/i);
    assert.equal(/planning-only/i.test(call.body.messages[0].content), false);
    assert.equal(/no network/i.test(call.body.messages[0].content), false);
    assert.equal(/isolated/i.test(call.body.messages[0].content), false);
    assert.match(call.body.messages[0].content, /do not claim/i);
    assert.match(call.body.messages[0].content, /JSON/i);
  }

  assert.equal(calls[0].body.messages[1].content, JSON.stringify(sampleContext));
  assert.equal(calls[1].body.messages[1].content, JSON.stringify(secondContext));
  assert.ok(!calls[1].body.messages[1].content.includes('Map routes.'));
  assert.equal(calls[1].body.messages.length, 2);
  assert.ok(!JSON.stringify(calls[1].body).includes('Assessment summary'));
  assert.ok(!JSON.stringify(calls[1].body).includes('f1'));
});

test('free AI hook agent uses a general assessment prompt and parses additions', async () => {
  const calls = [];
  const fetchImpl = async (url, options) => {
    calls.push({ url, options, body: JSON.parse(options.body) });
    return fakeResponse({
      payload: completion(
        JSON.stringify({
          summary: 'Authorized assessment additions.',
          findings: [
            {
              id: 'ai-hook-1',
              title: 'AI hook finding',
              severity: 'high',
              description: 'Observed issue.',
              evidence: 'HTTP 200 evidence.',
              url: 'https://example.test/api',
              kind: 'rest',
              endpointType: 'rest'
            }
          ],
          endpoints: {
            rest: ['https://example.test/api'],
            graphql: ['https://example.test/graphql']
          },
          playbooks: ['rest.openapi.authz', { id: 'custom.hook', title: 'Custom' }]
        })
      )
    });
  };

  const agent = createFreeAiHookAgent({
    apiKey: 'test-key-not-real',
    model: 'deepseek-hook-model',
    fetchImpl
  });
  const result = await agent(sampleContext);

  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, DEEPSEEK_ENDPOINT);
  assert.equal(calls[0].options.headers.Authorization, 'Bearer test-key-not-real');
  assert.equal(calls[0].body.model, 'deepseek-hook-model');
  assert.deepEqual(calls[0].body.response_format, { type: 'json_object' });
  const systemPrompt = calls[0].body.messages[0].content;
  assert.match(systemPrompt, /authorized web application security assessment/i);
  assert.equal(/planning-only/i.test(systemPrompt), false);
  assert.equal(/do not contact/i.test(systemPrompt), false);
  assert.match(systemPrompt, /"findings"/);
  assert.match(systemPrompt, /"endpoints"/);
  assert.match(systemPrompt, /"playbooks"/);
  assert.equal(calls[0].body.messages[1].content, JSON.stringify(sampleContext));

  assert.equal(result.summary, 'Authorized assessment additions.');
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].id, 'ai-hook-1');
  assert.deepEqual(result.endpoints.rest, ['https://example.test/api']);
  assert.equal(result.playbooks.length, 2);
});

test('DeepSeek adapter respects returned synthetic flag or defaults it to false', async () => {
  const fetchImpl = async () =>
    fakeResponse({
      payload: completion(
        JSON.stringify({
          summary: 'Synthetic flag handling.',
          findings: [
            {
              id: 'f-synthetic',
              title: 'Explicit synthetic finding',
              severity: 'info',
              description: 'Explicit synthetic.',
              evidence: 'Explicit synthetic evidence.',
              synthetic: true
            },
            {
              id: 'f-default',
              title: 'Default non-synthetic finding',
              severity: 'low',
              description: 'No synthetic flag.',
              evidence: 'Observed evidence.'
            }
          ]
        })
      )
    });
  const agent = createDeepSeekAgent({ apiKey: 'test-key', fetchImpl });
  const result = await agent(sampleContext);
  assert.equal(result.findings[0].synthetic, true);
  assert.equal(result.findings[1].synthetic, false);
});

test('DeepSeek adapter supports endpoint override and default model', async () => {
  let capturedUrl;
  let capturedBody;
  const fetchImpl = async (url, options) => {
    capturedUrl = url;
    capturedBody = JSON.parse(options.body);
    return fakeResponse({ payload: completion(JSON.stringify(validPayload)) });
  };

  const agent = createDeepSeekAgent({
    apiKey: 'test-key-not-real',
    endpoint: 'https://api.example.test/chat/completions',
    fetchImpl
  });
  await agent(sampleContext);

  assert.equal(capturedUrl, 'https://api.example.test/chat/completions');
  assert.equal(capturedBody.model, 'deepseek-chat');
});

test('DeepSeek adapter handles missing key, non-2xx, and invalid response shape without leaking key', async () => {
  assert.throws(
    () => createDeepSeekAgent({ apiKey: '' }),
    /DEEPSEEK_API_KEY/
  );
  assert.throws(
    () => createDeepSeekAgent({}),
    /DEEPSEEK_API_KEY/
  );

  const secret = 'super-secret-test-key-value';
  const failingAgent = createDeepSeekAgent({
    apiKey: secret,
    fetchImpl: async () => fakeResponse({ ok: false, status: 401, payload: {} })
  });
  await assert.rejects(
    () => failingAgent(sampleContext),
    (error) => {
      assert.match(error.message, /401/);
      assert.ok(!error.message.includes(secret));
      return true;
    }
  );

  const malformedAgent = createDeepSeekAgent({
    apiKey: secret,
    fetchImpl: async () =>
      fakeResponse({ payload: completion(JSON.stringify({ summary: 42, findings: 'no' })) })
  });
  await assert.rejects(() => malformedAgent(sampleContext), /summary|findings/i);

  const invalidJsonAgent = createDeepSeekAgent({
    apiKey: secret,
    fetchImpl: async () => fakeResponse({ payload: completion('not json') })
  });
  await assert.rejects(() => invalidJsonAgent(sampleContext), /JSON/i);
});
