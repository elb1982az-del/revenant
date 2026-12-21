import test from 'node:test';
import assert from 'node:assert/strict';
import { Readable, Writable } from 'node:stream';
import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { run } from '../src/cli.js';
import { startLocalHttpsServer } from './fixtures/local-https-server.js';

function captureStream() {
  let text = '';
  const stream = new Writable({
    write(chunk, _encoding, callback) {
      text += chunk.toString();
      callback();
    }
  });
  return { stream, text: () => text };
}

function ioWithInput(input, env = {}, fetchImpl) {
  const stdout = captureStream();
  const stderr = captureStream();
  return {
    stdin: Readable.from(input === null ? [] : [/^\s*(y|yes)\s*$/i.test(String(input)) ? `${String(input).replace(/\r?\n$/, '')}\ny\n` : input]),
    stdout: stdout.stream,
    stderr: stderr.stream,
    env,
    ...(fetchImpl ? { fetchImpl } : {}),
    out: stdout.text,
    err: stderr.text
  };
}

test('CLI web engine --insecure runs against local HTTPS fixture with real recon and analysis state', async () => {
  const fixture = await startLocalHttpsServer();
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-cli-web-'));
  const statePath = path.join(dir, 'state.json');
  try {
    const io = ioWithInput('y\n', {});
    const code = await run(
      [
        '--engine',
        'web',
        '--insecure',
        '--state',
        statePath,
        fixture.url
      ],
      io
    );

    assert.equal(code, 0);
    assert.equal(io.err(), '');
    assert.match(io.out(), /engine=web/);
    assert.ok(io.out().includes(statePath));
    assert.match(io.out(), /Final counts:/);
    assert.match(io.out(), /Findings:/);

    const state = JSON.parse(await readFile(statePath, 'utf8'));
    assert.equal(state.schema, 'revenant.state.v1');
    assert.equal(state.engine, 'web');
    assert.equal(state.status, 'completed');
    assert.equal(Object.keys(state.steps).length, 10);
    assert.ok(Object.values(state.steps).every((step) => step.status === 'completed'));

    const routes = state.steps.recon;
    assert.equal(routes.summary.includes('Recon'), true);
    assert.ok(routes.findings.length >= 4);
    assert.ok(routes.findings.every((finding) => finding.synthetic === false));
    assert.ok(routes.findings.every((finding) => finding.source === 'recon'));
    const routeKinds = new Set(routes.findings.map((finding) => finding.kind));
    for (const kind of ['rest', 'openapi', 'graphql', 'websocket', 'login']) {
      assert.ok(routeKinds.has(kind), `recon should include ${kind}`);
    }
    assert.ok(
      routes.findings.every((finding) => new URL(finding.url).origin === fixture.url)
    );

    const proof = state.steps.proof;
    assert.deepEqual(proof.findings, []);
    assert.match(proof.summary, /Collected \d+ prerequisite finding/);
    assert.equal(state.graph, null);

    for (const stepId of ['auth', 'exploit', 'authz']) {
      const step = state.steps[stepId];
      assert.ok(step.findings.length >= 1, stepId);
      assert.ok(step.findings.every((finding) => finding.synthetic === true), stepId);
    }

    assert.ok(fixture.requests.length > 0);
    assert.ok(fixture.requests.every((request) => request.method === 'GET'));
    assert.ok(fixture.requests.every((request) => !request.path.includes('?')));
    assert.ok(fixture.requests.every((request) => request.path !== '/login?username=a'));
  } finally {
    await fixture.close();
  }
});

test('CLI rejects --insecure with dummy engine and still rejects bogus engines', async () => {
  const cases = [
    ['--engine', 'dummy', '--insecure', 'https://example.test'],
    ['--engine=dummy', '--insecure', 'https://example.test']
  ];
  for (const argv of cases) {
    const io = ioWithInput('y\n', {});
    const code = await run(argv, io);
    assert.equal(code, 2, `argv: ${JSON.stringify(argv)}`);
    assert.match(io.err(), /Error:/);
    assert.match(io.err(), /insecure/i);
    assert.equal(io.out(), '', `argv: ${JSON.stringify(argv)}`);
  }

  const bogus = ioWithInput('y\n', {});
  const bogusCode = await run(['--engine', 'bogus', 'https://example.test'], bogus);
  assert.equal(bogusCode, 2);
  assert.match(bogus.err(), /invalid engine/i);
  assert.equal(bogus.out(), '');

});

test('CLI web engine also runs the autonomous AI graph loop and merges findings when DEEPSEEK_API_KEY is present', async () => {
  const fixture = await startLocalHttpsServer();
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-cli-web-ai-'));
  const statePath = path.join(dir, 'state.json');
  try {
    const fetchBodies = [];
    const fakeResponse = (payload) => ({
      ok: true,
      status: 200,
      async json() {
        return payload;
      }
    });
    const fetchImpl = async (_url, options) => {
      const body = JSON.parse(options.body);
      fetchBodies.push(body);
      assert.ok(Array.isArray(body.tools));
      const toolMessages = body.messages.filter((message) => message.role === 'tool');
      if (toolMessages.length === 0) {
        return fakeResponse({
          usage: { prompt_tokens: 60, completion_tokens: 40, total_tokens: 100 },
          choices: [
            {
              message: {
                role: 'assistant',
                content: null,
                tool_calls: [
                  {
                    id: 'call_http',
                    type: 'function',
                    function: {
                      name: 'http_request',
                      arguments: JSON.stringify({ url: `${fixture.url}/`, method: 'GET' })
                    }
                  }
                ]
              }
            }
          ]
        });
      }
      const parsed = JSON.parse(toolMessages[toolMessages.length - 1].content);
      assert.equal(parsed.status, 200);
      return fakeResponse({
        usage: { prompt_tokens: 60, completion_tokens: 40, total_tokens: 100 },
        choices: [
          {
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [
                {
                  id: 'call_complete',
                  type: 'function',
                  function: {
                    name: 'complete_intent',
                    arguments: JSON.stringify({
                      status: 'done',
                      summary: 'AI report summary.'
                    })
                  }
                }
              ]
            }
          }
        ]
      });
    };

    const io = ioWithInput(
      'y\n',
      { DEEPSEEK_API_KEY: 'test-key', REVENANT_AI_TOKEN_BUDGET: '250' },
      fetchImpl
    );
    // Keep the scripted model isolated from the deterministic web-checks /
    // access-control seeding passes that add extra verified Facts.
    io.aiEngineOptions = { webChecks: false, authDiff: false, workers: 1 };
    const code = await run(
      ['--engine', 'web', '--insecure', '--state', statePath, fixture.url],
      io
    );
    assert.equal(code, 0, io.err());
    assert.equal(io.err(), '');
    assert.ok(fetchBodies.length >= 2);
    for (const body of fetchBodies) {
      const systemPrompt = body.messages[0].content;
      assert.match(systemPrompt, /Fact-Intent Graph/i);
      assert.match(systemPrompt, /authorized/i);
      assert.equal(/planning-only/i.test(systemPrompt), false);
      const toolNames = body.tools.map((tool) => tool.function.name);
      assert.ok(toolNames.includes('http_request'));
      assert.ok(toolNames.includes('verify_finding'));
      assert.ok(toolNames.includes('propose_intent'));
      assert.ok(toolNames.includes('complete_intent'));
    }

    const state = JSON.parse(await readFile(statePath, 'utf8'));
    assert.equal(state.engine, 'web');
    assert.equal(state.status, 'completed');

    const routes = state.steps.recon;
    assert.ok(
      routes.findings.some(
        (finding) => finding.source === 'recon' && finding.synthetic === false
      )
    );

    const proof = state.steps.proof;
    assert.ok(state.graph && typeof state.graph === 'object');
    assert.equal(state.graph.schema, 'revenant.fact-intent-graph.v1');
    assert.ok(proof.summary.includes('AI report summary.'));
    assert.ok(proof.summary.includes('Collected'));
    const aiFindings = proof.findings.filter((finding) => finding.source === 'ai-verified');
    assert.deepEqual(aiFindings, []);
  } finally {
    await fixture.close();
  }
});

test('CLI web engine requires no DEEPSEEK_API_KEY and supports denial/EOF without requests', async () => {
  const fixture = await startLocalHttpsServer();
  try {
    const denied = ioWithInput('n\n', {});
    const deniedCode = await run(
      ['--engine', 'web', '--insecure', fixture.url],
      denied
    );
    assert.equal(deniedCode, 1);
    assert.match(denied.out(), /not approved/i);
    assert.match(denied.out(), /no requests were sent/i);
    assert.equal(fixture.requests.length, 0);

    const eof = ioWithInput(null, {});
    const eofCode = await run(['--engine', 'web', '--insecure', fixture.url], eof);
    assert.equal(eofCode, 1);
    assert.match(eof.out(), /aborted/i);
    assert.match(eof.out(), /no requests were sent/i);
    assert.equal(fixture.requests.length, 0);
  } finally {
    await fixture.close();
  }
});
