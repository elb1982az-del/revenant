import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { Readable, Writable } from 'node:stream';
import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import {
  createAiEngine,
  createAiReportAgent,
  AI_SYSTEM_PROMPT,
  DEFAULT_MAX_TOOL_CALLS,
  AI_HTTP_TIMEOUT_MS,
  AI_MAX_RESPONSE_BYTES,
  AI_MAX_REQUEST_BODY_BYTES,
  AI_MAX_REDIRECTS
} from '../src/web/ai-engine.js';
import { rawRequest } from '../src/web/http.js';
import { run } from '../src/cli.js';

function fakeResponse(payload) {
  const value =
    payload &&
    typeof payload === 'object' &&
    payload.payload !== undefined &&
    Object.keys(payload).length === 1
      ? payload.payload
      : payload;
  return {
    ok: true,
    status: 200,
    async json() {
      return value;
    }
  };
}

function toolCallMessage(toolCalls) {
  return {
    choices: [
      {
        message: {
          role: 'assistant',
          content: null,
          tool_calls: toolCalls
        }
      }
    ]
  };
}

function call(name, args, id = `call_${name}_${Math.random().toString(16).slice(2)}`) {
  return {
    id,
    type: 'function',
    function: { name, arguments: JSON.stringify(args) }
  };
}

function httpCall(url, options = {}, id) {
  return call('http_request', { url, ...options }, id);
}

function completeCall(summary = 'Done.', id) {
  return call('complete_intent', { status: 'done', summary }, id);
}

function lastToolResult(body) {
  const messages = Array.isArray(body?.messages) ? body.messages : [];
  for (let index = messages.length - 1; index >= 0; index -= 1) {
    if (messages[index].role === 'tool') {
      try {
        return JSON.parse(messages[index].content);
      } catch {
        return null;
      }
    }
  }
  return null;
}

async function startVulnerableServer() {
  const requests = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      requests.push({ method: req.method, path: req.url || '/', headers: req.headers, body });
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      const send = (status, headers, payload = '') => {
        const buffer = Buffer.from(payload, 'utf8');
        res.writeHead(status, { 'content-length': buffer.length, ...headers });
        res.end(buffer);
      };
      if (url.pathname === '/') {
        send(200, { 'content-type': 'text/html' }, '<html><body>ok</body></html>');
        return;
      }
      if (url.pathname === '/search') {
        const q = url.searchParams.get('q') ?? '';
        if (q.includes("'")) {
          send(
            500,
            { 'content-type': 'text/html' },
            '<html><body>You have an error in your SQL syntax; check the manual</body></html>'
          );
          return;
        }
        send(200, { 'content-type': 'text/html' }, `<html><body>${q}</body></html>`);
        return;
      }
      if (url.pathname === '/redirect') {
        send(302, { location: '/echo' });
        return;
      }
      if (url.pathname === '/echo') {
        send(
          200,
          { 'content-type': 'application/json', 'set-cookie': 'sid=echo-cookie; Path=/' },
          JSON.stringify({ method: req.method, body })
        );
        return;
      }
      if (url.pathname === '/huge') {
        send(200, { 'content-type': 'text/plain' }, '0123456789abcdefghij');
        return;
      }
      send(404, { 'content-type': 'text/plain' }, 'not found');
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}`,
    requests,
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(resolve);
      })
  };
}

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

function cliIo(input, env = {}, fetchImpl) {
  const stdout = captureStream();
  const stderr = captureStream();
  return {
    stdin: Readable.from(input === null ? [] : [/^\s*(y|yes)\s*$/i.test(String(input)) ? `${String(input).replace(/\r?\n$/, '')}\ny\n` : input]),
    stdout: stdout.stream,
    stderr: stderr.stream,
    env,
    ...(fetchImpl ? { fetchImpl } : {}),
    aiEngineOptions: { listKaliAdaptersImpl: async () => [] },
    out: stdout.text,
    err: stderr.text
  };
}

function webContext(serverUrl) {
  return {
    target: { url: `${serverUrl}/`, origin: serverUrl },
    step: { id: 'report', title: 'Findings and reporting', description: 'Report.' },
    prerequisites: []
  };
}

test('rawRequest allows arbitrary methods/bodies, follows redirects, applies explicit caps, and returns set-cookie', async () => {
  const server = await startVulnerableServer();
  try {
    const response = await rawRequest(`${server.url}/echo`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json', 'x-test': 'yes' },
      body: '{"hello":"world"}'
    });
    assert.equal(response.status, 200);
    assert.match(response.headers['set-cookie'][0], /sid=echo-cookie/);
    assert.deepEqual(JSON.parse(response.body), {
      method: 'PUT',
      body: '{"hello":"world"}'
    });

    const deleted = await rawRequest(`${server.url}/echo`, { method: 'DELETE' });
    assert.equal(deleted.status, 200);
    assert.equal(JSON.parse(deleted.body).method, 'DELETE');

    const redirected = await rawRequest(`${server.url}/redirect`, {
      method: 'GET',
      maxRedirects: 5
    });
    assert.equal(redirected.status, 200);
    assert.match(redirected.body, /"method":"GET"/);

    const truncated = await rawRequest(`${server.url}/huge`, {
      method: 'GET',
      maxBytes: 10
    });
    assert.equal(truncated.body, '0123456789');

    const largeBody = 'x'.repeat(64 * 1024 + 1);
    const large = await rawRequest(`${server.url}/echo`, {
      method: 'POST',
      body: largeBody
    });
    assert.equal(large.status, 200);
    assert.equal(JSON.parse(large.body).body, largeBody);

    await assert.rejects(
      () =>
        rawRequest(`${server.url}/echo`, {
          method: 'POST',
          body: largeBody,
          maxBodyBytes: 1024
        }),
      /maximum size/i
    );
  } finally {
    await server.close();
  }
});

test('AI report agent runs the shared graph worker with strict verification against a local HTTP server', async () => {
  const server = await startVulnerableServer();
  try {
    const fetchCalls = [];
    const fetchImpl = async (_url, options) => {
      const body = JSON.parse(options.body);
      fetchCalls.push(body);
      if (fetchCalls.length === 1) {
        return fakeResponse(
          toolCallMessage([
            call('verify_finding', {
              finding: {
                title: 'SQL injection in search parameter',
                severity: 'high',
                description: 'A single quote triggers a database syntax error.',
                evidence: 'HTTP 500 SQL syntax error'
              },
              request: {
                method: 'GET',
                url: `${server.url}/search?q=${encodeURIComponent("'")}`
              },
              proof: { type: 'body-includes', snippet: 'SQL syntax', status: 500 }
            })
          ])
        );
      }
      if (fetchCalls.length === 2) {
        const context = JSON.parse(
          body.messages.find((message) => message.role === 'user').content
        );
        return fakeResponse(
          toolCallMessage([
            call('prove_goal', {
              goal: context.goal,
              summary: 'Confirmed SQL injection via two raw requests.',
              factIds: context.facts.map((fact) => fact.id)
            })
          ])
        );
      }
      throw new Error('unexpected extra model call');
    };
    const agent = createAiEngine({
      apiKey: 'test-key-not-real',
      fetchImpl,
      workers: 1,
      reconSeed: false,
      webChecks: false,
      authDiff: false,
      listKaliAdaptersImpl: async () => [],
      env: {}
    });
    const result = await agent(webContext(server.url));
    assert.match(result.summary, /SQL injection/i);
    assert.equal(result.findings.length, 1);
    const finding = result.findings[0];
    assert.equal(finding.source, 'ai-verified');
    assert.equal(finding.verified, true);
    assert.equal(finding.synthetic, false);
    assert.equal(finding.confirmation, undefined);
    assert.equal(finding.confirmed, true);
    assert.equal(finding.severity, 'high');
    assert.equal(finding.verification.attempts, 2);
    assert.equal(finding.verification.reproduced, true);
    assert.equal(finding.verification.raw.first.response.status, 500);
    assert.equal(finding.verification.raw.second.response.status, 500);
    assert.equal(result.verifications.length, 1);
    assert.equal(result.verifications[0].findingId, finding.id);
    assert.equal(result.graph.facts.length, 1);
    assert.equal(
      server.requests.filter((request) => request.path.startsWith('/search?q=')).length,
      2
    );

    assert.equal(fetchCalls.length, 2);
    assert.equal(result.telemetry.stopReason, 'goal_reached');
    const probeContext = JSON.parse(
      fetchCalls[1].messages.find((message) => message.role === 'user').content
    );
    assert.match(probeContext.currentIntent.title, /^Fingerprint probe:/);
    assert.equal(fetchCalls[0].messages[0].role, 'system');
    assert.equal(fetchCalls[0].messages[0].content, AI_SYSTEM_PROMPT);
    const firstContext = JSON.parse(
      fetchCalls[0].messages.find((message) => message.role === 'user').content
    );
    assert.equal(firstContext.target.url, `${server.url}/`);
    assert.equal(firstContext.workerId, 'worker-1');
    assert.ok(firstContext.currentIntent);
    assert.ok(Array.isArray(firstContext.runtimeArsenal));
    const toolNames = fetchCalls[0].tools.map((tool) => tool.function.name);
    assert.ok(toolNames.includes('http_request'));
    assert.ok(toolNames.includes('verify_finding'));
    assert.ok(toolNames.includes('propose_intent'));
    assert.ok(toolNames.includes('complete_intent'));
  } finally {
    await server.close();
  }
});

test('AI graph loop stops at maxToolCalls and supports REVENANT_AI_MAX_TOOLS', async () => {
  let fetchCalls = 0;
  let toolCalls = 0;
  const fetchImpl = async () => {
    fetchCalls += 1;
    return fakeResponse({
      payload: toolCallMessage([httpCall('https://example.test/')])
    });
  };
  const httpRequestImpl = async () => {
    toolCalls += 1;
    return { status: 200, headers: {}, body: 'ok' };
  };

  const agent = createAiReportAgent({
    apiKey: 'test-key',
    fetchImpl,
    httpRequestImpl,
    maxToolCalls: 2,
    workers: 1,
    listKaliAdaptersImpl: async () => [],
    env: {}
  });
  const result = await agent(webContext('https://example.test'));
  assert.equal(toolCalls, 2);
  assert.equal(fetchCalls, 2);
  assert.deepEqual(result.findings, []);
  assert.match(result.summary, /maximum of 2 tool call/i);
  assert.equal(result.graph.intents[0].status, 'done');

  let envToolCalls = 0;
  const envAgent = createAiReportAgent({
    apiKey: 'test-key',
    env: { REVENANT_AI_MAX_TOOLS: '1' },
    fetchImpl,
    workers: 1,
    listKaliAdaptersImpl: async () => [],
    httpRequestImpl: async () => {
      envToolCalls += 1;
      return { status: 200, headers: {}, body: 'ok' };
    }
  });
  await envAgent(webContext('https://example.test'));
  assert.equal(envToolCalls, 1);
});

test('AI report agent defaults to unlimited operational limits and supports overrides', async () => {
  assert.equal(DEFAULT_MAX_TOOL_CALLS, Infinity);
  assert.equal(AI_HTTP_TIMEOUT_MS, 0);
  assert.equal(AI_MAX_RESPONSE_BYTES, Infinity);
  assert.equal(AI_MAX_REQUEST_BODY_BYTES, Infinity);
  assert.equal(AI_MAX_REDIRECTS, Infinity);

  const captured = [];
  const httpRequestImpl = async (_url, options) => {
    captured.push(options);
    return { status: 200, headers: {}, body: 'ok' };
  };
  let callCount = 0;
  const usage = { prompt_tokens: 60, completion_tokens: 40, total_tokens: 100 };
  const fetchImpl = async () => {
    callCount += 1;
    if (callCount === 1) {
      return fakeResponse({ ...toolCallMessage([httpCall('https://example.test/')]), usage });
    }
    return fakeResponse({ ...toolCallMessage([completeCall('Done.')]), usage });
  };

  const agent = createAiReportAgent({
    apiKey: 'test-key',
    fetchImpl,
    httpRequestImpl,
    workers: 1,
    listKaliAdaptersImpl: async () => [],
    env: { REVENANT_AI_TOKEN_BUDGET: '150' }
  });
  await agent(webContext('https://example.test'));
  assert.equal(captured.length, 1);
  assert.equal(captured[0].timeoutMs, 0);
  assert.equal(captured[0].maxBytes, Infinity);
  assert.equal(captured[0].maxBodyBytes, Infinity);
  assert.equal(captured[0].maxRedirects, Infinity);

  let envCallCount = 0;
  const envAgent = createAiReportAgent({
    apiKey: 'test-key',
    env: {
      REVENANT_AI_TIMEOUT_MS: '12345',
      REVENANT_AI_MAX_RESPONSE_BYTES: '999999',
      REVENANT_AI_MAX_BODY_BYTES: '22222',
      REVENANT_AI_MAX_REDIRECTS: '3',
      REVENANT_AI_TOKEN_BUDGET: '150'
    },
    fetchImpl: async () => {
      envCallCount += 1;
      if (envCallCount === 1) {
        return fakeResponse({ ...toolCallMessage([httpCall('https://example.test/')]), usage });
      }
      return fakeResponse({ ...toolCallMessage([completeCall('Done.')]), usage });
    },
    httpRequestImpl,
    workers: 1,
    listKaliAdaptersImpl: async () => []
  });
  await envAgent(webContext('https://example.test'));
  assert.equal(captured[1].timeoutMs, 12345);
  assert.equal(captured[1].maxBytes, 999999);
  assert.equal(captured[1].maxBodyBytes, 22222);
  assert.equal(captured[1].maxRedirects, 3);
});

test('AI engine routes step uses discovery with non-synthetic findings and other steps use dummy fallback', async () => {
  const server = await startVulnerableServer();
  try {
    let reportCalls = 0;
    const agent = createAiEngine({
      apiKey: 'test-key',
      fetchImpl: async () => {
        reportCalls += 1;
        return fakeResponse({
          payload: toolCallMessage([completeCall('Done.')])
        });
      },
      workers: 1,
      listKaliAdaptersImpl: async () => [],
      env: {}
    });
    const routes = await agent({
      target: { url: `${server.url}/`, origin: server.url },
      step: { id: 'routes', title: 'Route and asset inventory' },
      prerequisites: []
    });
    assert.ok(routes.findings.length > 0);
    assert.ok(routes.findings.every((finding) => finding.synthetic === false));
    assert.ok(
      routes.findings.some(
        (finding) => finding.kind === 'page' || finding.kind === 'input-surface'
      )
    );
    assert.equal(reportCalls, 0);

    const scope = await agent({
      target: { url: `${server.url}/`, origin: server.url },
      step: { id: 'scope', title: 'Scope' },
      prerequisites: []
    });
    assert.ok(scope.findings.every((finding) => finding.synthetic === true));
  } finally {
    await server.close();
  }
});

test('host targets need no API key and use network recon/report without calling the model', async () => {
  const target = { kind: 'host', host: '192.0.2.10', port: null, cidr: null, raw: '192.0.2.10' };
  const finding = {
    id: 'net-port-test',
    title: 'Open 443/tcp https',
    severity: 'info',
    description: 'Observed open port.',
    evidence: '443/tcp open https',
    synthetic: false,
    source: 'network'
  };
  const calls = [];
  let fetchCalls = 0;
  const agent = createAiEngine({
    apiKey: '',
    fetchImpl: async () => {
      fetchCalls += 1;
      throw new Error('host path must not call the model');
    },
    networkReconAgent: async (context) => {
      calls.push(`routes:${context.step.id}`);
      return { summary: 'Host recon complete.', findings: [finding] };
    },
    networkReportAgent: async (context) => {
      calls.push(`report:${context.step.id}`);
      return { summary: 'Host report complete.', findings: [finding] };
    }
  });
  const routes = await agent({ target, step: { id: 'routes' }, prerequisites: [] });
  const report = await agent({
    target,
    step: { id: 'report' },
    prerequisites: [{ id: 'routes', title: 'Routes', summary: 'Host recon complete.', findings: [finding] }]
  });
  assert.equal(routes.findings.length, 1);
  assert.equal(report.findings.length, 1);
  assert.equal(report.summary, 'Host report complete.');
  assert.deepEqual(calls, ['routes:routes', 'report:report']);
  assert.equal(fetchCalls, 0);
});

test('CLI default engine is ai, --engine deepseek runs the graph loop, and missing key exits 2 after approval', async () => {
  const server = await startVulnerableServer();
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-cli-ai-'));
  try {
    const makeFetch = () => {
      let phase = 0;
      return async (_url, options) => {
        const body = JSON.parse(options.body);
        phase += 1;
        if (phase === 1) {
          return fakeResponse(
            toolCallMessage([
              call('verify_finding', {
                finding: {
                  title: 'SQL error on quote input',
                  severity: 'high',
                  description: 'Quote triggered SQL error.'
                },
                request: {
                  method: 'GET',
                  url: `${server.url}/search?q=${encodeURIComponent("'")}`
                },
                proof: { type: 'body-includes', snippet: 'SQL syntax', status: 500 }
              })
            ])
          );
        }
        const toolResult = lastToolResult(body);
        assert.equal(toolResult.verified, true);
        return fakeResponse(
          toolCallMessage([completeCall('Observed SQL error.')])
        );
      };
    };

    const defaultStatePath = path.join(dir, 'default-ai-state.json');
    const defaultIo = cliIo(
      'y\n',
      { DEEPSEEK_API_KEY: 'test-key' },
      makeFetch()
    );
    const defaultCode = await run(
      ['--state', defaultStatePath, server.url],
      defaultIo
    );
    assert.equal(defaultCode, 0, defaultIo.err());
    assert.match(defaultIo.out(), /engine=ai/);
    const defaultState = JSON.parse(await readFile(defaultStatePath, 'utf8'));
    assert.equal(defaultState.engine, 'ai');
    assert.equal(defaultState.status, 'completed');
    assert.ok(defaultState.graph.facts.length >= 1);
    const aiStepId = defaultState.steps.proof ? 'proof' : 'report';
    const aiFindings = defaultState.steps[aiStepId].findings.filter(
      (finding) => finding.source === 'ai-verified'
    );
    assert.ok(aiFindings.length >= 1);
    assert.ok(aiFindings.every((finding) => finding.synthetic === false));
    assert.ok(aiFindings.every((finding) => finding.verified === true));

    const deepseekStatePath = path.join(dir, 'deepseek-state.json');
    const deepseekIo = cliIo(
      'y\n',
      { DEEPSEEK_API_KEY: 'test-key' },
      makeFetch()
    );
    const deepseekCode = await run(
      [
        '--engine',
        'deepseek',
        '--state',
        deepseekStatePath,
        server.url
      ],
      deepseekIo
    );
    assert.equal(deepseekCode, 0, deepseekIo.err());
    assert.match(deepseekIo.out(), /engine=deepseek/);
    const deepseekState = JSON.parse(await readFile(deepseekStatePath, 'utf8'));
    assert.equal(deepseekState.engine, 'deepseek');
    assert.equal(deepseekState.status, 'completed');

    const missingKeyIo = cliIo('y\n', {});
    const missingKeyCode = await run(['https://example.test'], missingKeyIo);
    assert.equal(missingKeyCode, 2);
    assert.match(missingKeyIo.err(), /DEEPSEEK_API_KEY/);
  } finally {
    await server.close();
  }
});

test('AI graph tool calls run concurrently, preserve result ordering, redact trace secrets, and keep trace bounded', async () => {
  let active = 0;
  let maxActive = 0;
  const order = [];
  const httpRequestImpl = async (url) => {
    active += 1;
    maxActive = Math.max(maxActive, active);
    const pathname = new URL(url).pathname;
    order.push(`start:${pathname}`);
    await new Promise((resolve) =>
      setTimeout(resolve, pathname.includes('slow') ? 30 : 5)
    );
    active -= 1;
    order.push(`end:${pathname}`);
    return {
      status: 200,
      headers: {},
      body: `ok password=supersecret ${pathname}`
    };
  };
  let fetchCalls = 0;
  const usage = { prompt_tokens: 60, completion_tokens: 40, total_tokens: 100 };
  const fetchImpl = async (_url, options) => {
    const body = JSON.parse(options.body);
    fetchCalls += 1;
    if (fetchCalls === 1) {
      return fakeResponse({
        ...toolCallMessage([
          httpCall('/slow?password=supersecret', {
            method: 'GET',
            headers: { Authorization: 'Bearer topsecret-token' }
          }, 'call_slow'),
          httpCall('/fast', { method: 'GET' }, 'call_fast')
        ]),
        usage
      });
    }
    const toolMessages = body.messages.filter((message) => message.role === 'tool');
    assert.equal(toolMessages.length, 2);
    assert.deepEqual(
      toolMessages.map((message) => message.tool_call_id),
      ['call_slow', 'call_fast']
    );
    assert.deepEqual(
      toolMessages.map((message) => JSON.parse(message.content).body.includes('/slow')),
      [true, false]
    );
    return fakeResponse({ ...toolCallMessage([completeCall('Parallel probes completed.')]), usage });
  };

  const agent = createAiReportAgent({
    apiKey: 'test-key',
    fetchImpl,
    httpRequestImpl,
    toolConcurrency: 2,
    tokenBudget: 150,
    maxToolCalls: 3,
    workers: 1,
    listKaliAdaptersImpl: async () => [],
    env: {}
  });
  const result = await agent(webContext('https://example.test'));

  assert.equal(maxActive, 2);
  assert.deepEqual(order, [
    'start:/slow',
    'start:/fast',
    'end:/fast',
    'end:/slow'
  ]);
  assert.equal(result.telemetry.toolCalls, 2);
  assert.equal(result.telemetry.iterations, 2);
  const callEntry = result.aiTrace.find((entry) => entry.type === 'tool_call');
  const resultEntry = result.aiTrace.find((entry) => entry.type === 'tool_result');
  assert.ok(callEntry);
  assert.equal(callEntry.tool, 'http_request');
  assert.equal(callEntry.args.includes('supersecret'), false);
  assert.equal(callEntry.args.includes('topsecret-token'), false);
  assert.match(callEntry.args, /\[REDACTED\]/);
  assert.ok(resultEntry);
  assert.equal(resultEntry.resultPreview.includes('supersecret'), false);
  assert.ok(resultEntry.resultPreview.length <= 300);

  let manyFetchCalls = 0;
  const manyAgent = createAiReportAgent({
    apiKey: 'test-key',
    fetchImpl: async () => {
      manyFetchCalls += 1;
      if (manyFetchCalls === 1) {
        const calls = Array.from({ length: 110 }, (_, index) =>
          httpCall(`https://example.test/${index}`, {}, `call_${index}`)
        );
        return fakeResponse({ ...toolCallMessage(calls), usage });
      }
      return fakeResponse({ ...toolCallMessage([completeCall('Many calls done.')]), usage });
    },
    httpRequestImpl: async () => ({ status: 200, headers: {}, body: 'ok' }),
    tokenBudget: 150,
    workers: 1,
    listKaliAdaptersImpl: async () => [],
    env: {}
  });
  const many = await manyAgent(webContext('https://example.test'));
  assert.equal(many.telemetry.toolCalls, 110);
  assert.equal(many.aiTrace.length, 200);
  assert.ok(many.aiTrace.some((entry) => entry.type === 'tool_result'));
});
