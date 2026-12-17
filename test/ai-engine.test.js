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

function fakeResponse({ ok = true, status = 200, payload }) {
  return {
    ok,
    status,
    async json() {
      return payload;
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

function finishCall(summary, findings) {
  return {
    id: `call_finish_${Math.random().toString(16).slice(2)}`,
    type: 'function',
    function: {
      name: 'finish_scan',
      arguments: JSON.stringify({ summary, findings })
    }
  };
}

function httpCall(url, options = {}) {
  return {
    id: `call_http_${Math.random().toString(16).slice(2)}`,
    type: 'function',
    function: {
      name: 'http_request',
      arguments: JSON.stringify({ url, ...options })
    }
  };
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
        send(
          200,
          { 'content-type': 'text/html; charset=utf-8' },
          '<!doctype html><html><body><a href="/search?q=test">Search</a><form action="/search"><input name="q"></form></body></html>'
        );
        return;
      }

      if (url.pathname === '/search') {
        const q = url.searchParams.get('q') ?? '';
        if (q.includes("'")) {
          send(
            500,
            { 'content-type': 'text/html; charset=utf-8' },
            '<html><body>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version</body></html>'
          );
          return;
        }
        send(
          200,
          { 'content-type': 'text/html; charset=utf-8' },
          `<html><body><h1>Results for ${q}</h1></body></html>`
        );
        return;
      }

      if (url.pathname === '/.env') {
        send(
          200,
          {
            'content-type': 'text/plain; charset=utf-8',
            'set-cookie': 'session=top-secret-cookie; Path=/'
          },
          'SECRET_KEY=super-secret-env-value\nDB_PASSWORD=db-password-value\n'
        );
        return;
      }

      if (url.pathname === '/redirect') {
        send(302, { location: '/echo' });
        return;
      }

      if (url.pathname === '/echo') {
        send(
          200,
          {
            'content-type': 'application/json',
            'set-cookie': 'sid=echo-cookie; Path=/'
          },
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
    stdin: Readable.from(input === null ? [] : [input]),
    stdout: stdout.stream,
    stderr: stderr.stream,
    env,
    ...(fetchImpl ? { fetchImpl } : {}),
    out: stdout.text,
    err: stderr.text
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

test('AI agent runs real tool loop against local HTTP server and returns observed non-synthetic finding', async () => {
  const server = await startVulnerableServer();
  try {
    const fetchCalls = [];
    const fetchImpl = async (url, options) => {
      const body = JSON.parse(options.body);
      fetchCalls.push({ url, options, body });
      if (fetchCalls.length === 1) {
        const tool = httpCall(`${server.url}/search?q=${encodeURIComponent("'")}`, {
          method: 'GET'
        });
        return fakeResponse({ payload: toolCallMessage([tool]) });
      }
      const toolMessage = [...body.messages]
        .reverse()
        .find((message) => message.role === 'tool');
      assert.ok(toolMessage, 'tool result must be fed back to the model');
      const toolResult = JSON.parse(toolMessage.content);
      assert.equal(toolResult.status, 500);
      assert.match(toolResult.body, /SQL syntax/i);
      return fakeResponse({
        payload: toolCallMessage([
          finishCall('Confirmed error-based SQL injection in /search.', [
            {
              title: 'SQL injection in search parameter',
              severity: 'high',
              description: 'A single quote triggers a database syntax error.',
              evidence: `HTTP ${toolResult.status} from GET ${server.url}/search?q=%27; body: ${toolResult.body}`,
              url: `${server.url}/search?q=%27`,
              method: 'GET',
              status: toolResult.status,
              verified: true
            }
          ])
        ])
      });
    };

    const agent = createAiEngine({
      apiKey: 'test-key-not-real',
      fetchImpl,
      maxToolCalls: 10
    });
    const context = {
      target: { url: `${server.url}/`, origin: server.url },
      step: { id: 'report', title: 'Findings and reporting', description: 'Report.' },
      prerequisites: [
        {
          id: 'routes',
          title: 'Route and asset inventory',
          summary: 'Discovered search input.',
          findings: [
            {
              id: 'scan-surface-1',
              kind: 'input-surface',
              title: 'GET input surface /search',
              url: `${server.url}/search?q=test`,
              method: 'GET',
              params: ['q'],
              synthetic: false,
              source: 'scan',
              evidence: 'GET query parameter discovered.'
            }
          ]
        }
      ]
    };

    const result = await agent(context);

    assert.equal(typeof result.summary, 'string');
    assert.match(result.summary, /SQL injection/i);
    assert.deepEqual(result.verifications, []);
    assert.equal(result.findings.length, 1);
    const finding = result.findings[0];
    assert.match(finding.id, /^ai-/);
    assert.equal(finding.category, 'exploit');
    assert.equal(finding.kind, 'confirmed');
    assert.equal(finding.synthetic, false);
    assert.equal(finding.source, 'ai');
    assert.equal(finding.confirmed, true);
    assert.equal(finding.verified, null);
    assert.equal(finding.verification, null);
    assert.equal(finding.severity, 'high');
    assert.match(finding.evidence, /HTTP 500/);
    assert.match(finding.evidence, /SQL syntax/i);

    assert.ok(server.requests.some((request) => request.path.startsWith('/search?q=')));
    assert.equal(fetchCalls.length, 2);
    assert.equal(fetchCalls[0].url, 'https://api.deepseek.com/chat/completions');
    assert.equal(
      fetchCalls[0].options.headers.Authorization,
      'Bearer test-key-not-real'
    );
    const systemMessage = fetchCalls[0].body.messages[0];
    assert.equal(systemMessage.role, 'system');
    assert.ok(systemMessage.content.includes(AI_SYSTEM_PROMPT.split(' Explore ')[0]));
    assert.match(systemMessage.content, /autonomous web application security assessment agent/i);
    assert.match(systemMessage.content, /Do not mark findings synthetic/i);
    assert.match(systemMessage.content, /finish_scan/);
    assert.equal(/planning-only/i.test(systemMessage.content), false);
    const toolNames = fetchCalls[0].body.tools.map((tool) => tool.function.name);
    assert.ok(toolNames.includes('http_request'));
    assert.ok(toolNames.includes('finish_scan'));

    const secondMessages = fetchCalls[1].body.messages;
    assert.ok(secondMessages.some((message) => message.role === 'assistant' && message.tool_calls));
    const secondToolMessage = secondMessages.find((message) => message.role === 'tool');
    assert.equal(secondToolMessage.tool_call_id, secondMessages.find((m) => m.tool_calls).tool_calls[0].id);
    assert.match(secondToolMessage.content, /SQL syntax/i);
    assert.ok(fetchCalls[0].body.messages[1].content.includes(`${server.url}/search?q=test`));
  } finally {
    await server.close();
  }
});

test('AI loop executes multiple requests, stores exact evidence, and defaults invalid severity to medium', async () => {
  const server = await startVulnerableServer();
  try {
    const fetchCalls = [];
    const fetchImpl = async (_url, options) => {
      const body = JSON.parse(options.body);
      fetchCalls.push(body);
      if (fetchCalls.length === 1) {
        return fakeResponse({
          payload: toolCallMessage([
            httpCall(`/search?q=${encodeURIComponent('<svg/onload=alert(1)>')}`),
            httpCall('/.env')
          ])
        });
      }
      const toolMessages = body.messages.filter((message) => message.role === 'tool');
      const xss = JSON.parse(toolMessages[0].content);
      const env = JSON.parse(toolMessages[1].content);
      assert.equal(xss.status, 200);
      assert.match(xss.body, /<svg\/onload=alert\(1\)>/);
      assert.ok(xss.body.includes('<h1>Results for <svg/onload=alert(1)></h1>'));
      assert.equal(env.status, 200);
      assert.equal(env.headers['set-cookie'][0], 'session=top-secret-cookie; Path=/');
      return fakeResponse({
        payload: toolCallMessage([
          finishCall('Found reflected XSS and an exposed .env file.', [
            {
              title: 'Reflected XSS in q',
              severity: 'not-a-severity',
              description: 'Query parameter reflected unescaped.',
              evidence: `HTTP ${xss.status}; body: ${xss.body}`,
              url: `${server.url}/search?q=x`,
              method: 'GET',
              status: xss.status
            },
            {
              title: 'Exposed .env file',
              severity: 'HIGH',
              description: 'Environment file is public.',
              evidence: JSON.stringify({
                status: env.status,
                headers: env.headers,
                body: env.body
              }),
              url: `${server.url}/.env`,
              method: 'GET',
              status: env.status
            }
          ])
        ])
      });
    };

    const agent = createAiEngine({ apiKey: 'test-key', fetchImpl });
    const result = await agent({
      target: { url: `${server.url}/`, origin: server.url },
      step: { id: 'report' },
      prerequisites: []
    });

    assert.equal(result.findings.length, 2);
    const [xssFinding, envFinding] = result.findings;
    assert.equal(xssFinding.severity, 'medium');
    assert.match(xssFinding.evidence, /svg\/onload/);
    assert.equal(envFinding.severity, 'high');
    assert.equal(envFinding.evidence.includes('[REDACTED]'), false);
    assert.ok(envFinding.evidence.includes('top-secret-cookie'));
    assert.ok(envFinding.evidence.includes('super-secret-env-value'));
    assert.ok(envFinding.evidence.includes('db-password-value'));
  } finally {
    await server.close();
  }
});

test('AI http_request allows arbitrary non-loopback and cross-origin URLs and resolves relative paths', async () => {
  const toolRequests = [];
  const httpRequestImpl = async (url, options) => {
    toolRequests.push({ url, options });
    return {
      status: 200,
      headers: { 'set-cookie': 'session=remote-cookie; Path=/' },
      body: `ok:${url}`
    };
  };
  let fetchCount = 0;
  const fetchImpl = async () => {
    fetchCount += 1;
    if (fetchCount === 1) {
      return fakeResponse({
        payload: toolCallMessage([
          httpCall('https://203.0.113.25:8443/api/items?x=1', {
            method: 'PATCH',
            headers: { 'x-probe': '1' },
            body: '{"a":1}'
          }),
          httpCall('/relative/path?y=2', { method: 'DELETE' })
        ])
      });
    }
    return fakeResponse({
      payload: toolCallMessage([
        finishCall('Non-loopback probe completed.', [
          {
            title: 'Remote endpoint observed',
            severity: 'low',
            description: 'Non-loopback URL was requested.',
            evidence: 'HTTP 200 from https://203.0.113.25:8443/api/items?x=1',
            url: 'https://203.0.113.25:8443/api/items?x=1',
            method: 'PATCH',
            status: 200
          }
        ])
      ])
    });
  };

  const agent = createAiEngine({
    apiKey: 'test-key',
    fetchImpl,
    httpRequestImpl
  });
  const result = await agent({
    target: {
      url: 'https://example.test/starting-point',
      origin: 'https://example.test'
    },
    step: { id: 'report' },
    prerequisites: []
  });

  assert.equal(toolRequests.length, 2);
  assert.equal(toolRequests[0].url, 'https://203.0.113.25:8443/api/items?x=1');
  assert.equal(toolRequests[0].options.method, 'PATCH');
  assert.equal(toolRequests[0].options.headers['x-probe'], '1');
  assert.equal(toolRequests[0].options.body, '{"a":1}');
  assert.equal(toolRequests[1].url, 'https://example.test/relative/path?y=2');
  assert.equal(toolRequests[1].options.method, 'DELETE');
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].synthetic, false);
  assert.equal(result.findings[0].source, 'ai');
});

test('AI loop stops at maxToolCalls and supports REVENANT_AI_MAX_TOOLS', async () => {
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
    maxToolCalls: 2
  });
  const result = await agent({
    target: { url: 'https://example.test/', origin: 'https://example.test' },
    step: { id: 'report' },
    prerequisites: []
  });
  assert.equal(toolCalls, 2);
  assert.equal(fetchCalls, 3);
  assert.deepEqual(result.findings, []);
  assert.match(result.summary, /maximum of 2 tool call/i);

  let envToolCalls = 0;
  const envAgent = createAiReportAgent({
    apiKey: 'test-key',
    env: { REVENANT_AI_MAX_TOOLS: '1' },
    fetchImpl,
    httpRequestImpl: async () => {
      envToolCalls += 1;
      return { status: 200, headers: {}, body: 'ok' };
    }
  });
  await envAgent({
    target: { url: 'https://example.test/', origin: 'https://example.test' },
    step: { id: 'report' },
    prerequisites: []
  });
  assert.equal(envToolCalls, 1);
});

test('AI loop has no default tool-call cap and runs until finish_scan', async () => {
  let fetchCalls = 0;
  let httpCalls = 0;
  const fetchImpl = async () => {
    fetchCalls += 1;
    if (fetchCalls <= 205) {
      return fakeResponse({
        payload: toolCallMessage([httpCall(`https://example.test/${fetchCalls}`)])
      });
    }
    return fakeResponse({
      payload: toolCallMessage([
        finishCall('Completed after many iterations.', [
          {
            title: 'Observed issue after many probes',
            severity: 'medium',
            description: 'Confirmed after a long tool loop.',
            evidence: 'HTTP 200 observed on final probe.'
          }
        ])
      ])
    });
  };
  const agent = createAiReportAgent({
    apiKey: 'test-key',
    fetchImpl,
    httpRequestImpl: async () => {
      httpCalls += 1;
      return { status: 200, headers: {}, body: 'ok' };
    }
  });
  const result = await agent({
    target: { url: 'https://example.test/', origin: 'https://example.test' },
    step: { id: 'report' },
    prerequisites: []
  });
  assert.equal(httpCalls, 205);
  assert.equal(fetchCalls, 206);
  assert.equal(result.findings.length, 1);
  assert.equal(result.summary, 'Completed after many iterations.');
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
  const fetchImpl = async () => {
    callCount += 1;
    if (callCount === 1) {
      return fakeResponse({
        payload: toolCallMessage([httpCall('https://example.test/')])
      });
    }
    return fakeResponse({
      payload: toolCallMessage([finishCall('Done.', [])])
    });
  };

  const agent = createAiReportAgent({
    apiKey: 'test-key',
    fetchImpl,
    httpRequestImpl
  });
  await agent({
    target: { url: 'https://example.test/', origin: 'https://example.test' },
    step: { id: 'report' },
    prerequisites: []
  });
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
      REVENANT_AI_MAX_REDIRECTS: '3'
    },
    fetchImpl: async () => {
      envCallCount += 1;
      if (envCallCount === 1) {
        return fakeResponse({
          payload: toolCallMessage([httpCall('https://example.test/')])
        });
      }
      return fakeResponse({
        payload: toolCallMessage([finishCall('Done.', [])])
      });
    },
    httpRequestImpl
  });
  await envAgent({
    target: { url: 'https://example.test/', origin: 'https://example.test' },
    step: { id: 'report' },
    prerequisites: []
  });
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
          payload: toolCallMessage([finishCall('Done.', [])])
        });
      }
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

test('CLI default engine is ai, --engine ai works, and explicit deepseek runs the autonomous tool loop with --insecure', async () => {
  const server = await startVulnerableServer();
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-cli-ai-'));
  try {
    let callCount = 0;
    const makeFetch = () => async (_url, options) => {
      const body = JSON.parse(options.body);
      callCount += 1;
      if (
        body.tools &&
        body.messages.some((message) => message.role === 'tool')
      ) {
        const toolMessage = [...body.messages]
          .reverse()
          .find((message) => message.role === 'tool');
        const parsed = JSON.parse(toolMessage.content);
        return fakeResponse({
          payload: toolCallMessage([
            finishCall('Observed SQL error.', [
              {
                title: 'SQL error on quote input',
                severity: 'high',
                description: 'Quote triggered SQL error.',
                evidence: `HTTP ${parsed.status}; ${parsed.body.slice(0, 120)}`,
                url: `${server.url}/search?q=%27`,
                method: 'GET',
                status: parsed.status
              }
            ])
          ])
        });
      }
      return fakeResponse({
        payload: toolCallMessage([
          httpCall(`${server.url}/search?q=${encodeURIComponent("'")}`)
        ])
      });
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
    assert.equal(defaultState.steps.routes.findings.every((f) => f.synthetic === false), true);
    const aiFindings = defaultState.steps.report.findings.filter(
      (finding) => finding.source === 'ai'
    );
    assert.ok(aiFindings.length >= 1);
    assert.ok(aiFindings.every((finding) => finding.synthetic === false));

    const explicitStatePath = path.join(dir, 'explicit-ai-state.json');
    const explicitIo = cliIo(
      'y\n',
      { DEEPSEEK_API_KEY: 'test-key' },
      async () =>
        fakeResponse({
          payload: toolCallMessage([
            finishCall('Explicit ai completed.', [])
          ])
        })
    );
    const explicitCode = await run(
      [
        '--engine',
        'ai',
        '--insecure',
        '--state',
        explicitStatePath,
        server.url
      ],
      explicitIo
    );
    assert.equal(explicitCode, 0, explicitIo.err());
    const explicitState = JSON.parse(await readFile(explicitStatePath, 'utf8'));
    assert.equal(explicitState.engine, 'ai');
    assert.equal(explicitState.status, 'completed');

    const missingKeyIo = cliIo('y\n', {});
    const missingKeyCode = await run(['https://example.test'], missingKeyIo);
    assert.equal(missingKeyCode, 2);
    assert.match(missingKeyIo.err(), /DEEPSEEK_API_KEY/);

    const deepseekFetchBodies = [];
    const deepseekFetch = async (_url, options) => {
      const body = JSON.parse(options.body);
      deepseekFetchBodies.push(body);
      if (body.messages.some((message) => message.role === 'tool')) {
        const toolMessage = [...body.messages]
          .reverse()
          .find((message) => message.role === 'tool');
        const parsed = JSON.parse(toolMessage.content);
        return fakeResponse({
          payload: toolCallMessage([
            finishCall('Observed SQL error via deepseek.', [
              {
                title: 'SQL error via deepseek',
                severity: 'high',
                description: 'Quote triggered SQL error.',
                evidence: `HTTP ${parsed.status}; ${parsed.body.slice(0, 120)}`,
                url: `${server.url}/search?q=%27`,
                method: 'GET',
                status: parsed.status
              }
            ])
          ])
        });
      }
      return fakeResponse({
        payload: toolCallMessage([
          httpCall(`${server.url}/search?q=${encodeURIComponent("'")}`)
        ])
      });
    };
    const explicitDeepSeekIo = cliIo(
      'y\n',
      { DEEPSEEK_API_KEY: 'test-key' },
      deepseekFetch
    );
    const deepseekStatePath = path.join(dir, 'deepseek-state.json');
    const deepseekCode = await run(
      [
        '--engine',
        'deepseek',
        '--insecure',
        '--state',
        deepseekStatePath,
        server.url
      ],
      explicitDeepSeekIo
    );
    assert.equal(deepseekCode, 0, explicitDeepSeekIo.err());
    assert.match(explicitDeepSeekIo.out(), /engine=deepseek/);
    assert.match(
      explicitDeepSeekIo.out(),
      /TLS verification disabled by --insecure/
    );
    const deepseekState = JSON.parse(await readFile(deepseekStatePath, 'utf8'));
    assert.equal(deepseekState.engine, 'deepseek');
    assert.equal(deepseekState.status, 'completed');
    const deepseekAiFindings = deepseekState.steps.report.findings.filter(
      (finding) => finding.source === 'ai'
    );
    assert.ok(deepseekAiFindings.length >= 1);
    assert.ok(deepseekAiFindings.every((finding) => finding.synthetic === false));
    assert.equal(deepseekFetchBodies.length, 2);
    assert.ok(Array.isArray(deepseekFetchBodies[0].tools));
    assert.equal(
      /planning-only/i.test(deepseekFetchBodies[0].messages[0].content),
      false
    );
  } finally {
    await server.close();
  }
});

test('AI loop schedules multiple tool calls concurrently and preserves result ordering', async () => {
  let active = 0;
  let maxActive = 0;
  const order = [];
  const httpRequestImpl = async (url) => {
    active += 1;
    maxActive = Math.max(maxActive, active);
    const pathname = new URL(url).pathname;
    order.push(`start:${pathname}`);
    await new Promise((resolve) =>
      setTimeout(resolve, pathname === '/slow' ? 30 : 5)
    );
    active -= 1;
    order.push(`end:${pathname}`);
    return { status: 200, headers: {}, body: pathname };
  };
  let fetchCalls = 0;
  const fetchImpl = async (_url, options) => {
    const body = JSON.parse(options.body);
    fetchCalls += 1;
    if (fetchCalls === 1) {
      return fakeResponse({
        payload: toolCallMessage([
          {
            id: 'call_slow',
            type: 'function',
            function: {
              name: 'http_request',
              arguments: JSON.stringify({ url: '/slow' })
            }
          },
          {
            id: 'call_fast',
            type: 'function',
            function: {
              name: 'http_request',
              arguments: JSON.stringify({ url: '/fast' })
            }
          }
        ])
      });
    }
    const toolMessages = body.messages.filter((message) => message.role === 'tool');
    assert.deepEqual(
      toolMessages.map((message) => message.tool_call_id),
      ['call_slow', 'call_fast']
    );
    assert.deepEqual(
      toolMessages.map((message) => JSON.parse(message.content).body),
      ['/slow', '/fast']
    );
    return fakeResponse({
      payload: toolCallMessage([
        finishCall('Parallel probes completed.', [
          {
            title: 'Parallel probe observation',
            severity: 'low',
            description: 'Two probes ran concurrently.',
            evidence: 'Both /slow and /fast returned HTTP 200.'
          }
        ])
      ])
    });
  };

  const agent = createAiReportAgent({
    apiKey: 'test-key',
    fetchImpl,
    httpRequestImpl,
    toolConcurrency: 2
  });
  const result = await agent({
    target: { url: 'https://example.test/', origin: 'https://example.test' },
    step: { id: 'report' },
    prerequisites: []
  });

  assert.equal(maxActive, 2);
  assert.deepEqual(order, [
    'start:/slow',
    'start:/fast',
    'end:/fast',
    'end:/slow'
  ]);
  assert.equal(result.findings.length, 1);
  assert.equal(result.telemetry.toolCalls, 2);
  assert.equal(result.telemetry.iterations, 2);
  assert.equal(
    result.aiTrace.filter(
      (entry) => entry.type === 'tool_call' && entry.tool === 'http_request'
    ).length,
    2
  );
  assert.equal(
    result.aiTrace.filter(
      (entry) => entry.type === 'tool_result' && entry.tool === 'http_request'
    ).length,
    2
  );
});

test('AI loop finalizes with forced finish_scan after tool-call budget exhaustion', async () => {
  let fetchCalls = 0;
  const bodies = [];
  const fetchImpl = async (_url, options) => {
    const body = JSON.parse(options.body);
    bodies.push(body);
    fetchCalls += 1;
    if (fetchCalls <= 2) {
      return fakeResponse({
        payload: toolCallMessage([
          httpCall(`https://example.test/probe-${fetchCalls}`)
        ])
      });
    }
    assert.deepEqual(body.tool_choice, {
      type: 'function',
      function: { name: 'finish_scan' }
    });
    assert.match(
      body.messages[body.messages.length - 1].content,
      /finish_scan/
    );
    return fakeResponse({
      payload: toolCallMessage([
        finishCall('Finalized after tool-call budget.', [
          {
            title: 'Budget finalization finding',
            severity: 'medium',
            description: 'Returned by forced finalization call.',
            evidence: 'Forced finish_scan preserved this finding.'
          }
        ])
      ])
    });
  };

  const agent = createAiReportAgent({
    apiKey: 'test-key',
    fetchImpl,
    httpRequestImpl: async () => ({ status: 200, headers: {}, body: 'ok' }),
    maxToolCalls: 2
  });
  const result = await agent({
    target: { url: 'https://example.test/', origin: 'https://example.test' },
    step: { id: 'report' },
    prerequisites: []
  });

  assert.equal(fetchCalls, 3);
  assert.equal(bodies.length, 3);
  assert.equal(result.summary, 'Finalized after tool-call budget.');
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].title, 'Budget finalization finding');
  assert.equal(result.telemetry.finalizationCalled, true);
  assert.equal(result.telemetry.finished, true);
  assert.equal(result.telemetry.toolCalls, 2);
  assert.equal(result.telemetry.iterations, 2);
  assert.ok(
    result.aiTrace.some(
      (entry) =>
        entry.type === 'agent_step' &&
        entry.phase === 'finalization_complete' &&
        entry.handled === true
    )
  );
});

test('AI loop forces finish_scan when the model stops without calling it', async () => {
  let fetchCalls = 0;
  let firstChoice = null;
  let secondChoice = null;
  const fetchImpl = async (_url, options) => {
    const body = JSON.parse(options.body);
    fetchCalls += 1;
    if (fetchCalls === 1) {
      firstChoice = body.tool_choice;
      return fakeResponse({
        payload: {
          choices: [
            {
              message: {
                role: 'assistant',
                content: 'I finished exploring without a tool call.'
              }
            }
          ]
        }
      });
    }
    secondChoice = body.tool_choice;
    return fakeResponse({
      payload: toolCallMessage([
        finishCall('Recovered final summary.', [
          {
            title: 'Recovered finding',
            severity: 'high',
            description: 'Recovered by forced finalization.',
            evidence: 'Forced finish_scan returned this finding.'
          }
        ])
      ])
    });
  };
  const agent = createAiReportAgent({ apiKey: 'test-key', fetchImpl });
  const result = await agent({
    target: { url: 'https://example.test/', origin: 'https://example.test' },
    step: { id: 'report' },
    prerequisites: []
  });

  assert.equal(fetchCalls, 2);
  assert.equal(firstChoice, 'auto');
  assert.deepEqual(secondChoice, {
    type: 'function',
    function: { name: 'finish_scan' }
  });
  assert.equal(result.summary, 'Recovered final summary.');
  assert.equal(result.findings.length, 1);
  assert.equal(result.telemetry.finalizationCalled, true);
});

test('AI trace records redacted steps/tools/results with durations and stays bounded', async () => {
  let fetchCalls = 0;
  const fetchImpl = async (_url, options) => {
    const body = JSON.parse(options.body);
    fetchCalls += 1;
    if (fetchCalls === 1) {
      return fakeResponse({
        payload: toolCallMessage([
          httpCall('https://example.test/?password=supersecret', {
            method: 'GET',
            headers: { Authorization: 'Bearer topsecret-token' }
          })
        ])
      });
    }
    assert.equal(body.messages.length >= 3, true);
    return fakeResponse({
      payload: toolCallMessage([finishCall('Trace recorded.', [])])
    });
  };
  const agent = createAiReportAgent({
    apiKey: 'test-key',
    fetchImpl,
    httpRequestImpl: async () => ({
      status: 200,
      headers: {},
      body: 'ok password=supersecret'
    })
  });
  const result = await agent({
    target: { url: 'https://example.test/', origin: 'https://example.test' },
    step: { id: 'report' },
    prerequisites: []
  });

  assert.ok(result.aiTrace.length > 0);
  assert.ok(result.aiTrace.length <= 200);
  const stepEntry = result.aiTrace.find((entry) => entry.type === 'agent_step');
  const callEntry = result.aiTrace.find((entry) => entry.type === 'tool_call');
  const resultEntry = result.aiTrace.find((entry) => entry.type === 'tool_result');
  assert.ok(stepEntry);
  assert.equal(stepEntry.iteration, 1);
  assert.ok(callEntry);
  assert.equal(callEntry.tool, 'http_request');
  assert.equal(typeof callEntry.args, 'string');
  assert.equal(callEntry.args.includes('supersecret'), false);
  assert.equal(callEntry.args.includes('topsecret-token'), false);
  assert.match(callEntry.args, /\[REDACTED\]/);
  assert.ok(resultEntry);
  assert.equal(resultEntry.status, 'ok');
  assert.equal(typeof resultEntry.durationMs, 'number');
  assert.ok(resultEntry.resultPreview.length <= 300);
  assert.equal(resultEntry.resultPreview.includes('supersecret'), false);

  let manyFetchCalls = 0;
  const manyAgent = createAiReportAgent({
    apiKey: 'test-key',
    fetchImpl: async () => {
      manyFetchCalls += 1;
      if (manyFetchCalls === 1) {
        const calls = Array.from({ length: 110 }, (_, index) => ({
          id: `call_${index}`,
          type: 'function',
          function: {
            name: 'http_request',
            arguments: JSON.stringify({ url: `https://example.test/${index}` })
          }
        }));
        return fakeResponse({ payload: toolCallMessage(calls) });
      }
      return fakeResponse({
        payload: toolCallMessage([finishCall('Many calls done.', [])])
      });
    },
    httpRequestImpl: async () => ({ status: 200, headers: {}, body: 'ok' })
  });
  const many = await manyAgent({
    target: { url: 'https://example.test/', origin: 'https://example.test' },
    step: { id: 'report' },
    prerequisites: []
  });
  assert.equal(many.telemetry.toolCalls, 110);
  assert.equal(many.aiTrace.length, 200);
  assert.ok(many.aiTrace.some((entry) => entry.type === 'tool_result'));
});

test('AI agent kali_tool adapter returns only strictly verified tool findings', async () => {
  const fetchCalls = [];
  const execCalls = [];
  const execFileImpl = (command, args, options, callback) => {
    execCalls.push({ command, args: [...args] });
    if (command === 'which') {
      callback(null, `/usr/bin/${args[0]}\n`, '');
      return;
    }
    callback(null, 'https://example.test [200 OK] HTTPServer[nginx], Title[Example]\n', '');
  };
  const fetchImpl = async (_url, options) => {
    const body = JSON.parse(options.body);
    fetchCalls.push(body);
    if (fetchCalls.length === 1) {
      return fakeResponse({
        payload: toolCallMessage([
          {
            id: 'call_kali_whatweb',
            type: 'function',
            function: { name: 'kali_tool', arguments: JSON.stringify({ tool: 'whatweb' }) }
          }
        ])
      });
    }
    const toolMessage = [...body.messages].reverse().find((message) => message.role === 'tool');
    assert.ok(toolMessage);
    const toolResult = JSON.parse(toolMessage.content);
    assert.equal(toolResult.tool, 'whatweb');
    assert.equal(toolResult.findings.length, 1);
    assert.equal(toolResult.findings[0].verified, true);
    return fakeResponse({
      payload: toolCallMessage([
        finishCall('whatweb fingerprint observed and verified.', [])
      ])
    });
  };
  const agent = createAiEngine({
    apiKey: 'test-key-not-real',
    fetchImpl,
    execFileImpl,
    maxToolCalls: 6
  });
  const context = {
    target: { url: 'https://example.test/', origin: 'https://example.test' },
    step: { id: 'report', title: 'Findings and reporting', description: 'Report.' },
    prerequisites: []
  };
  const result = await agent(context);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].tool, 'whatweb');
  assert.equal(result.findings[0].verified, true);
  assert.equal(result.verifications.length, 1);
  assert.equal(result.verifications[0].reproduced, true);
  assert.match(result.verifications[0].raw.first.response.body, /HTTPServer/);
  assert.equal(execCalls.filter((call) => call.command === 'whatweb').length, 2);
});
