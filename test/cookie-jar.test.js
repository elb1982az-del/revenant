import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {
  createCookieJar,
  getSetCookieValues,
  parseSetCookie
} from '../src/web/cookie-jar.js';
import {
  createAiEngine,
  createAiReportAgent,
  AI_SYSTEM_PROMPT
} from '../src/web/ai-engine.js';

function fakeResponse(payload) {
  return {
    ok: true,
    status: 200,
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

let callCounter = 0;
function call(name, args, id = `call_${name}_${(callCounter += 1)}`) {
  return {
    id,
    type: 'function',
    function: { name, arguments: JSON.stringify(args) }
  };
}

async function startAuthServer() {
  const requests = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      requests.push({
        method: req.method,
        path: url.pathname,
        cookie: req.headers.cookie || '',
        body
      });
      const send = (status, headers, payload = '') => {
        const buffer = Buffer.from(payload, 'utf8');
        res.writeHead(status, { 'content-length': buffer.length, ...headers });
        res.end(buffer);
      };
      if (url.pathname === '/login' && req.method === 'GET') {
        send(
          200,
          {
            'content-type': 'text/html',
            'set-cookie': [
              'sid=s3cret-session-value; Path=/; HttpOnly',
              'prefs=dark; Path=/; Max-Age=3600'
            ]
          },
          '<html><body>login page</body></html>'
        );
        return;
      }
      if (url.pathname === '/api/me') {
        if (
          req.headers.cookie &&
          req.headers.cookie.includes('sid=s3cret-session-value')
        ) {
          send(
            200,
            { 'content-type': 'text/html' },
            '<html><body>SECRET_DASHBOARD_PROOF authenticated user</body></html>'
          );
          return;
        }
        send(401, { 'content-type': 'text/plain' }, 'unauthorized');
        return;
      }
      if (url.pathname === '/') {
        send(200, { 'content-type': 'text/html' }, '<html><body>home</body></html>');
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

test('cookie jar parses a single Set-Cookie with attributes', () => {
  const now = Date.parse('2026-01-01T00:00:00Z');
  const parsed = parseSetCookie(
    'session=abc123; Domain=.Example.test; Path=/app; Secure; HttpOnly; Max-Age=60',
    'https://www.example.test/app/login',
    now
  );
  assert.equal(parsed.name, 'session');
  assert.equal(parsed.value, 'abc123');
  assert.equal(parsed.domain, 'example.test');
  assert.equal(parsed.path, '/app');
  assert.equal(parsed.secure, true);
  assert.equal(parsed.expiresAt, now + 60000);
});

test('cookie jar parses multiple Set-Cookie headers and sends matching cookies', () => {
  const jar = createCookieJar();
  jar.storeFromResponse('https://app.example.test/login', {
    'set-cookie': [
      'sid=first-value; Path=/; HttpOnly',
      'theme=dark; Path=/; Max-Age=3600'
    ]
  });
  assert.equal(jar.size(), 2);
  const header = jar.cookieHeaderFor('https://app.example.test/api/me');
  assert.match(header, /sid=first-value/);
  assert.match(header, /theme=dark/);

  // getSetCookieValues keeps multiple cookie lines.
  assert.deepEqual(
    getSetCookieValues({ 'set-cookie': ['a=1; Path=/', 'b=2; Path=/'] }),
    ['a=1; Path=/', 'b=2; Path=/']
  );

  // list() redacts values.
  const listed = jar.list();
  assert.equal(listed.length, 2);
  assert.ok(listed.every((cookie) => cookie.value === '[REDACTED]'));
  assert.ok(listed.every((cookie) => !JSON.stringify(cookie).includes('first-value')));
});

test('cookie jar enforces domain, path, scheme and expiry filters', () => {
  let clock = Date.parse('2026-01-01T00:00:00Z');
  const jar = createCookieJar({ now: () => clock });
  jar.storeFromResponse('https://www.example.test/app/login', {
    'set-cookie': [
      'hostonly=h1; Path=/',
      'shared=s1; Domain=example.test; Path=/',
      'scoped=p1; Path=/app',
      'secureonly=sec1; Path=/; Secure',
      'shortlived=exp1; Path=/; Max-Age=10'
    ]
  });

  // Different domain does not receive cookies.
  assert.equal(jar.cookieHeaderFor('https://other.test/'), '');
  // Subdomain gets domain-scoped cookies but not host-only ones.
  const sub = jar.cookieHeaderFor('https://api.example.test/app/x');
  assert.match(sub, /shared=s1/);
  assert.doesNotMatch(sub, /hostonly=h1/);
  assert.doesNotMatch(sub, /scoped=p1/);
  const sameHostScoped = jar.cookieHeaderFor('https://www.example.test/app/x');
  assert.match(sameHostScoped, /scoped=p1/);
  // Path filter: /other does not get Path=/app cookie.
  const rootHeader = jar.cookieHeaderFor('https://www.example.test/other');
  assert.doesNotMatch(rootHeader, /scoped=p1/);
  assert.match(rootHeader, /hostonly=h1/);
  // Scheme filter: http does not get Secure cookie.
  const httpHeader = jar.cookieHeaderFor('http://www.example.test/app/x');
  assert.doesNotMatch(httpHeader, /secureonly=sec1/);
  const httpsHeader = jar.cookieHeaderFor('https://www.example.test/app/x');
  assert.match(httpsHeader, /secureonly=sec1/);

  // Expiry: after 11 seconds the max-age cookie is gone.
  clock += 11000;
  const afterExpiry = jar.cookieHeaderFor('https://www.example.test/app/x');
  assert.doesNotMatch(afterExpiry, /shortlived=exp1/);
  assert.match(afterExpiry, /shared=s1/);
});

test('cookie jar explicit Cookie header overrides names it sets and merges the rest', () => {
  const jar = createCookieJar();
  jar.storeFromResponse('https://target.test/login', {
    'set-cookie': ['sid=stored; Path=/', 'keep=stored-keep; Path=/']
  });
  const header = jar.cookieHeaderFor('https://target.test/api', 'sid=explicit; extra=1');
  assert.match(header, /sid=explicit/);
  assert.doesNotMatch(header, /sid=stored/);
  assert.match(header, /keep=stored-keep/);
  assert.match(header, /extra=1/);

  const applied = jar.applyToHeaders('https://target.test/api', {
    Cookie: 'sid=explicit'
  });
  assert.match(applied.cookie, /sid=explicit/);
  assert.match(applied.cookie, /keep=stored-keep/);
});

test('cookie jar manual set/list/clear helpers scope cookies to a url', () => {
  const jar = createCookieJar();
  jar.setCookies('sid=manual; theme=light', { url: 'https://app.test/' });
  assert.match(jar.cookieHeaderFor('https://app.test/x'), /sid=manual/);
  assert.equal(jar.cookieHeaderFor('https://other.test/x'), '');
  const listed = jar.list();
  assert.equal(listed.length, 2);
  assert.equal(listed[0].value, '[REDACTED]');
  jar.clear();
  assert.equal(jar.size(), 0);
  assert.equal(jar.cookieHeaderFor('https://app.test/x'), '');
});

test('system prompt documents the cookie jar, session tool, and CSRF workflow', () => {
  assert.match(AI_SYSTEM_PROMPT, /cookie jar/i);
  assert.match(AI_SYSTEM_PROMPT, /session/i);
  assert.match(AI_SYSTEM_PROMPT, /CSRF/i);
});

test('http_request and verify_finding share the cookie jar against a local auth server', async () => {
  const server = await startAuthServer();
  try {
    const phaseByIntent = new Map();
    const fetchCalls = [];
    const fetchImpl = async (_url, options) => {
      const body = JSON.parse(options.body);
      fetchCalls.push(body);
      const userMessage = [...body.messages]
        .reverse()
        .find((message) => message.role === 'user');
      const context = JSON.parse(userMessage.content);
      // Deterministic recon is disabled here so the scripted sequence is exact.
      const intent = context.currentIntent;
      const step = (phaseByIntent.get(intent.id) ?? 0) + 1;
      phaseByIntent.set(intent.id, step);
      if (step === 1) {
        return fakeResponse(
          toolCallMessage([
            call('http_request', { method: 'GET', url: `${server.url}/login` })
          ])
        );
      }
      if (step === 2) {
        return fakeResponse(
          toolCallMessage([
            call('session', { action: 'list' })
          ])
        );
      }
      if (step === 3) {
        return fakeResponse(
          toolCallMessage([
            call('http_request', { method: 'GET', url: `${server.url}/api/me` })
          ])
        );
      }
      if (step === 4) {
        const toolResults = body.messages
          .filter((message) => message.role === 'tool')
          .map((message) => JSON.parse(message.content));
        // The latest tool messages are the session list then the /api/me
        // response.
        const lastTwo = [...body.messages]
          .filter((message) => message.role === 'tool')
          .slice(-2)
          .map((message) => JSON.parse(message.content));
        // Compact history entries: session list has action/list/cookies; the
        // http_request result has status/headers/body.
        assert.equal(lastTwo.length, 2);
        const sessionResult = lastTwo.find((entry) => entry.action === 'list');
        const meResult = lastTwo.find((entry) => entry !== sessionResult);
        assert.ok(meResult, 'http_request result must be present');
        assert.equal(meResult.status, 200);
        assert.match(meResult.body, /SECRET_DASHBOARD_PROOF/);
        assert.ok(
          !JSON.stringify(lastTwo).includes('s3cret-session-value'),
          'raw cookie value must not appear in worker-visible tool results'
        );
        assert.ok(sessionResult, 'session list result must be present');
        assert.ok(sessionResult.cookies.some((cookie) => cookie.name === 'sid'));
        assert.ok(sessionResult.cookies.every((cookie) => cookie.value === '[REDACTED]'));
        return fakeResponse(
          toolCallMessage([
            call('verify_finding', {
              finding: {
                title: 'Authenticated dashboard exposed',
                severity: 'high',
                description: 'Authenticated page shows SECRET_DASHBOARD_PROOF.'
              },
              request: { method: 'GET', url: `${server.url}/api/me` },
              proof: {
                type: 'body-includes',
                snippet: 'SECRET_DASHBOARD_PROOF',
                status: 200
              }
            }, 'call_verify_auth')
          ])
        );
      }
      if (step === 5) {
        // The verified Fact has no concrete lead, so the engine creates a
        // fingerprint probe Intent; complete it to end the run.
        return fakeResponse(
          toolCallMessage([
            call('complete_intent', { status: 'done', summary: 'Authenticated proof verified.' })
          ])
        );
      }
      return fakeResponse(
        toolCallMessage([
          call(
            'complete_intent',
            { status: 'done', summary: 'Probe done.' },
            `call_complete_${Math.random().toString(16).slice(2)}`
          )
        ])
      );
    };
    const agent = createAiReportAgent({
      apiKey: 'test-key',
      fetchImpl,
      workers: 1,
      reconSeed: false,
      webChecks: false,
      authDiff: false,
      listKaliAdaptersImpl: async () => [],
      env: {}
    });
    const result = await agent({
      target: { url: `${server.url}/`, origin: server.url },
      step: { id: 'report', title: 'Report', description: 'Report.' },
      prerequisites: []
    });
    assert.equal(result.findings.length, 1, JSON.stringify(result.aiTrace.slice(-4)));
    assert.equal(result.findings[0].verified, true);
    assert.match(result.findings[0].url, /\/api\/me$/);
    // Verification must have performed two authenticated GET requests.
    const meRequests = server.requests.filter((request) => request.path === '/api/me');
    // 1 exploration + 2 verification requests.
    assert.equal(meRequests.length, 3);
    assert.ok(meRequests.every((request) => request.cookie.includes('sid=s3cret-session-value')));
    // No raw cookie value in trace or serialized graph/telemetry.
    const serialized = JSON.stringify({
      trace: result.aiTrace,
      intents: result.intents,
      telemetry: result.telemetry
    });
    assert.equal(serialized.includes('s3cret-session-value'), false);
    // Session tool is exposed in the runtime tool schema.
    const toolNames = fetchCalls[0].tools.map((tool) => tool.function.name);
    assert.ok(toolNames.includes('session'));
  } finally {
    await server.close();
  }
});

test('session tool set and clear actions work through the AI engine', async () => {
  const server = await startAuthServer();
  try {
    let callIndex = 0;
    const fetchImpl = async (_url, options) => {
      const body = JSON.parse(options.body);
      callIndex += 1;
      if (callIndex === 1) {
        return fakeResponse(
          toolCallMessage([
            call('session', {
              action: 'set',
              cookie: 'sid=s3cret-session-value',
              url: `${server.url}/`
            })
          ])
        );
      }
      if (callIndex === 2) {
        const tool = JSON.parse(
          [...body.messages].reverse().find((message) => message.role === 'tool').content
        );
        assert.equal(tool.ok, true);
        assert.equal(tool.action, 'set');
        assert.ok(tool.cookies.every((cookie) => cookie.value === '[REDACTED]'));
        assert.equal(JSON.stringify(tool).includes('s3cret-session-value'), false);
        return fakeResponse(
          toolCallMessage([
            call('http_request', { method: 'GET', url: `${server.url}/api/me` }),
            call('session', { action: 'clear' })
          ])
        );
      }
      if (callIndex === 3) {
        return fakeResponse(
          toolCallMessage([
            call('http_request', { method: 'GET', url: `${server.url}/api/me` })
          ])
        );
      }
      const lastTool = JSON.parse(
        [...body.messages].reverse().find((message) => message.role === 'tool').content
      );
      assert.equal(lastTool.status, 401);
      return fakeResponse(
        toolCallMessage([
          call('complete_intent', { status: 'done', summary: 'Session set, used, and cleared.' })
        ])
      );
    };
    const agent = createAiReportAgent({
      apiKey: 'test-key',
      fetchImpl,
      workers: 1,
      reconSeed: false,
      listKaliAdaptersImpl: async () => [],
      env: {}
    });
    await agent({
      target: { url: `${server.url}/`, origin: server.url },
      step: { id: 'report', title: 'Report', description: 'Report.' },
      prerequisites: []
    });
    const meRequests = server.requests.filter((request) => request.path === '/api/me');
    assert.equal(meRequests.length, 2);
    assert.match(meRequests[0].cookie, /sid=s3cret-session-value/);
    assert.equal(meRequests[1].cookie, '');
  } finally {
    await server.close();
  }
});
