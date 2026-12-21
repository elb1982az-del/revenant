import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createHmac } from 'node:crypto';
import {
  createAiReportAgent,
  seedOpenApiIntents,
  seedGraphqlIntents,
  seedAccessControlDiffs
} from '../src/web/ai-engine.js';
import { runWebChecks, WEB_CHECKS_MAX_REQUESTS, WEB_CHECKS_MAX_CHECKS } from '../src/web/web-checks.js';
import { rawRequest } from '../src/web/http.js';

function rawRequestNoRedirect(url, options = {}) {
  return rawRequest(url, { ...options, maxRedirects: 0 });
}

function send(res, status, headers, body = '') {
  const buffer = Buffer.from(String(body), 'utf8');
  res.writeHead(status, { 'content-length': buffer.length, ...headers });
  res.end(buffer);
}

function makeHs256Jwt(secret, payload, header = { alg: 'HS256', typ: 'JWT' }) {
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = createHmac('sha256', secret).update(`${h}.${p}`).digest('base64url');
  return { header: h, token: `${h}.${p}.${sig}` };
}

async function startVulnerableWebServer() {
  const jwt = makeHs256Jwt('secret', { sub: 'admin', exp: Math.floor(Date.now() / 1000) + 3600 });
  const requests = [];
  const server = http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    requests.push({ method: req.method, path: url.pathname + url.search, headers: req.headers });
    const redirectParam = ['next', 'redirect', 'url', 'return'].find(
      (param) => url.searchParams.get(param) === 'https://evil.example'
    );
    if (url.pathname === '/' && redirectParam) {
      send(res, 302, { location: 'https://evil.example/landing' });
      return;
    }
    if (req.method === 'OPTIONS') {
      send(res, 200, { allow: 'GET, POST, PUT, TRACE' }, 'ok');
      return;
    }
    if (req.method === 'TRACE') {
      send(res, 200, { 'content-type': 'text/plain' }, 'TRACE echo');
      return;
    }
    const body = `<!doctype html><html><head><title>vuln</title></head><body>token ${jwt.token}</body></html>`;
    send(
      res,
      200,
      {
        'content-type': 'text/html',
        'set-cookie': 'sid=abc123; Path=/',
        'access-control-allow-origin': 'https://evil.example',
        'access-control-allow-credentials': 'true'
      },
      body
    );
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}`,
    requests,
    jwtHeader: jwt.header,
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(resolve);
      })
  };
}

async function startCleanWebServer() {
  const requests = [];
  const server = http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    requests.push({ method: req.method, path: url.pathname + url.search });
    if (url.pathname === '/' && url.searchParams.get('next')) {
      send(res, 302, { location: '/safe' });
      return;
    }
    if (req.method === 'OPTIONS') {
      send(res, 200, { allow: 'GET, HEAD' }, 'ok');
      return;
    }
    if (req.method === 'TRACE') {
      send(res, 405, { 'content-type': 'text/plain' }, 'not allowed');
      return;
    }
    send(
      res,
      200,
      {
        'content-type': 'text/html',
        'content-security-policy': "default-src 'self'",
        'x-content-type-options': 'nosniff',
        'x-frame-options': 'DENY',
        'set-cookie': 'sid=ok; HttpOnly; SameSite=Lax; Path=/'
      },
      '<!doctype html><html><head><meta charset="utf-8"></head><body>clean</body></html>'
    );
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

function fakeCompletionResponse(summary = 'Done.') {
  const payload = {
    choices: [
      {
        message: {
          role: 'assistant',
          content: null,
          tool_calls: [
            {
              id: `call_${Math.random().toString(16).slice(2)}`,
              type: 'function',
              function: {
                name: 'complete_intent',
                arguments: JSON.stringify({ status: 'done', summary })
              }
            }
          ]
        }
      }
    ],
    usage: { prompt_tokens: 60, completion_tokens: 40, total_tokens: 100 }
  };
  return {
    ok: true,
    status: 200,
    async json() {
      return payload;
    }
  };
}

function webContext(url) {
  return {
    target: { url: `${url}/`, origin: url },
    step: { id: 'report', title: 'Findings and reporting', description: 'Report.' },
    prerequisites: []
  };
}

test('runWebChecks returns concrete candidates on a vulnerable server', async () => {
  const server = await startVulnerableWebServer();
  try {
    const candidates = await runWebChecks({ targetUrl: `${server.url}/` });
    assert.ok(Array.isArray(candidates));
    assert.ok(candidates.length >= 6, `expected >= 6 candidates, got ${candidates.length}`);
    assert.ok(candidates.length <= 16);
    const byTitle = (re) => candidates.filter((c) => re.test(c.title));
    assert.ok(byTitle(/Content-Security-Policy/i).length >= 1);
    assert.ok(byTitle(/X-Content-Type-Options/i).length >= 1);
    assert.ok(byTitle(/clickjacking/i).length >= 1);
    assert.ok(byTitle(/Cookie "sid"/i).length >= 1);
    assert.ok(byTitle(/Permissive CORS/i).length >= 1);
    assert.ok(byTitle(/open redirect/i).length >= 1);
    assert.ok(byTitle(/TRACE/i).length >= 2, 'both OPTIONS advertisement and TRACE enabled');
    assert.ok(byTitle(/weak HMAC secret/i).length >= 1);

    for (const candidate of candidates) {
      assert.equal(typeof candidate.title, 'string');
      assert.ok(candidate.proof && typeof candidate.proof.type === 'string');
      assert.ok(candidate.request && /^GET$|^OPTIONS$|^TRACE$/.test(candidate.request.method));
      assert.match(candidate.request.url, /^http:\/\/127\.0\.0\.1:/);
      assert.ok(candidate.request.headers && typeof candidate.request.headers === 'object');
    }
    // JWT proof must never contain the full token, only the header segment.
    const jwtCandidate = byTitle(/weak HMAC secret/i)[0];
    assert.equal(jwtCandidate.proof.type, 'body-includes');
    assert.equal(jwtCandidate.proof.snippet, server.jwtHeader);
    assert.equal(
      JSON.stringify(candidates).includes(`${server.jwtHeader}.`),
      false,
      'full JWT token must not appear in candidates'
    );
    // Clickjacking proof must be a body-regex requiring absence of both headers.
    const clickjacking = byTitle(/clickjacking/i)[0];
    assert.equal(clickjacking.proof.type, 'body-regex');
  } finally {
    await server.close();
  }
});

test('runWebChecks returns no candidates for a clean server', async () => {
  const server = await startCleanWebServer();
  try {
    const candidates = await runWebChecks({ targetUrl: `${server.url}/` });
    assert.deepEqual(candidates, []);
    assert.ok(
      server.requests.length <= WEB_CHECKS_MAX_REQUESTS,
      `should stay within ${WEB_CHECKS_MAX_REQUESTS} requests, used ${server.requests.length}`
    );
  } finally {
    await server.close();
  }
});

test('AI engine verifies web-check candidates into engine-webcheck Facts', async () => {
  const server = await startVulnerableWebServer();
  try {
    let modelCalls = 0;
    const agent = createAiReportAgent({
      apiKey: 'test-key',
      fetchImpl: async () => {
        modelCalls += 1;
        return fakeCompletionResponse('No worker work.');
      },
      workers: 1,
      reconSeed: false,
      authDiff: false,
      webChecks: true,
      listKaliAdaptersImpl: async () => [],
      env: { REVENANT_AI_TOKEN_BUDGET: '50' }
    });
    const result = await agent(webContext(server.url));
    assert.equal(modelCalls, 1);
    assert.ok(result.findings.length >= 6, `expected verified findings, got ${result.findings.length}`);
    assert.ok(result.findings.every((fact) => fact.verified === true));
    assert.ok(result.findings.every((fact) => fact.createdBy === 'engine-webcheck'));
    assert.ok(
      result.findings.some((fact) => /Content-Security-Policy/i.test(fact.title)),
      'CSP finding verified'
    );
    assert.ok(
      result.findings.some((fact) => /Permissive CORS/i.test(fact.title)),
      'CORS finding verified'
    );
    assert.ok(
      result.findings.some((fact) => /open redirect/i.test(fact.title)),
      'open redirect finding verified'
    );
    assert.ok(
      result.findings.some((fact) => /weak HMAC secret/i.test(fact.title)),
      'weak JWT finding verified'
    );
    assert.ok(
      result.findings.some((fact) => /clickjacking/i.test(fact.title)),
      'clickjacking finding verified'
    );
    assert.ok(
      result.findings.some((fact) => /Cookie "sid"/i.test(fact.title)),
      'cookie flags finding verified'
    );
    assert.ok(
      result.findings.some((fact) => /TRACE/i.test(fact.title)),
      'TRACE finding verified'
    );

    const telemetry = result.telemetry.webChecks;
    assert.ok(telemetry.requests > 0);
    assert.ok(telemetry.requests <= WEB_CHECKS_MAX_REQUESTS, `requests ${telemetry.requests}`);
    assert.ok(telemetry.checks <= WEB_CHECKS_MAX_CHECKS);
    assert.ok(telemetry.candidates >= 6);
    assert.equal(telemetry.verified, result.findings.length);
    assert.ok(telemetry.facts >= 6);
    assert.equal(telemetry.error, undefined);
    // Two-run verification: verification requests are counted in the trace.
    assert.ok(
      result.aiTrace.some((entry) => entry.type === 'web_checks_note'),
      'web checks summary note is traced'
    );
    // Strict evidence: candidate proofs never carry the full JWT token; the
    // raw verified response evidence may naturally contain the page body.
    const serializedCandidates = JSON.stringify(result.telemetry.webChecks);
    assert.equal(serializedCandidates.includes(server.jwtHeader + '.'), false);
  } finally {
    await server.close();
  }
});

test('AI engine clean server yields zero web-check Facts and no unverified notes', async () => {
  const server = await startCleanWebServer();
  try {
    const agent = createAiReportAgent({
      apiKey: 'test-key',
      fetchImpl: async () => fakeCompletionResponse('Done.'),
      workers: 1,
      reconSeed: false,
      authDiff: false,
      webChecks: true,
      listKaliAdaptersImpl: async () => [],
      env: { REVENANT_AI_TOKEN_BUDGET: '50' }
    });
    const result = await agent(webContext(server.url));
    assert.equal(result.findings.length, 0);
    assert.equal(result.telemetry.webChecks.candidates, 0);
    assert.equal(result.telemetry.webChecks.verified, 0);
    assert.equal(
      result.aiTrace.some((entry) => entry.type === 'web_check_unverified'),
      false
    );
  } finally {
    await server.close();
  }
});

test('web checks respect request and check caps and tolerate failing transports without throwing', async () => {
  const server = await startVulnerableWebServer();
  try {
    let requests = 0;
    const capped = await runWebChecks({
      targetUrl: `${server.url}/`,
      maxRequests: 3,
      maxChecks: 2,
      httpRequest: async (url, options) => {
        requests += 1;
        return httpRequestForTest(url, options);
      }
    });
    assert.ok(requests <= 3, `maxRequests enforced, got ${requests}`);
    assert.ok(capped.length <= 2, 'maxChecks enforced');

    // Throwing transport never throws and yields no candidates.
    let threw = 0;
    const empty = await runWebChecks({
      targetUrl: `${server.url}/`,
      httpRequest: async () => {
        threw += 1;
        throw new Error('network down');
      }
    });
    assert.deepEqual(empty, []);
    assert.ok(threw <= WEB_CHECKS_MAX_REQUESTS);

    // 404-only server tolerated.
    const notFound = await runWebChecks({
      targetUrl: `${server.url}/`,
      httpRequest: async () => ({ status: 404, headers: {}, body: '' })
    });
    assert.ok(Array.isArray(notFound));
  } finally {
    await server.close();
  }
});

async function httpRequestForTest(url, options) {
  const { rawRequest } = await import('../src/web/http.js');
  return rawRequest(url, options);
}

test('auth-diff seeding finds open access only for anonymous==authenticated endpoints', async () => {
  const requests = [];
  const server = http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    requests.push({ path: url.pathname, cookie: req.headers.cookie || '' });
    if (url.pathname === '/admin') {
      if (String(req.headers.cookie || '').includes('sid=')) {
        send(res, 200, { 'content-type': 'text/html' }, '<html>admin panel ok</html>');
      } else {
        send(res, 302, { location: '/login' });
      }
      return;
    }
    if (url.pathname === '/api/public') {
      send(res, 200, { 'content-type': 'application/json' }, '{"status":"public","items":[1,2,3]}');
      return;
    }
    if (url.pathname === '/api/expired') {
      send(res, 401, { 'content-type': 'application/json' }, '{"error":"unauthorized"}');
      return;
    }
    if (url.pathname === '/api/different') {
      send(
        res,
        200,
        { 'content-type': 'application/json' },
        String(req.headers.cookie || '').includes('sid=')
          ? '{"secret":"authenticated-only-content","role":"admin"}'
          : '{"role":"anonymous"}'
      );
      return;
    }
    send(res, 404, { 'content-type': 'text/plain' }, 'not found');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const url = `http://127.0.0.1:${port}`;
  try {
    const { createCookieJar } = await import('../src/web/cookie-jar.js');
    const { createFactIntentGraph } = await import('../src/web/fact-intent-graph.js');
    const { scanRequest } = await import('../src/web/http.js');
    const graph = createFactIntentGraph({ target: { url: `${url}/`, origin: url } });
    const jar = createCookieJar();
    jar.storeFromResponse(`${url}/`, { 'set-cookie': 'sid=valid-session; Path=/' });

    // Graph has recon intents for each candidate endpoint.
    for (const path of ['/admin', '/api/public', '/api/different', '/api/expired', '/logout']) {
      graph.addIntent({
        title: `Recon: ${path}`,
        direction: `Inspect ${path}`,
        target: `${url}${path}`,
        createdBy: 'engine-recon'
      });
    }

    const result = await seedAccessControlDiffs({
      targetUrl: `${url}/`,
      targetOrigin: url,
      graph,
      httpRequest: rawRequestNoRedirect,
      cookieJar: jar
    });
    assert.ok(result.requests <= 60);
    assert.ok(result.intents.length <= 15);
    const open = result.intents.filter((intent) => intent.createdBy === 'engine-authdiff');
    assert.equal(open.length, 1);
    assert.equal(open[0].target, `${url}/api/public`);
    assert.match(open[0].direction, /anonymous get equals authenticated get/i);
    assert.match(open[0].direction, /api\/public/);
    const classifications = Object.fromEntries(
      result.classifications.map((item) => [new URL(item.url).pathname, item.classification])
    );
    assert.equal(classifications['/api/public'], 'open_access');
    assert.equal(classifications['/admin'], 'protected_ok');
    assert.equal(classifications['/api/expired'], 'auth_error');
    assert.equal(classifications['/api/different'], 'other');
    assert.equal(classifications['/logout'], undefined, 'state-changing logout path skipped');

    // /api/public was fetched anonymously without cookie and with cookie.
    const publicRequests = requests.filter((item) => item.path === '/api/public');
    assert.equal(publicRequests.length, 2);
    assert.equal(publicRequests[0].cookie, '');
    assert.match(publicRequests[1].cookie, /sid=valid-session/);

    // Empty jar: skipped without any network requests.
    const before = requests.length;
    const graph2 = createFactIntentGraph({ target: { url: `${url}/`, origin: url } });
    graph2.addIntent({
      title: 'Recon: /api/public',
      direction: 'Inspect /api/public',
      target: `${url}/api/public`,
      createdBy: 'engine-recon'
    });
    const emptyJar = createCookieJar();
    const skipped = await seedAccessControlDiffs({
      targetUrl: `${url}/`,
      targetOrigin: url,
      graph: graph2,
      httpRequest: rawRequestNoRedirect,
      cookieJar: emptyJar
    });
    assert.equal(skipped.skipped, 'empty_cookie_jar');
    assert.equal(skipped.intents.length, 0);
    assert.equal(requests.length, before, 'empty jar issues no requests');

    // Second pass does not duplicate the open-access intent.
    const second = await seedAccessControlDiffs({
      targetUrl: `${url}/`,
      targetOrigin: url,
      graph,
      httpRequest: rawRequestNoRedirect,
      cookieJar: jar
    });
    assert.equal(second.intents.length, 0);
  } finally {
    await new Promise((resolve) => {
      server.closeAllConnections?.();
      server.close(resolve);
    });
  }
});

test('auth-diff caps intents at 15 and requests at 60 across many endpoints', async () => {
  const server = http.createServer((req, res) => {
    send(res, 200, { 'content-type': 'text/plain' }, 'same body for everyone');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const url = `http://127.0.0.1:${port}`;
  try {
    const { createCookieJar } = await import('../src/web/cookie-jar.js');
    const { createFactIntentGraph } = await import('../src/web/fact-intent-graph.js');
    const { scanRequest } = await import('../src/web/http.js');
    const graph = createFactIntentGraph({ target: { url: `${url}/`, origin: url } });
    for (let i = 0; i < 40; i += 1) {
      graph.addIntent({
        title: `Recon: /page-${i}`,
        direction: `Inspect /page-${i}`,
        target: `${url}/page-${i}`,
        createdBy: 'engine-recon'
      });
    }
    const jar = createCookieJar();
    jar.storeFromResponse(`${url}/`, { 'set-cookie': 'sid=a; Path=/' });
    const result = await seedAccessControlDiffs({
      targetUrl: `${url}/`,
      targetOrigin: url,
      graph,
      httpRequest: rawRequestNoRedirect,
      cookieJar: jar
    });
    assert.ok(result.requests <= 60, `requests ${result.requests}`);
    assert.ok(result.intents.length <= 15, `intents ${result.intents.length}`);
    assert.equal(result.intents.length, 15);
  } finally {
    await new Promise((resolve) => {
      server.closeAllConnections?.();
      server.close(resolve);
    });
  }
});

test('seedReconIntents runs OpenAPI/GraphQL seeding; engine auth-diff wiring tolerates injected transports', async () => {
  const server = await startCleanWebServer();
  try {
    // Cross-check the exported seeding helpers remain tolerant with 404s.
    const { createFactIntentGraph } = await import('../src/web/fact-intent-graph.js');
    const { scanRequest } = await import('../src/web/http.js');
    const graph = createFactIntentGraph({ target: { url: `${server.url}/`, origin: server.url } });
    const openapi = await seedOpenApiIntents({
      targetUrl: `${server.url}/`,
      targetOrigin: server.url,
      graph,
      httpRequest: rawRequestNoRedirect
    });
    assert.equal(openapi.intents.length, 0);
    const graphql = await seedGraphqlIntents({
      targetUrl: `${server.url}/`,
      targetOrigin: server.url,
      graph,
      httpRequest: rawRequestNoRedirect
    });
    assert.equal(graphql.intents.length, 0);

    // Engine path: injected transport disables default web checks unless
    // explicitly enabled; forcing webChecks runs against the clean server and
    // produces no facts.
    const agent = createAiReportAgent({
      apiKey: 'test-key',
      fetchImpl: async () => fakeCompletionResponse('Done.'),
      workers: 1,
      reconSeed: false,
      authDiff: false,
      webChecks: true,
      httpRequestImpl: rawRequest,
      listKaliAdaptersImpl: async () => [],
      env: { REVENANT_AI_TOKEN_BUDGET: '50' }
    });
    const result = await agent(webContext(server.url));
    assert.equal(result.findings.length, 0);
    assert.equal(result.telemetry.webChecks.error, undefined);
    assert.ok(result.telemetry.webChecks.requests > 0);
  } finally {
    await server.close();
  }
});
