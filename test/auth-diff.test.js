import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {
  createAiReportAgent,
  seedAccessControlDiffs,
  AUTH_DIFF_MAX_INTENTS,
  AUTH_DIFF_MAX_REQUESTS,
  AUTH_DIFF_MAX_URLS
} from '../src/web/ai-engine.js';
import { createCookieJar } from '../src/web/cookie-jar.js';
import { createFactIntentGraph } from '../src/web/fact-intent-graph.js';
import { rawRequest } from '../src/web/http.js';

function rawRequestNoRedirect(url, options = {}) {
  return rawRequest(url, { ...options, maxRedirects: 0 });
}

function send(res, status, headers, body = '') {
  const buffer = Buffer.from(String(body), 'utf8');
  res.writeHead(status, { 'content-length': buffer.length, ...headers });
  res.end(buffer);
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

async function startDiffServer() {
  const requests = [];
  const server = http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    const authenticated = String(req.headers.cookie || '').includes('sid=valid-session');
    requests.push({
      method: req.method,
      path: url.pathname,
      cookie: req.headers.cookie || ''
    });
    if (url.pathname === '/admin') {
      if (authenticated) {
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
        authenticated
          ? '{"secret":"authenticated-only-content","role":"admin"}'
          : '{"role":"anonymous"}'
      );
      return;
    }
    if (url.pathname === '/logout') {
      send(res, 200, { 'content-type': 'text/plain' }, 'logged out');
      return;
    }
    if (url.pathname.startsWith('/delete/')) {
      send(res, 200, { 'content-type': 'text/plain' }, 'deleted');
      return;
    }
    if (url.pathname === '/') {
      send(res, 200, { 'content-type': 'text/html' }, '<html>home</html>');
      return;
    }
    send(res, 200, { 'content-type': 'text/plain' }, 'same body for everyone');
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

test('seedAccessControlDiffs caps and constants match the brief', () => {
  assert.equal(AUTH_DIFF_MAX_INTENTS, 15);
  assert.equal(AUTH_DIFF_MAX_REQUESTS, 60);
  assert.equal(AUTH_DIFF_MAX_URLS, 25);
});

test('seedAccessControlDiffs classifies endpoints and only seeds open access', async () => {
  const server = await startDiffServer();
  try {
    const graph = createFactIntentGraph({ target: { url: `${server.url}/`, origin: server.url } });
    const jar = createCookieJar();
    jar.storeFromResponse(`${server.url}/`, { 'set-cookie': 'sid=valid-session; Path=/' });
    for (const path of [
      '/admin',
      '/api/public',
      '/api/different',
      '/api/expired',
      '/logout',
      '/delete/1',
      '/'
    ]) {
      graph.addIntent({
        title: `Recon: ${path}`,
        direction: `Inspect ${path}`,
        target: `${server.url}${path}`,
        createdBy: 'engine-recon'
      });
    }

    const result = await seedAccessControlDiffs({
      targetUrl: `${server.url}/`,
      targetOrigin: server.url,
      graph,
      httpRequest: rawRequestNoRedirect,
      cookieJar: jar
    });

    assert.ok(result.requests <= AUTH_DIFF_MAX_REQUESTS);
    assert.ok(result.intents.length <= AUTH_DIFF_MAX_INTENTS);
    assert.equal(result.intents.length, 1);
    assert.equal(result.intents[0].createdBy, 'engine-authdiff');
    assert.equal(result.intents[0].target, `${server.url}/api/public`);
    assert.match(result.intents[0].title, /^Auth diff:/);
    assert.match(result.intents[0].direction, /Anonymous GET equals authenticated GET/);
    assert.match(result.intents[0].rationale, /anonymous == authenticated/);

    const classifications = Object.fromEntries(
      result.classifications.map((item) => [new URL(item.url).pathname, item.classification])
    );
    assert.equal(classifications['/api/public'], 'open_access');
    assert.equal(classifications['/admin'], 'protected_ok');
    assert.equal(classifications['/api/expired'], 'auth_error');
    assert.equal(classifications['/api/different'], 'other');
    // Skipped paths never received requests or classification entries.
    assert.equal(classifications['/logout'], undefined);
    assert.equal(classifications['/delete/1'], undefined);
    assert.equal(classifications['/'], undefined);
    assert.equal(server.requests.some((item) => item.path === '/logout'), false);
    assert.equal(server.requests.some((item) => item.path === '/delete/1'), false);

    // No Facts are ever created by differential seeding.
    assert.equal(graph.snapshot().facts.length, 0);
    // Anonymous first, then authenticated with cookie.
    const publicRequests = server.requests.filter((item) => item.path === '/api/public');
    assert.equal(publicRequests.length, 2);
    assert.equal(publicRequests[0].cookie, '');
    assert.match(publicRequests[1].cookie, /sid=valid-session/);
  } finally {
    await server.close();
  }
});

test('seedAccessControlDiffs skips empty cookie jars and dedupes repeated passes', async () => {
  const server = await startDiffServer();
  try {
    const graph = createFactIntentGraph({ target: { url: `${server.url}/`, origin: server.url } });
    graph.addIntent({
      title: 'Recon: /api/public',
      direction: 'Inspect /api/public',
      target: `${server.url}/api/public`,
      createdBy: 'engine-recon'
    });

    const skipped = await seedAccessControlDiffs({
      targetUrl: `${server.url}/`,
      targetOrigin: server.url,
      graph,
      httpRequest: rawRequestNoRedirect,
      cookieJar: createCookieJar()
    });
    assert.equal(skipped.skipped, 'empty_cookie_jar');
    assert.equal(skipped.requests, 0);
    assert.equal(skipped.intents.length, 0);
    assert.equal(server.requests.length, 0);

    const jar = createCookieJar();
    jar.storeFromResponse(`${server.url}/`, { 'set-cookie': 'sid=valid-session; Path=/' });
    const first = await seedAccessControlDiffs({
      targetUrl: `${server.url}/`,
      targetOrigin: server.url,
      graph,
      httpRequest: rawRequestNoRedirect,
      cookieJar: jar
    });
    assert.equal(first.intents.length, 1);
    const second = await seedAccessControlDiffs({
      targetUrl: `${server.url}/`,
      targetOrigin: server.url,
      graph,
      httpRequest: rawRequestNoRedirect,
      cookieJar: jar
    });
    assert.equal(second.intents.length, 0);
    const authDiffIntents = graph
      .snapshot()
      .intents.filter((intent) => intent.createdBy === 'engine-authdiff');
    assert.equal(authDiffIntents.length, 1);
  } finally {
    await server.close();
  }
});

test('seedAccessControlDiffs caps candidates at 25 URLs, requests at 60, and intents at 15', async () => {
  const server = await startDiffServer();
  try {
    const graph = createFactIntentGraph({ target: { url: `${server.url}/`, origin: server.url } });
    for (let i = 0; i < 40; i += 1) {
      graph.addIntent({
        title: `Recon: /page-${i}`,
        direction: `Inspect /page-${i}`,
        target: `${server.url}/page-${i}`,
        createdBy: 'engine-recon'
      });
    }
    const jar = createCookieJar();
    jar.storeFromResponse(`${server.url}/`, { 'set-cookie': 'sid=valid-session; Path=/' });
    let sent = 0;
    const result = await seedAccessControlDiffs({
      targetUrl: `${server.url}/`,
      targetOrigin: server.url,
      graph,
      cookieJar: jar,
      httpRequest: (url, options) => {
        sent += 1;
        return rawRequestNoRedirect(url, options);
      }
    });
    assert.equal(sent, result.requests);
    assert.ok(sent <= AUTH_DIFF_MAX_REQUESTS, `requests ${sent}`);
    assert.ok(result.intents.length <= AUTH_DIFF_MAX_INTENTS);
    assert.equal(result.intents.length, 15);
    // 25 candidate URLs x 2 requests = 50; stops once the 15 intent cap is hit:
    // 15 open-access intents require at most 15 x 2 = 30 requests plus the
    // remaining classifications, never exceeding 25 URLs (50 requests).
    assert.ok(result.requests <= AUTH_DIFF_MAX_URLS * 2);
  } finally {
    await server.close();
  }
});

test('AI engine auth-diff pass seeds only engine-authdiff intents and never throws', async () => {
  const server = await startDiffServer();
  try {
    const jar = createCookieJar();
    jar.storeFromResponse(`${server.url}/`, { 'set-cookie': 'sid=valid-session; Path=/' });
    let seededGraph = null;
    const agent = createAiReportAgent({
      apiKey: 'test-key',
      fetchImpl: async () => fakeCompletionResponse('Done.'),
      workers: 1,
      reconSeed: false,
      authDiff: true,
      webChecks: false,
      cookieJar: jar,
      authDiffImpl: async (args) => {
        seededGraph = args.graph;
        for (const path of ['/admin', '/api/public', '/api/different', '/api/expired', '/logout']) {
          args.graph.addIntent({
            title: `Recon: ${path}`,
            direction: `Inspect ${path}`,
            target: `${args.targetOrigin}${path}`,
            createdBy: 'engine-recon'
          });
        }
        return seedAccessControlDiffs(args);
      },
      httpRequestImpl: rawRequestNoRedirect,
      listKaliAdaptersImpl: async () => [],
      env: { REVENANT_AI_TOKEN_BUDGET: '50' }
    });
    const result = await agent(webContext(server.url));
    assert.ok(seededGraph);
    const authDiffIntents = seededGraph
      .snapshot()
      .intents.filter((intent) => intent.createdBy === 'engine-authdiff');
    assert.equal(authDiffIntents.length, 1);
    assert.equal(authDiffIntents[0].target, `${server.url}/api/public`);
    assert.ok(result.telemetry.authDiff.requests <= AUTH_DIFF_MAX_REQUESTS);
    assert.ok(result.telemetry.authDiff.seededIntents <= AUTH_DIFF_MAX_INTENTS);
    assert.equal(result.telemetry.authDiff.seededIntents, 1);
    assert.equal(result.telemetry.authDiff.error, undefined);
    assert.equal(result.findings.length, 0);
  } finally {
    await server.close();
  }
});

test('AI engine auth-diff pass skips empty jar and survives a failing implementation', async () => {
  const server = await startDiffServer();
  try {
    const agent = createAiReportAgent({
      apiKey: 'test-key',
      fetchImpl: async () => fakeCompletionResponse('Done.'),
      workers: 1,
      reconSeed: false,
      authDiff: true,
      webChecks: false,
      cookieJar: createCookieJar(),
      httpRequestImpl: rawRequestNoRedirect,
      listKaliAdaptersImpl: async () => [],
      env: { REVENANT_AI_TOKEN_BUDGET: '50' }
    });
    const skipped = await agent(webContext(server.url));
    assert.equal(skipped.telemetry.authDiff.skipped, 'empty_cookie_jar');
    assert.equal(skipped.telemetry.authDiff.requests, 0);
    assert.equal(skipped.telemetry.authDiff.error, undefined);
    assert.equal(server.requests.length, 0);

    const failing = createAiReportAgent({
      apiKey: 'test-key',
      fetchImpl: async () => fakeCompletionResponse('Done.'),
      workers: 1,
      reconSeed: false,
      authDiff: true,
      webChecks: false,
      authDiffImpl: async () => {
        throw new Error('cookie jar exploded');
      },
      httpRequestImpl: rawRequestNoRedirect,
      listKaliAdaptersImpl: async () => [],
      env: { REVENANT_AI_TOKEN_BUDGET: '50' }
    });
    const result = await failing(webContext(server.url));
    assert.equal(result.telemetry.authDiff.error, 'cookie jar exploded');
    assert.equal(result.telemetry.authDiff.seededIntents, 0);
    assert.equal(result.findings.length, 0);
    assert.ok(result.summary.includes('Access-control diff'));
  } finally {
    await server.close();
  }
});
