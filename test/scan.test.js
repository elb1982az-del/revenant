import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { Readable, Writable } from 'node:stream';
import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createScanEngine } from '../src/web/scan-engine.js';
import { run } from '../src/cli.js';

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

function send(res, status, headers, body = '') {
  const payload = Buffer.from(body, 'utf8');
  res.writeHead(status, {
    'content-length': payload.length,
    ...headers
  });
  res.end(payload);
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

async function startPlainHttpServer({ clean = false } = {}) {
  const requests = [];
  const sockets = new Set();

  const headersFor = () => {
    if (clean) {
      return {
        'content-type': 'text/html; charset=utf-8',
        'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
        'strict-transport-security': 'max-age=31536000; includeSubDomains',
        'x-content-type-options': 'nosniff',
        'x-frame-options': 'DENY',
        'referrer-policy': 'no-referrer',
        'permissions-policy': 'geolocation=()',
        'set-cookie': 'session=abc; Path=/; Secure; HttpOnly; SameSite=Lax'
      };
    }
    return {
      'content-type': 'text/html; charset=utf-8',
      'set-cookie': 'session=abc; Path=/'
    };
  };

  const sendHtml = (res, status, body) => {
    send(res, status, headersFor(), body);
  };

  const server = http.createServer((req, res) => {
    requests.push({ method: req.method, path: req.url || '/' });
    let url;
    try {
      url = new URL(req.url || '/', 'http://127.0.0.1');
    } catch {
      sendHtml(res, 400, '<html><body>Bad request</body></html>');
      return;
    }
    const pathname = url.pathname;

    if (pathname === '/') {
      sendHtml(
        res,
        200,
        [
          '<!doctype html><html><body>',
          '<a href="/page?next=/home">Page</a>',
          '<a href="/search?q=test">Search</a>',
          '<a href="/missing">Missing</a>',
          '<form method="get" action="/search">',
          '<input type="text" name="q">',
          '<button type="submit">Search</button>',
          '</form>',
          '</body></html>'
        ].join('\n')
      );
      return;
    }

    if (pathname === '/page') {
      sendHtml(
        res,
        200,
        '<!doctype html><html><body><h1>Normal page</h1></body></html>'
      );
      return;
    }

    if (pathname === '/search') {
      const q = url.searchParams.get('q') ?? '';
      if (!clean && q.includes("'")) {
        send(
          res,
          500,
          headersFor(),
          `<html><body><pre>You have an error in your SQL syntax near '${escapeHtml(
            q
          )}'</pre></body></html>`
        );
        return;
      }
      const reflected = clean ? escapeHtml(q) : q;
      sendHtml(
        res,
        200,
        `<!doctype html><html><body><h1>Results</h1><div class="result">${reflected}</div></body></html>`
      );
      return;
    }

    if (!clean && pathname === '/.env') {
      send(res, 200, { 'content-type': 'text/plain; charset=utf-8' }, 'API_KEY=dummy\n');
      return;
    }

    if (!clean && pathname === '/.git/HEAD') {
      send(
        res,
        200,
        { 'content-type': 'text/plain; charset=utf-8' },
        'ref: refs/heads/main\n'
      );
      return;
    }

    send(res, 404, headersFor(), 'Not Found\n');
  });

  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject);
      resolve();
    });
  });
  const address = server.address();
  const port = typeof address === 'object' && address ? address.port : 0;

  let closed = false;
  async function close() {
    if (closed) {
      return;
    }
    closed = true;
    for (const socket of sockets) {
      try {
        socket.destroy();
      } catch {
        // Ignore cleanup errors.
      }
    }
    await new Promise((resolve) => server.close(() => resolve()));
    if (typeof server.closeAllConnections === 'function') {
      try {
        server.closeAllConnections();
      } catch {
        // Ignore cleanup errors.
      }
    }
  }

  return { url: `http://127.0.0.1:${port}`, port, requests, close };
}

async function runScanEngine(fixture, options = {}) {
  const engine = createScanEngine(options);
  const target = { url: `${fixture.url}/`, origin: fixture.url };
  const routes = await engine({
    target,
    step: {
      id: 'routes',
      title: 'Route and asset inventory',
      description: 'Discover pages and inputs.'
    },
    prerequisites: []
  });
  const report = await engine({
    target,
    step: {
      id: 'report',
      title: 'Findings and reporting',
      description: 'Run adaptive checks.'
    },
    prerequisites: [
      {
        id: 'routes',
        title: 'Route and asset inventory',
        summary: routes.summary,
        findings: routes.findings
      }
    ]
  });
  return { routes, report };
}

test('scan discovery finds pages, query parameters, and form input surfaces', async () => {
  const fixture = await startPlainHttpServer();
  try {
    const { routes } = await runScanEngine(fixture);
    assert.equal(typeof routes.summary, 'string');
    assert.ok(routes.summary.length > 0);
    assert.ok(routes.findings.length <= 80);
    assert.ok(routes.findings.every((finding) => finding.synthetic === false));
    assert.ok(routes.findings.every((finding) => finding.source === 'scan'));
    assert.ok(routes.findings.every((finding) => finding.category === 'surface'));

    const pageFinding = routes.findings.find(
      (finding) => finding.kind === 'page' && new URL(finding.url).pathname === '/'
    );
    assert.ok(pageFinding);

    const searchSurface = routes.findings.find(
      (finding) =>
        finding.kind === 'input-surface' &&
        (finding.formAction === `${fixture.url}/search` ||
          new URL(finding.formAction || finding.url).pathname === '/search') &&
        Array.isArray(finding.params) &&
        finding.params.includes('q')
    );
    assert.ok(searchSurface);
    assert.equal(searchSurface.method, 'GET');
    assert.equal(typeof searchSurface.url, 'string');
    assert.equal(typeof searchSurface.evidence, 'string');
    assert.equal(typeof searchSurface.contentType, 'string');

    const nextSurface = routes.findings.find(
      (finding) =>
        finding.kind === 'input-surface' &&
        Array.isArray(finding.params) &&
        finding.params.includes('next')
    );
    assert.ok(nextSurface);
  } finally {
    await fixture.close();
  }
});

test('scan engine finds and verifies reflected XSS and SQL injection on /search', async () => {
  const fixture = await startPlainHttpServer();
  try {
    const { report } = await runScanEngine(fixture);
    const exploitFindings = report.findings.filter(
      (finding) => finding.category === 'exploit' && finding.source === 'scan'
    );

    const xssFinding = exploitFindings.find((finding) =>
      /reflected XSS in parameter q/i.test(finding.title)
    );
    assert.ok(xssFinding);
    assert.equal(xssFinding.kind, 'confirmed');
    assert.equal(xssFinding.severity, 'high');
    assert.equal(xssFinding.synthetic, false);
    assert.equal(xssFinding.confirmed, true);
    assert.equal(xssFinding.verified, true);
    assert.match(xssFinding.evidence, /HTTP 200/);
    assert.match(xssFinding.evidence, /GET/);
    assert.match(xssFinding.evidence, /rvn9271/);

    const sqliFinding = exploitFindings.find((finding) =>
      /SQL injection in parameter q/i.test(finding.title)
    );
    assert.ok(sqliFinding);
    assert.equal(sqliFinding.kind, 'confirmed');
    assert.equal(sqliFinding.severity, 'high');
    assert.equal(sqliFinding.synthetic, false);
    assert.equal(sqliFinding.confirmed, true);
    assert.equal(sqliFinding.verified, true);
    assert.match(sqliFinding.evidence, /HTTP 500/);
    assert.match(sqliFinding.evidence, /SQL/i);

    for (const finding of [xssFinding, sqliFinding]) {
      assert.equal(finding.verification.attempts, 2);
      assert.equal(finding.verification.reproduced, true);
      assert.equal(finding.verification.verified, true);
      assert.equal(finding.verification.evidence.length, 2);
      assert.equal(typeof finding.verification.checkedAt, 'string');
    }

    assert.ok(report.verifications.length >= 2);
    for (const verification of report.verifications) {
      assert.equal(verification.id, `verify-${verification.findingId}`);
      assert.equal(verification.attempts, 2);
      assert.equal(verification.reproduced, true);
      assert.equal(verification.verified, true);
      assert.equal(verification.evidence.length, 2);
      assert.equal(typeof verification.checkedAt, 'string');
      assert.equal(typeof verification.raw.first.response.status, 'number');
      assert.equal(typeof verification.raw.second.response.status, 'number');
      assert.equal(verification.raw.first.request.url, verification.raw.second.request.url);
      assert.ok(verification.proof.matched_snippet.length > 0);
      assert.ok(
        report.findings.some((finding) => finding.id === verification.findingId)
      );
    }

    const serialized = JSON.stringify({ report });
    for (const secret of ['session=abc', 'API_KEY=dummy']) {
      assert.equal(serialized.includes(secret), false, `must not expose ${secret}`);
    }
  } finally {
    await fixture.close();
  }
});

test('scan engine reports missing security headers and cookie flags', async () => {
  const fixture = await startPlainHttpServer();
  try {
    const { report } = await runScanEngine(fixture);
    const headerFindings = report.findings.filter(
      (finding) =>
        finding.category === 'exploit' &&
        finding.source === 'scan' &&
        /^Missing .* header$/.test(finding.title)
    );
    assert.ok(
      headerFindings.some((finding) =>
        /Content-Security-Policy/.test(finding.title)
      )
    );
    assert.ok(
      headerFindings.some((finding) => /X-Content-Type-Options/.test(finding.title))
    );
    assert.ok(
      headerFindings.some((finding) => /X-Frame-Options/.test(finding.title))
    );
    assert.equal(
      new Set(headerFindings.map((finding) => finding.title)).size,
      headerFindings.length,
      'missing header findings should be deduplicated by header name across pages'
    );
    for (const finding of headerFindings) {
      assert.match(finding.evidence, /first affected URL: GET/);
      assert.match(finding.evidence, /observed on \d+ pages?/);
    }

    const cookieFindings = report.findings.filter(
      (finding) =>
        finding.category === 'exploit' &&
        finding.source === 'scan' &&
        /Cookie missing security flags/i.test(finding.title)
    );
    assert.equal(
      cookieFindings.length,
      1,
      'missing cookie flag findings should be deduplicated across pages'
    );
    const cookieFinding = cookieFindings[0];
    assert.equal(cookieFinding.severity, 'medium');
    assert.match(cookieFinding.evidence, /first affected URL: GET/);
    assert.match(cookieFinding.evidence, /observed on \d+ pages?/);
    assert.equal(cookieFinding.verified, true);
    assert.match(cookieFinding.evidence, /HttpOnly/);
    assert.match(cookieFinding.evidence, /SameSite/);
    assert.match(cookieFinding.evidence, /Secure/);
    assert.equal(cookieFinding.evidence.includes('session=abc'), false);
    assert.equal(cookieFinding.evidence.includes('abc'), false);
  } finally {
    await fixture.close();
  }
});

test('scan engine finds and verifies exposed .env and .git/HEAD files', async () => {
  const fixture = await startPlainHttpServer();
  try {
    const { report } = await runScanEngine(fixture);
    const envFinding = report.findings.find(
      (finding) => new URL(finding.url).pathname === '/.env'
    );
    assert.ok(envFinding);
    assert.equal(envFinding.severity, 'high');
    assert.equal(envFinding.verified, true);
    assert.equal(envFinding.synthetic, false);
    assert.equal(envFinding.source, 'scan');
    assert.equal(envFinding.evidence.includes('API_KEY=dummy'), false);

    const gitFinding = report.findings.find(
      (finding) => new URL(finding.url).pathname === '/.git/HEAD'
    );
    assert.ok(gitFinding);
    assert.equal(gitFinding.severity, 'high');
    assert.equal(gitFinding.verified, true);
    assert.equal(gitFinding.evidence.includes('refs/heads/main'), false);
  } finally {
    await fixture.close();
  }
});

test('scan engine produces no high/medium findings on a clean server', async () => {
  const fixture = await startPlainHttpServer({ clean: true });
  try {
    const { report } = await runScanEngine(fixture);
    const seriousFindings = report.findings.filter(
      (finding) =>
        finding.severity === 'high' || finding.severity === 'medium'
    );
    assert.deepEqual(seriousFindings, []);
    assert.equal(report.findings.length, 0);
  } finally {
    await fixture.close();
  }
});

test('CLI scan engine also runs the autonomous AI graph loop and merges findings when DEEPSEEK_API_KEY is present', async () => {
  const fixture = await startPlainHttpServer();
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-cli-scan-ai-'));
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
      // Deterministic recon seeds intents before the workers start; the
      // scripted model completes each claimed intent.
      const lastUser = [...body.messages]
        .reverse()
        .find((message) => message.role === 'user');
      const context = JSON.parse(lastUser.content);
      return fakeResponse({
        usage: { prompt_tokens: 60, completion_tokens: 40, total_tokens: 100 },
        choices: [
          {
            message: {
              role: 'assistant',
              content: null,
              tool_calls: [
                {
                  id: `call_complete_${context.currentIntent.id}`,
                  type: 'function',
                  function: {
                    name: 'complete_intent',
                    arguments: JSON.stringify({
                      status: 'done',
                      summary: 'AI scan report summary.'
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
    // access-control seeding passes that would otherwise add extra Facts.
    io.aiEngineOptions = {
      ...(io.aiEngineOptions || {}),
      webChecks: false,
      authDiff: false,
      workers: 1
    };
    const code = await run(
      ['--engine', 'scan', '--state', statePath, fixture.url],
      io
    );
    assert.equal(code, 0, io.err());
    assert.equal(io.err(), '');
    assert.ok(
      fetchBodies.length >= 2,
      `expected recon seeding to claim at least one seeded intent, got ${fetchBodies.length} model calls`
    );

    const state = JSON.parse(await readFile(statePath, 'utf8'));
    assert.equal(state.engine, 'scan');
    assert.equal(state.status, 'completed');
    const routes = state.steps.recon;
    assert.ok(routes.findings.length > 0);
    assert.ok(routes.findings.every((finding) => finding.synthetic === false));
    const proof = state.steps.proof;
    assert.ok(state.graph && typeof state.graph === 'object');
    assert.equal(state.graph.schema, 'revenant.fact-intent-graph.v1');
    assert.ok(proof.summary.includes('AI scan report summary.'));
    assert.ok(
      proof.findings.some(
        (finding) => finding.category === 'exploit' && finding.verified === true
      )
    );
  } finally {
    await fixture.close();
  }
});

test('CLI accepts --engine scan without an API key and works against any http(s) host', async () => {
  const fixture = await startPlainHttpServer();
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-cli-scan-'));
  const statePath = path.join(dir, 'state.json');
  try {
    const io = ioWithInput('y\n', {});
    const code = await run(
      ['--engine', 'scan', '--state', statePath, fixture.url],
      io
    );
    assert.equal(code, 0);
    assert.equal(io.err(), '');
    assert.match(io.out(), /engine=scan/);
    assert.match(io.out(), /Plain-English results:/);

    const state = JSON.parse(await readFile(statePath, 'utf8'));
    assert.equal(state.schema, 'revenant.state.v1');
    assert.equal(state.engine, 'scan');
    assert.equal(state.status, 'completed');
    assert.equal(Object.keys(state.steps).length, 10);
    assert.ok(Object.values(state.steps).every((step) => step.status === 'completed'));
    assert.ok(
      state.steps.recon.findings.every(
        (finding) => finding.synthetic === false && finding.source === 'scan'
      )
    );
    const exploitFindings = state.steps.proof.findings.filter(
      (finding) => finding.category === 'exploit'
    );
    assert.ok(exploitFindings.length > 0);
    assert.ok(exploitFindings.every((finding) => finding.verified === true));
    assert.ok(state.verifications.length > 0);
    assert.ok(
      state.verifications.every(
        (verification) =>
          verification.attempts === 2 && verification.reproduced === true
      )
    );

    for (const argv of [
      ['--engine', 'scan', 'https://example.test/'],
      ['--engine', 'scan', '--insecure', 'https://example.test/']
    ]) {
      const denied = ioWithInput('n\n', {});
      const deniedCode = await run(argv, denied);
      assert.equal(deniedCode, 1);
      assert.equal(denied.err(), '');
      assert.doesNotMatch(denied.out(), /loopback/i);
      assert.match(denied.out(), /Approve this plan\?/);
      assert.match(denied.out(), /not approved/i);
    }
  } finally {
    await fixture.close();
  }
});
