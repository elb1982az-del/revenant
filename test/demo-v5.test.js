import test from 'node:test';
import assert from 'node:assert/strict';
import { Writable } from 'node:stream';
import { mkdtemp, readFile, writeFile, access } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { startDemoLab, DEMO_BUGS } from '../examples/demo-lab.mjs';
import { runDemoChecks } from '../src/web/demo-runner.js';
import {
  computeStrictVerification,
  findingStrictlyVerified
} from '../src/web/strict-evidence.js';
import {
  toSarif,
  toEvidenceJson
} from '../src/export.js';
import { run, USAGE, runExport } from '../src/cli.js';
import {
  assertTargetInScope,
  normalizeScope,
  ScopeError
} from '../src/scope.js';
import {
  renderDashboard,
  computeProofChain,
  renderProofChain,
  renderEvidenceExports
} from '../src/menu.js';
import { generateReportHtml } from '../src/report.js';
import { rawRequest } from '../src/web/http.js';
import http from 'node:http';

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

function makeIo(overrides = {}) {
  const stdout = captureStream();
  const stderr = captureStream();
  return {
    stdout: stdout.stream,
    stderr: stderr.stream,
    out: stdout.text,
    err: stderr.text,
    ...overrides
  };
}

async function cleanLab() {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    const headers = {
      'content-type': 'text/html',
      'content-security-policy': "default-src 'self'",
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY'
    };
    if (url.pathname === '/login') {
      headers['set-cookie'] = 'session=clean; HttpOnly; SameSite=Lax; Path=/';
    }
    if (url.pathname === '/api/profile') {
      headers['access-control-allow-origin'] = 'http://127.0.0.1';
      res.writeHead(200, { ...headers, 'content-type': 'application/json' });
      res.end(JSON.stringify({ user: 'clean' }));
      return;
    }
    res.writeHead(404, headers);
    res.end('<html><body>Not found</body></html>');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  return {
    url: `http://127.0.0.1:${port}`,
    close: () => new Promise((resolve) => server.close(resolve))
  };
}

test('demo lab returns all 16 bugs with two matching raw responses', async () => {
  const lab = await startDemoLab({ port: 0 });
  try {
    assert.equal(lab.host, '127.0.0.1');
    assert.equal(DEMO_BUGS.length, 16);
    const result = await runDemoChecks(lab.url);
    assert.equal(result.findings.length, 16);
    assert.equal(result.summary.findings, 16);
    assert.equal(result.summary.verified, 16);
    assert.equal(result.summary.reproduced, 16);
    for (const finding of result.findings) {
      assert.equal(findingStrictlyVerified(finding), true, finding.id);
      assert.equal(finding.verification.attempts, 2);
    }
    const ids = new Set(result.findings.map((f) => f.bug));
    assert.equal(ids.size, 16);
    assert.ok(result.elapsedMs >= 0 && result.elapsedMs < 120000);
  } finally {
    await lab.close();
  }
});

test('clean control server yields 0 findings', async () => {
  const lab = await cleanLab();
  try {
    const result = await runDemoChecks(lab.url);
    assert.equal(result.summary.verified, 0);
    assert.equal(result.verifiedFacts.length, 0);
    assert.equal(result.summary.reproduced, 0);
  } finally {
    await lab.close();
  }
});

test('strict two-run gating: a flaky/failing second run does not verify', async () => {
  const lab = await startDemoLab({ port: 0 });
  try {
    const result = await runDemoChecks(lab.url, {
      secondResponseOverride: (second) => ({
        ...second,
        response: {
          status: 200,
          headers: {
            'content-type': 'text/html',
            'content-security-policy': "default-src 'self'",
            'x-content-type-options': 'nosniff',
            'x-frame-options': 'DENY'
          },
          body: 'clean control response with no bug markers'
        }
      })
    });
    assert.equal(result.summary.verified, 0);
    assert.equal(result.verifiedFacts.length, 0);
    for (const finding of result.findings) {
      assert.equal(findingStrictlyVerified(finding), false);
    }
  } finally {
    await lab.close();
  }
});

test('model-style verified:true label without raw exchanges never counts', () => {
  const fake = {
    id: 'fake',
    title: 'Model claim',
    severity: 'high',
    verified: true,
    verification: {
      attempts: 2,
      reproduced: true,
      verified: true,
      proof: { type: 'body-includes', snippet: 'x' },
      raw: {}
    }
  };
  assert.equal(findingStrictlyVerified(fake), false);
});

test('demo CLI runs end to end under 120s and writes SARIF/JSON/HTML with no secret leaks', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-demo-out-'));
  const io = makeIo({ cwd: dir });
  const started = Date.now();
  const code = await run(['demo', '--no-color'], io);
  const elapsed = Date.now() - started;
  assert.equal(code, 0, io.err());
  assert.ok(elapsed < 120000, `demo took ${elapsed}ms`);
  const out = io.out();
  assert.match(out, /16 real bugs · 16 reproduced · strict two-run proof/);
  assert.match(out, /AUTHORIZED LAB TESTING ONLY/);
  assert.match(out, /16 \/ 16 reproduced/);
  assert.match(out, /first ✓ \/ second ✓ \/ proof ✓/);
  assert.match(out, /Authorized lab testing only/);

  const outDir = path.join(dir, 'demo-out');
  const sarifPath = path.join(outDir, 'revenant.sarif');
  const jsonPath = path.join(outDir, 'evidence.json');
  const htmlPath = path.join(outDir, 'report.html');
  await access(sarifPath);
  await access(jsonPath);
  await access(htmlPath);

  const sarif = JSON.parse(await readFile(sarifPath, 'utf8'));
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.name, 'Revenant');
  assert.equal(sarif.runs[0].results.length, 16);
  assert.equal(sarif.runs[0].properties.strictTwoRunProof, true);
  assert.match(sarif.runs[0].properties.authorizationNote, /Authorized lab testing only/);
  assert.equal(sarif.runs[0].properties.scope.engagement, 'Local lab demo');
  for (const result of sarif.runs[0].results) {
    assert.equal(result.properties.verified, true);
    assert.equal(result.properties.proof.matched, true);
    assert.equal(typeof result.properties.proof.firstHash, 'string');
    assert.equal(typeof result.properties.proof.secondHash, 'string');
  }

  const evidence = JSON.parse(await readFile(jsonPath, 'utf8'));
  assert.equal(evidence.schema, 'revenant.evidence.v1');
  assert.equal(evidence.summary.findings, 16);
  assert.equal(evidence.summary.verified, 16);
  assert.equal(evidence.summary.reproduced, 16);
  assert.equal(evidence.facts.length, 16);
  assert.equal(evidence.verifications.length, 16);
  assert.equal(evidence.scope.engagement, 'Local lab demo');
  assert.match(evidence.authorizationNote, /Authorized lab testing only/);

  const html = await readFile(htmlPath, 'utf8');
  assert.match(html, /Authorized lab testing only/);
  assert.match(html, /Local lab demo/);

  const combined = `${out}\n${JSON.stringify(sarif)}\n${JSON.stringify(evidence)}\n${html}`;
  for (const secret of [
    'demo-only-placeholder',
    'demo-session-placeholder',
    'demo-admin-placeholder'
  ]) {
    assert.equal(combined.includes(secret), false, `leaked ${secret}`);
  }
});

test('toSarif shape, severity levels, locations, and properties', () => {
  const exchange = {
    request: { method: 'GET', url: 'http://127.0.0.1:1/x' },
    response: { status: 200, headers: { 'content-type': 'text/html' }, body: 'proof' }
  };
  const verification = computeStrictVerification({
    first: exchange,
    second: exchange,
    proof: { type: 'body-includes', snippet: 'proof' }
  });
  const state = {
    schema: 'revenant.state.v1',
    target: { kind: 'url', url: 'http://127.0.0.1:1/', origin: 'http://127.0.0.1:1' },
    scope: {
      engagement: 'Lab',
      authorizedBy: 'Owner',
      authorizationNote: 'Authorized lab testing only.',
      targets: ['127.0.0.1']
    },
    findings: [
      {
        id: 'crit',
        title: 'Critical thing',
        severity: 'critical',
        url: 'http://127.0.0.1:1/x',
        method: 'GET',
        verification
      },
      {
        id: 'med',
        title: 'Medium thing',
        severity: 'medium',
        url: 'http://127.0.0.1:1/y',
        method: 'GET',
        verified: true,
        verification: { attempts: 2, reproduced: true, proof: { type: 'status', status: 200 }, raw: {} }
      },
      {
        id: 'low',
        title: 'Low thing',
        severity: 'low',
        url: 'http://127.0.0.1:1/z',
        method: 'GET'
      }
    ]
  };
  const sarif = toSarif(state, { generatedAt: '2026-01-01T00:00:00.000Z' });
  assert.equal(sarif.version, '2.1.0');
  assert.ok(typeof sarif.$schema === 'string' && sarif.$schema.length > 0);
  assert.equal(sarif.runs.length, 1);
  assert.equal(sarif.runs[0].tool.driver.name, 'Revenant');
  assert.ok(Array.isArray(sarif.runs[0].tool.driver.rules));
  assert.equal(sarif.runs[0].tool.driver.rules.length, 3);
  for (const rule of sarif.runs[0].tool.driver.rules) {
    assert.ok(rule.shortDescription && typeof rule.shortDescription.text === 'string');
  }
  const [crit, med, low] = sarif.runs[0].results;
  assert.equal(crit.level, 'error');
  assert.equal(med.level, 'warning');
  assert.equal(low.level, 'note');
  assert.equal(crit.properties.verified, true);
  assert.equal(crit.properties.proof.matched, true);
  assert.equal(med.properties.verified, false);
  assert.equal(med.properties.proof.matched, false);
  assert.equal(crit.locations[0].physicalLocation.artifactLocation.uri, 'http://127.0.0.1:1/x');
  assert.deepEqual(sarif.runs[0].properties.scope.targets, ['127.0.0.1']);
  assert.equal(sarif.runs[0].properties.strictTwoRunProof, true);
  assert.equal(sarif.runs[0].properties.generatedAt, '2026-01-01T00:00:00.000Z');
});

test('toEvidenceJson redacts secrets and records two-run proof metadata', () => {
  const exchange = {
    request: {
      method: 'GET',
      url: 'http://127.0.0.1:1/x?token=abcd',
      headers: { cookie: 'session=supersecret', authorization: 'Bearer tok123' }
    },
    response: {
      status: 200,
      headers: { 'content-type': 'text/html', 'set-cookie': 'session=supersecret; Path=/' },
      body: 'API_KEY=plaintextsecret proof'
    }
  };
  const verification = computeStrictVerification({
    first: exchange,
    second: exchange,
    proof: { type: 'body-includes', snippet: 'proof' }
  });
  const state = {
    schema: 'revenant.state.v1',
    target: { kind: 'url', url: 'http://127.0.0.1:1/', origin: 'http://127.0.0.1:1' },
    findings: [
      {
        id: 'f1',
        title: 'Leak',
        severity: 'high',
        description: 'API_KEY=plaintextsecret',
        evidence: 'API_KEY=plaintextsecret',
        url: 'http://127.0.0.1:1/x',
        method: 'GET',
        verification
      }
    ],
    graph: {
      facts: [
        {
          id: 'f1',
          title: 'Leak',
          severity: 'high',
          verification
        }
      ]
    },
    verifications: [{ ...verification, id: 'verify-f1', findingId: 'f1' }]
  };
  const evidence = toEvidenceJson(state, { generatedAt: '2026-01-01T00:00:00.000Z' });
  assert.equal(evidence.schema, 'revenant.evidence.v1');
  assert.equal(evidence.summary.verified, 1);
  assert.equal(evidence.facts.length, 1);
  assert.equal(evidence.facts[0].proof.matched, true);
  assert.equal(typeof evidence.facts[0].proof.firstHash, 'string');
  assert.equal(typeof evidence.facts[0].proof.secondHash, 'string');
  assert.ok(evidence.facts[0].proof.checkedAt);
  const serialized = JSON.stringify(evidence);
  assert.equal(serialized.includes('plaintextsecret'), false);
  assert.equal(serialized.includes('supersecret'), false);
  assert.equal(serialized.includes('tok123'), false);
});

test('export CLI exit codes: valid writes files, invalid exits 2', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-export-'));
  const statePath = path.join(dir, 'state.json');
  const state = {
    schema: 'revenant.state.v1',
    target: { kind: 'url', url: 'http://127.0.0.1:1/', origin: 'http://127.0.0.1:1' },
    findings: [
      { id: 'x', title: 'X', severity: 'high', url: 'http://127.0.0.1:1/x' }
    ]
  };
  await writeFile(statePath, JSON.stringify(state), 'utf8');
  const outDir = path.join(dir, 'out');
  const io = makeIo();
  const code = await runExport([statePath, '--out-dir', outDir], io);
  assert.equal(code, 0, io.err());
  assert.match(io.out(), /revenant\.sarif/);
  assert.match(io.out(), /evidence\.json/);
  const sarif = JSON.parse(await readFile(path.join(outDir, 'revenant.sarif'), 'utf8'));
  const evidence = JSON.parse(await readFile(path.join(outDir, 'evidence.json'), 'utf8'));
  assert.equal(sarif.version, '2.1.0');
  assert.equal(evidence.schema, 'revenant.evidence.v1');

  // Invalid JSON state -> exit 2
  const badPath = path.join(dir, 'bad.json');
  await writeFile(badPath, '{not json', 'utf8');
  const badIo = makeIo();
  assert.equal(await runExport([badPath, '--out-dir', outDir], badIo), 2);

  // Valid JSON but not a state -> exit 2
  const notState = path.join(dir, 'notstate.json');
  await writeFile(notState, JSON.stringify({ hello: 'world' }), 'utf8');
  const nsIo = makeIo();
  assert.equal(await runExport([notState, '--out-dir', outDir], nsIo), 2);

  // explicit --sarif / --json paths
  const s2 = path.join(dir, 'custom.sarif');
  const j2 = path.join(dir, 'custom.json');
  const cIo = makeIo();
  assert.equal(await runExport([statePath, '--sarif', s2, '--json', j2], cIo), 0);
  await access(s2);
  await access(j2);
});

test('scope validation: in-scope accepted, out-of-scope rejected before any request', async () => {
  const scope = normalizeScope({
    engagement: 'Lab',
    authorizedBy: 'Owner',
    authorizationNote: 'Authorized lab testing only.',
    targets: ['http://127.0.0.1:8080', '127.0.0.1', 'example.test', '10.0.0.0/24']
  });
  assert.equal(
    assertTargetInScope(scope, { kind: 'url', url: 'http://127.0.0.1:8080/', origin: 'http://127.0.0.1:8080' }),
    true
  );
  assert.equal(
    assertTargetInScope(scope, { kind: 'url', url: 'https://example.test/path', origin: 'https://example.test' }),
    true
  );
  assert.equal(
    assertTargetInScope(scope, { kind: 'host', host: '10.0.0.5', port: null, cidr: null }),
    true
  );
  assert.throws(
    () => assertTargetInScope(scope, { kind: 'url', url: 'https://evil.test/', origin: 'https://evil.test' }),
    ScopeError
  );
});

test('CLI --scope rejects out-of-scope target with exit 2 and zero requests/probes', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-scope-'));
  const scopePath = path.join(dir, 'scope.json');
  await writeFile(
    scopePath,
    JSON.stringify({
      engagement: 'Local lab demo',
      authorizedBy: 'Lab owner',
      authorizationNote: 'Authorized lab testing only - local loopback demo target.',
      targets: ['127.0.0.1']
    }),
    'utf8'
  );
  let fetchCalls = 0;
  const io = makeIo({
    cwd: dir,
    fetchImpl: async () => {
      fetchCalls += 1;
      throw new Error('network must not be called');
    },
    stdin: (await import('node:stream')).Readable.from(['y\n'])
  });
  const code = await run(
    ['--engine', 'dummy', '--scope', scopePath, 'https://example.test'],
    io
  );
  assert.equal(code, 2);
  assert.match(io.err(), /Error: target .* is outside the engagement scope file/);
  assert.equal(fetchCalls, 0);
});

test('CLI --scope malformed file exits 2 with zero activity', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-scope-bad-'));
  const scopePath = path.join(dir, 'scope.json');
  await writeFile(scopePath, '{bad json', 'utf8');
  const io = makeIo({ cwd: dir });
  const code = await run(['--engine', 'dummy', '--scope', scopePath, 'http://127.0.0.1:1234'], io);
  assert.equal(code, 2);
  assert.match(io.err(), /Error:/);
});

test('CLI --scope in-scope prints authorization line in plan preview and stores scope in state', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-scope-ok-'));
  const scopePath = path.join(dir, 'scope.json');
  await writeFile(
    scopePath,
    JSON.stringify({
      engagement: 'Local lab demo',
      authorizedBy: 'Lab owner',
      authorizationNote: 'Authorized lab testing only - local loopback demo target.',
      targets: ['example.test']
    }),
    'utf8'
  );
  const statePath = path.join(dir, 'state.json');
  const { Readable } = await import('node:stream');
  const io = makeIo({
    cwd: dir,
    stdin: Readable.from(['y\ny\n'])
  });
  const code = await run(
    ['--engine', 'dummy', '--scope', scopePath, '--state', statePath, 'https://example.test'],
    io
  );
  assert.equal(code, 0, io.err());
  assert.match(io.out(), /Authorization: Authorized lab testing only - local loopback demo target\./);
  assert.match(io.out(), /Engagement: Local lab demo/);
  const state = JSON.parse(await readFile(statePath, 'utf8'));
  assert.equal(state.scope.engagement, 'Local lab demo');
  assert.equal(state.scope.authorizedBy, 'Lab owner');
  assert.deepEqual(state.scope.targets, ['example.test']);
});

test('dashboard new sections: proof chain, evidence exports, scope header at wide and compact widths', () => {
  const exchange = {
    request: { method: 'GET', url: 'http://127.0.0.1:1/x' },
    response: { status: 200, headers: { 'content-type': 'text/html' }, body: 'proof' }
  };
  const verification = computeStrictVerification({
    first: exchange,
    second: exchange,
    proof: { type: 'body-includes', snippet: 'proof' }
  });
  const state = {
    schema: 'revenant.state.v1',
    target: { kind: 'url', url: 'http://127.0.0.1:1/', origin: 'http://127.0.0.1:1' },
    engine: 'demo',
    status: 'completed',
    createdAt: '2026-01-01T00:00:00.000Z',
    completedAt: '2026-01-01T00:00:01.000Z',
    steps: {},
    scope: {
      engagement: 'Local lab demo',
      authorizedBy: 'Lab owner',
      authorizationNote: 'Authorized lab testing only - local loopback demo target.',
      targets: ['http://127.0.0.1:1', '127.0.0.1']
    },
    findings: [
      {
        id: 'f1',
        title: 'Verified finding',
        severity: 'critical',
        description: 'desc',
        evidence: 'proof',
        url: 'http://127.0.0.1:1/x',
        method: 'GET',
        verification
      }
    ],
    graph: { facts: [{ id: 'f1', title: 'Verified finding', severity: 'critical', method: 'GET', url: 'http://127.0.0.1:1/x', verification }] },
    exports: {
      sarif: '/tmp/demo-out/revenant.sarif',
      json: '/tmp/demo-out/evidence.json',
      html: '/tmp/demo-out/report.html'
    }
  };
  const wide = renderDashboard(state, { width: 104, color: true });
  assert.match(wide, /Engagement: Local lab demo/);
  assert.match(wide, /Authorized lab testing only/);
  assert.match(wide, /PROOF CHAIN/);
  assert.match(wide, /first ✓ \/ second ✓ \/ proof ✓/);
  assert.match(wide, /EVIDENCE EXPORTS/);
  assert.match(wide, /\/tmp\/demo-out\/revenant\.sarif/);

  const compact = renderDashboard(state, { width: 60, color: false });
  assert.match(compact, /Proof chain/);
  assert.match(compact, /first ✓ \/ second ✓ \/ proof ✓/);
  assert.match(compact, /\/tmp\/demo-out\/evidence\.json/);
  for (const line of compact.split('\n')) {
    assert.ok(Array.from(line.replace(/\x1b\[[0-9;]*m/g, '')).length <= 60, `overflow: ${line}`);
  }

  // Existing behavior unaffected when no facts/exports are present.
  const plain = renderDashboard(
    {
      schema: 'revenant.state.v1',
      target: 'https://example.test',
      engine: 'dummy',
      status: 'completed',
      steps: {},
      findings: []
    },
    { width: 72, color: false }
  );
  assert.equal(plain.includes('Proof chain'), false);
  assert.equal(plain.includes('Evidence exports'), false);
  assert.equal(computeProofChain(state).length, 1);
  assert.match(renderProofChain(state).join('\n'), /Verified finding/);
  assert.match(renderEvidenceExports(state).join('\n'), /Verified count: 1/);
});

test('HTML report includes engagement scope and authorization line', () => {
  const html = generateReportHtml({
    schema: 'revenant.state.v1',
    target: { kind: 'url', url: 'http://127.0.0.1:1/', origin: 'http://127.0.0.1:1' },
    findings: [],
    scope: {
      engagement: 'Local lab demo',
      authorizedBy: 'Lab owner',
      authorizationNote: 'Authorized lab testing only - local loopback demo target.',
      targets: ['127.0.0.1']
    }
  });
  assert.match(html, /Authorized lab testing only - local loopback demo target\./);
  assert.match(html, /Local lab demo/);
  assert.match(html, /Lab owner/);
  assert.match(html, /127\.0\.0\.1/);
});

test('demo with explicit --scope rejects out-of-scope scope file? bundled scope is in-scope', async () => {
  // Demo uses the bundled scope automatically; passing examples/scope.demo.json
  // works too.
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-demo-scope-'));
  const io = makeIo({ cwd: dir });
  const code = await run(
    ['demo', '--scope', path.resolve('examples/scope.demo.json'), '--no-color'],
    io
  );
  assert.equal(code, 0, io.err());
  assert.match(io.out(), /16 real bugs · 16 reproduced/);
  assert.match(io.out(), /Authorized lab testing only/);
});

test('USAGE documents demo, export, --scope', () => {
  assert.match(USAGE, /revenant demo/);
  assert.match(USAGE, /revenant export/);
  assert.match(USAGE, /--scope <file>/);
});
