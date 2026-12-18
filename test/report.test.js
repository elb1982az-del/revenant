import test from 'node:test';
import assert from 'node:assert/strict';
import { Readable, Writable } from 'node:stream';
import { mkdtemp, readFile, writeFile, access } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { run } from '../src/cli.js';
import { generateReportHtml } from '../src/report.js';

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

function ioWithInput(input = null) {
  const stdout = captureStream();
  const stderr = captureStream();
  return {
    stdin: Readable.from(input === null ? [] : [/^\s*(y|yes)\s*$/i.test(String(input)) ? `${String(input).replace(/\r?\n$/, '')}\ny\n` : input]),
    stdout: stdout.stream,
    stderr: stderr.stream,
    out: stdout.text,
    err: stderr.text
  };
}

function strictVerificationFixture() {
  const exchange = {
    request: { method: 'GET', url: 'https://example.test/' },
    response: { status: 200, headers: { 'content-type': 'text/html' }, body: 'demo proof' }
  };
  return {
    attempts: 2,
    reproduced: true,
    verified: true,
    evidence: ['Request 1: GET https://example.test/ -> HTTP 200', 'Request 2: GET https://example.test/ -> HTTP 200'],
    checkedAt: '2026-01-02T03:04:08.000Z',
    proof: { type: 'body-includes', snippet: 'demo', matched_snippet: 'demo' },
    raw: { first: exchange, second: exchange }
  };
}

function sampleState() {
  return {
    schema: 'revenant.state.v1',
    runId: 'report-test-run',
    target: { url: 'https://example.test/app', origin: 'https://example.test' },
    engine: 'scan',
    status: 'completed',
    createdAt: '2026-01-02T03:04:05.000Z',
    completedAt: '2026-01-02T03:04:09.000Z',
    summary: 'A compact test assessment.',
    steps: {
      scope: {
        id: 'scope',
        title: 'Scope and authorization confirmation',
        status: 'completed',
        summary: 'Scope confirmed.',
        findings: [],
        startedAt: '2026-01-02T03:04:05.000Z',
        finishedAt: '2026-01-02T03:04:06.000Z'
      },
      report: {
        id: 'report',
        title: 'Findings and reporting',
        status: 'completed',
        summary: 'Report assembled safely.',
        findings: [{ id: 'f1' }, { id: 'f2' }],
        startedAt: '2026-01-02T03:04:06.000Z',
        finishedAt: '2026-01-02T03:04:09.000Z'
      }
    },
    findings: [
      {
        id: 'f1',
        title: 'Reflected XSS <script>alert("xss")</script>',
        severity: 'high',
        description: 'Payload <img src=x onerror=alert(1)> was reflected.',
        url: 'https://example.test/search?q=%3Cscript%3E',
        method: 'GET',
        status: 200,
        evidence: '<html><script>alert("xss")</script></html>',
        stepId: 'report',
        synthetic: false,
        verified: true,
        verification: strictVerificationFixture()
      },
      {
        id: 'f2',
        title: 'Exposed configuration & secrets',
        severity: 'critical',
        description: 'A sensitive configuration file was readable.',
        url: 'https://example.test/.env',
        method: 'GET',
        status: 200,
        evidence: 'DEMO_API_KEY=demo-only-placeholder',
        stepId: 'report',
        synthetic: false,
        verified: false,
        verification: { attempts: 2, reproduced: false, verified: false }
      }
    ],
    graph: {
      schema: 'revenant.fact-intent-graph.v1',
      target: { url: 'https://example.test/app', origin: 'https://example.test' },
      hints: [
        { id: 'hint-001', text: 'focus on <admin>', source: 'operator', addedAt: '2026-01-02T03:04:05.000Z' }
      ],
      facts: [
        {
          id: 'graph-fact-1',
          title: 'Verified graph fact',
          severity: 'high',
          description: 'Verified fact from the graph.',
          evidence: 'demo proof',
          url: 'https://example.test/app',
          method: 'GET',
          status: 200,
          verified: true,
          synthetic: false,
          verification: strictVerificationFixture()
        }
      ],
      intents: [
        {
          id: 'intent-001',
          title: 'Explore admin surface',
          direction: 'Check admin behavior',
          status: 'done',
          claimedBy: 'worker-1',
          summary: 'Admin explored.'
        }
      ],
      workers: []
    },
    verifications: [
      {
        id: 'verify-f1',
        findingId: 'f1',
        ...strictVerificationFixture(),
        evidence: ['first evidence', 'second evidence']
      },
      {
        id: 'verify-f2',
        findingId: 'f2',
        attempts: 2,
        reproduced: false,
        verified: false,
        reason: 'Second request differed.',
        evidence: ['first evidence', 'second evidence'],
        checkedAt: '2026-01-02T03:04:08.000Z'
      }
    ]
  };
}

test('generateReportHtml renders target, findings, severity classes, verification badges, and escapes content', () => {
  const html = generateReportHtml(sampleState());

  assert.ok(html.startsWith('<!doctype html>'));
  assert.ok(html.includes('https://example.test/app'));
  assert.ok(html.includes('Reflected XSS'));
  assert.ok(html.includes('Exposed configuration'));
  assert.ok(html.includes('severity-high'));
  assert.ok(html.includes('severity-critical'));
  assert.ok(html.includes('Verified 2/2'));
  assert.ok(html.includes('Unverified'));
  assert.ok(html.includes('Fact-Intent Graph'));
  assert.ok(html.includes('Verified graph fact'));
  assert.ok(html.includes('Explore admin surface'));
  assert.ok(html.includes('focus on &lt;admin&gt;'));
  assert.ok(html.includes('Scope and authorization confirmation'));
  assert.ok(html.includes('Generated by Revenant'));
  assert.match(html, /authorized/i);

  // Dangerous state content must be escaped, never emitted as live markup.
  assert.ok(!html.includes('<script>alert("xss")</script>'));
  assert.ok(!html.includes('<img src=x onerror=alert(1)>'));
  assert.ok(html.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'));

  // Self-contained: no external assets, fonts, CDNs, or requests.
  assert.ok(!/<link\b/i.test(html));
  assert.ok(!/<img\b/i.test(html));
  assert.ok(!/\bsrc\s*=\s*["']https?:/i.test(html));
  assert.ok(!/url\(\s*["']?https?:/i.test(html));
  assert.ok(!/@import\b/i.test(html));
  assert.ok(!/fonts\.googleapis/i.test(html));
});

test('generateReportHtml sorts findings by severity, verification, then synthetic status', () => {
  const html = generateReportHtml({
    target: { url: 'https://order.example.test/', origin: 'https://order.example.test' },
    engine: 'scan',
    status: 'completed',
    findings: [
      { id: 'low-verified', title: 'Order Low Verified', severity: 'low', verified: true, verification: strictVerificationFixture() },
      { id: 'info-synthetic', title: 'Order Info Synthetic', severity: 'info', synthetic: true },
      { id: 'critical-unverified', title: 'Order Critical Unverified', severity: 'critical', verified: false },
      { id: 'high-synthetic', title: 'Order High Synthetic', severity: 'high', synthetic: true, verified: true, verification: strictVerificationFixture() },
      { id: 'critical-verified', title: 'Order Critical Verified', severity: 'critical', verified: true, verification: strictVerificationFixture() },
      { id: 'high-verified', title: 'Order High Verified', severity: 'high', verified: true, verification: strictVerificationFixture() },
      { id: 'critical-verified-synthetic', title: 'Order Critical Verified Synthetic', severity: 'critical', synthetic: true, verified: true, verification: strictVerificationFixture() },
      { id: 'bogus', title: 'Order Bogus Severity', severity: 'not-a-severity' }
    ],
    steps: {}
  });

  const order = [
    'Order Critical Verified',
    'Order Critical Verified Synthetic',
    'Order Critical Unverified',
    'Order High Verified',
    'Order High Synthetic',
    'Order Low Verified',
    'Order Bogus Severity',
    'Order Info Synthetic'
  ];
  const positions = order.map((title) => html.indexOf(title));
  for (const position of positions) {
    assert.notEqual(position, -1);
  }
  for (let i = 1; i < positions.length; i += 1) {
    assert.ok(positions[i] > positions[i - 1], `expected "${order[i]}" after "${order[i - 1]}"`);
  }

  // Filtering/search hooks must survive the reorder.
  assert.ok(html.includes('data-severity="critical"'));
  assert.ok(html.includes('data-search="'));
  assert.ok(html.includes('id="finding-search"'));
});

test('generateReportHtml works with zero findings and failed status', () => {
  const html = generateReportHtml({
    target: { url: 'https://empty.example.test/', origin: 'https://empty.example.test' },
    engine: 'dummy',
    status: 'failed',
    findings: [],
    steps: {},
    verifications: []
  });

  assert.ok(html.includes('https://empty.example.test/'));
  assert.ok(html.includes('No findings recorded'));
  assert.ok(html.includes('status-failed'));
  assert.ok(html.includes('0 findings'));
  assert.ok(!html.includes('class="finding-card'));
});

test('CLI report writes HTML to --out path and flags can appear before or after the state argument', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-report-'));
  const statePath = path.join(dir, 'state.json');
  await writeFile(statePath, JSON.stringify(sampleState()), 'utf8');

  const outputA = path.join(dir, 'nested', 'report-a.html');
  const ioA = ioWithInput();
  const codeA = await run(['report', statePath, '--out', outputA], ioA);
  assert.equal(codeA, 0);
  assert.equal(ioA.err(), '');
  assert.ok(ioA.out().includes(outputA));
  const htmlA = await readFile(outputA, 'utf8');
  assert.ok(htmlA.includes('https://example.test/app'));
  assert.ok(htmlA.includes('Reflected XSS'));

  const outputB = path.join(dir, 'report-b.html');
  const ioB = ioWithInput();
  const codeB = await run(['--out', outputB, 'report', statePath], ioB);
  assert.equal(codeB, 0);
  assert.equal(ioB.err(), '');
  assert.ok((await readFile(outputB, 'utf8')).includes('severity-critical'));

  const outputC = path.join(dir, 'report-c.html');
  const ioC = ioWithInput();
  const codeC = await run(['report', '--out=' + outputC, statePath], ioC);
  assert.equal(codeC, 0);
  await access(outputC);
});

test('CLI report defaults to revenant-report.html in the current directory', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-report-default-'));
  const statePath = path.join(dir, 'state.json');
  await writeFile(statePath, JSON.stringify(sampleState()), 'utf8');
  const io = ioWithInput();
  io.cwd = dir;
  const code = await run(['report', statePath], io);
  assert.equal(code, 0);
  assert.ok(io.out().includes(path.join(dir, 'revenant-report.html')));
  const html = await readFile(path.join(dir, 'revenant-report.html'), 'utf8');
  assert.ok(html.includes('https://example.test/app'));
});

test('CLI help lists report and report command errors exit 2 with Error:', async () => {
  const helpIo = ioWithInput();
  assert.equal(await run(['--help'], helpIo), 0);
  assert.match(helpIo.out(), /report <state\.json>/);
  assert.match(helpIo.out(), /--out/);

  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-report-errors-'));
  const missingPath = path.join(dir, 'missing.json');
  const invalidJsonPath = path.join(dir, 'invalid.json');
  await writeFile(invalidJsonPath, '{ not json', 'utf8');
  const invalidStatePath = path.join(dir, 'not-state.json');
  await writeFile(invalidStatePath, '[]', 'utf8');

  const cases = [
    ['report'],
    ['report', missingPath],
    ['report', invalidJsonPath, '--out', path.join(dir, 'x.html')],
    ['report', missingPath, '--bogus'],
    ['report', '--bogus'],
    ['report', '--out'],
    ['report', path.join(dir, 'a.json'), path.join(dir, 'b.json')]
  ];
  for (const argv of cases) {
    const io = ioWithInput();
    const code = await run(argv, io);
    assert.equal(code, 2, `argv: ${JSON.stringify(argv)}`);
    assert.match(io.err(), /^Error:/m, `argv: ${JSON.stringify(argv)}`);
    assert.equal(io.out(), '');
  }

  const invalidStateIo = ioWithInput();
  const invalidStateCode = await run(
    ['report', invalidStatePath, '--out', path.join(dir, 'x.html')],
    invalidStateIo
  );
  assert.equal(invalidStateCode, 2);
  assert.match(invalidStateIo.err(), /^Error:/);
});
