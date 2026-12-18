import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { Readable, Writable } from 'node:stream';
import { mkdtemp, mkdir, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import {
  OPERATORS,
  MENU_CHOICES,
  computeOperators,
  computeFindingsSummary,
  getTerminalWidth,
  renderDashboard,
  runMenu,
  showStatus,
  stopActiveOperation
} from '../src/menu.js';
import { run, USAGE } from '../src/cli.js';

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

function createIo(lines, overrides = {}) {
  const stdout = captureStream();
  const stderr = captureStream();
  return {
    stdin: Readable.from(lines),
    stdout: stdout.stream,
    stderr: stderr.stream,
    out: stdout.text,
    err: stderr.text,
    ...overrides
  };
}

async function makeTempHome() {
  const home = await mkdtemp(path.join(tmpdir(), 'revenant-menu-'));
  const activeOpPath = path.join(home, '.revenant', 'active-op.json');
  return { home, activeOpPath };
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
    checkedAt: '2026-01-01T00:00:01.000Z',
    proof: { type: 'body-includes', snippet: 'demo', matched_snippet: 'demo' },
    raw: { first: exchange, second: exchange }
  };
}

function fixtureState() {
  const plan = [
    'scope',
    'baseline',
    'routes',
    'transport',
    'auth',
    'authz',
    'input',
    'report'
  ].map((id) => ({ id, status: 'completed', dependsOn: [] }));
  const steps = {};
  for (const id of plan.map((step) => step.id)) {
    steps[id] = {
      id,
      title: id,
      status: 'completed',
      summary: `${id} completed`,
      findings: []
    };
  }
  return {
    schema: 'revenant.state.v1',
    runId: 'menu-fixture-run',
    target: {
      kind: 'url',
      url: 'https://example.test',
      origin: 'https://example.test'
    },
    engine: 'dummy',
    status: 'completed',
    createdAt: '2026-01-01T00:00:00.000Z',
    completedAt: '2026-01-01T00:00:12.000Z',
    plan,
    steps,
    findings: [
      {
        id: 'f-critical',
        title: 'Critical fixture finding',
        severity: 'critical',
        description: 'Critical issue.',
        evidence: 'critical evidence',
        synthetic: false,
        verified: true,
        verification: strictVerificationFixture()
      },
      {
        id: 'f-high',
        title: 'High fixture finding',
        severity: 'high',
        description: 'High issue.',
        evidence: 'high evidence',
        synthetic: false,
        verified: true,
        verification: strictVerificationFixture()
      },
      {
        id: 'f-medium',
        title: 'Medium fixture finding',
        severity: 'medium',
        description: 'Medium issue.',
        evidence: 'medium evidence',
        synthetic: false,
        verified: false
      },
      {
        id: 'f-low',
        title: 'Low fixture finding',
        severity: 'low',
        description: 'Low issue.',
        evidence: 'low evidence',
        synthetic: false,
        verified: null
      },
      {
        id: 'f-info',
        title: 'Info fixture finding',
        severity: 'info',
        description: 'Info issue.',
        evidence: 'info evidence',
        synthetic: false,
        verified: null
      }
    ]
  };
}

function longEvidenceState() {
  const state = fixtureState();
  state.target = {
    kind: 'url',
    url: 'https://example.test/very/long/path/with/many/segments?token=abcdefghijklmnopqrstuvwxyz0123456789'
  };
  state.findings = [
    {
      id: 'f-critical-long',
      title:
        'Critical fixture finding with a long descriptive title for narrow terminals',
      severity: 'critical',
      description:
        'Critical issue with a long description that should wrap cleanly across narrow lines.',
      evidence:
        'critical evidence with a long URL https://example.test/evidence/abcdefghijklmnopqrstuvwxyz0123456789?proof=verified and trailing words',
      method: 'GET',
      url: 'https://example.test/very/long/request/path/abcdefghijklmnopqrstuvwxyz0123456789',
      status: 200,
      synthetic: false,
      verified: true,
      verification: strictVerificationFixture()
    },
    ...fixtureState().findings.slice(1)
  ];
  return state;
}

function stripAnsiText(value) {
  return String(value).replace(/\x1b\[[0-9;]*m/g, '');
}

function visibleLineWidths(text) {
  return stripAnsiText(text)
    .split('\n')
    .map((line) => Array.from(line).length);
}

function fakeChild(pid = 4242) {
  const child = new EventEmitter();
  child.pid = pid;
  const writes = [];
  child.writes = writes;
  child.stdin = {
    write(chunk) {
      writes.push(String(chunk));
    },
    end() {
      child.stdinEnded = true;
    }
  };
  child.stdout = new EventEmitter();
  child.stderr = new EventEmitter();
  return child;
}

test('menu exposes exactly the four required choices and exits cleanly on Exit or EOF', async () => {
  assert.deepEqual(
    MENU_CHOICES.map((choice) => [choice.key, choice.label]),
    [
      ['1', 'Start New Operation'],
      ['2', 'View Status'],
      ['3', 'Stop Operation'],
      ['4', 'Exit']
    ]
  );
  assert.deepEqual(
    OPERATORS.map((operator) => [operator.name, operator.phase]),
    [
      ['Recon', 'Reconnaissance'],
      ['Scanner', 'Discovery'],
      ['Exploiter', 'Initial Access'],
      ['Infiltrator', 'Lateral Movement'],
      ['Exfiltrator', 'Exfiltration'],
      ['Ghost', 'Persistence'],
      ['Coordinator', 'C2'],
      ['Analyst', 'Reporting']
    ]
  );

  const { home, activeOpPath } = await makeTempHome();
  const exitIo = createIo(['4\n'], {
    env: { HOME: home },
    activeOpPath
  });
  assert.equal(await runMenu(exitIo), 0);
  assert.match(exitIo.out(), /Management Menu/);
  assert.match(exitIo.out(), /1\) Start New Operation/);
  assert.match(exitIo.out(), /2\) View Status/);
  assert.match(exitIo.out(), /3\) Stop Operation/);
  assert.match(exitIo.out(), /4\) Exit/);
  assert.match(exitIo.out(), /Exiting management menu/);

  const eofIo = createIo([], { env: { HOME: home }, activeOpPath });
  const start = Date.now();
  assert.equal(await runMenu(eofIo), 0);
  assert.ok(Date.now() - start < 2000, 'EOF must not spin in a busy loop');
});

test('start operation plan approval gate blocks any spawn when denied', async () => {
  const { home, activeOpPath } = await makeTempHome();
  let spawnCalls = 0;
  const io = createIo(
    ['1\n', 'https://example.test\n', 'dummy\n', 'n\n', '4\n'],
    {
      env: { HOME: home },
      activeOpPath,
      spawn: () => {
        spawnCalls += 1;
        return fakeChild();
      }
    }
  );
  assert.equal(await runMenu(io), 0);
  assert.equal(spawnCalls, 0);
  assert.match(io.out(), /Assessment plan preview/);
  assert.match(io.out(), /Target: https:\/\/example\.test/);
  assert.match(io.out(), /Approve this plan\? \[y\/N\]/);
  assert.match(io.out(), /Plan not approved\. No operation started/i);
});

test('start operation on approval spawns background CLI with piped y and records active op', async () => {
  const { home, activeOpPath } = await makeTempHome();
  const child = fakeChild(5150);
  const spawnCalls = [];
  const nowMs = Date.parse('2026-01-02T03:04:05.000Z');
  const io = createIo(
    ['1\n', '192.0.2.10\n', 'dummy\n', 'y\n', '4\n', 'y\n'],
    {
      env: { HOME: home },
      activeOpPath,
      now: () => nowMs,
      spawn: (command, args, options) => {
        spawnCalls.push({ command, args, options, child });
        return child;
      }
    }
  );
  assert.equal(await runMenu(io), 0);
  assert.equal(spawnCalls.length, 1);
  const call = spawnCalls[0];
  assert.equal(call.command, process.execPath);
  assert.ok(call.args[0].endsWith(path.join('bin', 'revenant.js')));
  const engineIndex = call.args.indexOf('--engine');
  const stateIndex = call.args.indexOf('--state');
  assert.ok(engineIndex >= 0);
  assert.equal(call.args[engineIndex + 1], 'dummy');
  assert.ok(stateIndex >= 0);
  const statePath = call.args[stateIndex + 1];
  assert.ok(statePath.endsWith('.json'));
  assert.equal(call.args[call.args.length - 1], '192.0.2.10');
  assert.equal(call.args.includes('--insecure'), false);
  assert.deepEqual(call.options.stdio, ['pipe', 'pipe', 'pipe']);
  assert.deepEqual(child.writes, ['y\ny\n']);
  assert.equal(child.stdinEnded, true);
  assert.match(io.out(), /Target: 192\.0\.2\.10 \(network\)/);
  assert.match(io.out(), /Operation started:/);
  assert.match(io.out(), /Operation is running\. Exit anyway\?/);

  const active = JSON.parse(await readFile(activeOpPath, 'utf8'));
  assert.equal(active.pid, 5150);
  assert.equal(active.target, '192.0.2.10');
  assert.equal(active.engine, 'dummy');
  assert.equal(active.statePath, statePath);
  assert.equal(active.startedAt, '2026-01-02T03:04:05.000Z');
  assert.equal(active.status, 'running');
});

test('stop operation kills the recorded pid and marks the operation stopped', async () => {
  const { home, activeOpPath } = await makeTempHome();
  await mkdir(path.dirname(activeOpPath), { recursive: true });
  const statePath = path.join(home, '.revenant', 'ops', 'op-1.json');
  await writeFile(
    activeOpPath,
    JSON.stringify({
      id: 'op-1',
      pid: 4242,
      target: 'https://example.test',
      engine: 'dummy',
      statePath,
      logPath: path.join(home, '.revenant', 'ops', 'op-1.log'),
      startedAt: '2026-01-01T00:00:00.000Z',
      status: 'running'
    }),
    'utf8'
  );
  const kills = [];
  const nowMs = Date.parse('2026-01-01T00:01:00.000Z');
  const io = createIo(['3\n', '4\n'], {
    env: { HOME: home },
    activeOpPath,
    now: () => nowMs,
    kill: (pid, signal) => {
      kills.push([pid, signal]);
    }
  });
  assert.equal(await runMenu(io), 0);
  assert.deepEqual(kills, [[4242, 'SIGTERM']]);
  assert.match(io.out(), /Stopped operation op-1 \(pid 4242\) with SIGTERM/);
  const active = JSON.parse(await readFile(activeOpPath, 'utf8'));
  assert.equal(active.status, 'stopped');
  assert.equal(active.stoppedAt, '2026-01-01T00:01:00.000Z');

  const idleIo = createIo(['3\n', '4\n'], {
    env: { HOME: home },
    activeOpPath
  });
  assert.equal(await runMenu(idleIo), 0);
  assert.match(idleIo.out(), /No active operation to stop/);
});

test('exit asks confirmation when an operation is running and honors EOF', async () => {
  const { home, activeOpPath } = await makeTempHome();
  await mkdir(path.dirname(activeOpPath), { recursive: true });
  await writeFile(
    activeOpPath,
    JSON.stringify({
      id: 'op-running',
      pid: 9001,
      target: 'https://example.test',
      engine: 'dummy',
      statePath: path.join(home, '.revenant', 'ops', 'op-running.json'),
      startedAt: '2026-01-01T00:00:00.000Z',
      status: 'running'
    }),
    'utf8'
  );
  const io = createIo(['4\n', 'n\n', '4\n', 'y\n'], {
    env: { HOME: home },
    activeOpPath
  });
  assert.equal(await runMenu(io), 0);
  assert.match(io.out(), /Operation is running\. Exit anyway\?/);
  assert.match(io.out(), /Exit cancelled/);
  assert.match(io.out(), /Exiting management menu/);

  const eofIo = createIo([], { env: { HOME: home }, activeOpPath });
  assert.equal(await runMenu(eofIo), 0);
});

test('dashboard derives operators and severity counts from actual state', () => {
  const state = fixtureState();
  const operators = computeOperators(state);
  assert.equal(operators.length, 8);
  assert.ok(operators.every((operator) => operator.status === 'done'));
  assert.ok(operators.every((operator) => operator.progress === 100));

  const activeOperators = computeOperators({
    steps: {
      scope: { status: 'completed' },
      baseline: { status: 'completed' },
      routes: { status: 'running' },
      transport: { status: 'pending' },
      auth: { status: 'pending' },
      authz: { status: 'pending' },
      input: { status: 'pending' },
      report: { status: 'pending' }
    }
  });
  const recon = activeOperators.find((operator) => operator.name === 'Recon');
  const scanner = activeOperators.find((operator) => operator.name === 'Scanner');
  assert.equal(recon.status, 'active');
  assert.equal(recon.progress, 0);
  assert.equal(scanner.status, 'active');
  assert.equal(scanner.progress, 33);

  const summary = computeFindingsSummary(state.findings);
  assert.deepEqual(summary.counts, {
    critical: 1,
    high: 1,
    medium: 1,
    low: 1,
    info: 1
  });
  assert.equal(summary.total, 5);
  assert.equal(summary.verified, 2);

  const text = renderDashboard(state, { now: Date.parse('2026-01-01T00:00:15.000Z') });
  assert.equal(text.includes('\u001b['), false);
  assert.match(text, /Revenant Management Dashboard/);
  assert.match(text, /Target\s*:\s*https:\/\/example\.test/);
  assert.match(text, /Engine\s*:\s*dummy/);
  assert.match(text, /State\s*:\s*COMPLETED/);
  assert.match(text, /Elapsed\s*:\s*12\.0s/);
  assert.match(text, /Operators/);
  for (const operator of OPERATORS) {
    assert.ok(text.includes(operator.name), `missing operator ${operator.name}`);
    assert.ok(text.includes(operator.phase), `missing phase ${operator.phase}`);
  }
  assert.match(text, /Findings by severity/);
  assert.match(text, /\|\s*Critical\s*\|\s*1\s*\|/);
  assert.match(text, /\|\s*High\s*\|\s*1\s*\|/);
  assert.match(text, /\|\s*Medium\s*\|\s*1\s*\|/);
  assert.match(text, /\|\s*Low\s*\|\s*1\s*\|/);
  assert.match(text, /\|\s*Info\s*\|\s*1\s*\|/);
  assert.match(text, /\|\s*Total\s*\|\s*5\s*\|/);
  assert.match(text, /Verified: 2 finding\(s\)/);
  assert.match(text, /Info fixture finding/);
  assert.match(text, /report: completed/);
});

test('dashboard compact color layout stays within width 40 and includes key fields', () => {
  const state = longEvidenceState();
  const text = renderDashboard(state, {
    width: 40,
    color: true,
    now: Date.parse('2026-01-01T00:00:12.122Z')
  });
  assert.equal(text.includes('\u001b['), true);
  for (const width of visibleLineWidths(text)) {
    assert.ok(width <= 40, `compact color line exceeds width 40: ${width}`);
  }
  const plain = stripAnsiText(text);
  assert.ok(plain.includes('Target:'));
  assert.ok(plain.includes('Engine:'));
  assert.ok(plain.includes('Operators'));
  assert.ok(plain.includes('Findings by severity'));
  assert.ok(plain.includes('Verified:'));
  assert.ok(plain.includes('[CRITICAL]'));
  assert.ok(plain.includes('Critical fixture finding'));
  assert.ok(plain.includes('High fixture finding'));
  assert.ok(plain.includes('Details:'));
  assert.ok(plain.includes('Evidence:'));
  assert.ok(plain.includes('critical evidence with a long'));
  assert.ok(plain.includes('trailing words'));
  assert.equal(plain.includes('Recent findings'), false);
});

test('dashboard compact plain layout stays within width 40 without ANSI tables', () => {
  const state = longEvidenceState();
  const text = renderDashboard(state, {
    width: 40,
    color: false,
    now: Date.parse('2026-01-01T00:00:12.122Z')
  });
  assert.equal(text.includes('\u001b['), false);
  for (const width of visibleLineWidths(text)) {
    assert.ok(width <= 40, `compact plain line exceeds width 40: ${width}`);
  }
  assert.ok(text.includes('Target:'));
  assert.ok(text.includes('Engine:'));
  assert.ok(text.includes('Operators'));
  assert.ok(text.includes('Findings by severity'));
  assert.ok(text.includes('Verified:'));
  assert.ok(text.includes('[CRITICAL]'));
  assert.ok(text.includes('Details:'));
  assert.ok(text.includes('Evidence:'));
  assert.equal(text.includes('+---'), false);
  assert.equal(text.includes('Recent findings'), false);
});

test('dashboard wraps long URLs and evidence without overflow at width 36', () => {
  const state = longEvidenceState();
  for (const color of [true, false]) {
    const text = renderDashboard(state, {
      width: 36,
      color,
      now: Date.parse('2026-01-01T00:00:12.122Z')
    });
    for (const width of visibleLineWidths(text)) {
      assert.ok(width <= 36, `width 36 line exceeds bound (${color}): ${width}`);
    }
    const plain = stripAnsiText(text);
    assert.ok(plain.includes('example.test'));
    assert.ok(plain.includes('trailing words'));
  }
});

test('dashboard keeps wide table layout at width 72 and above', () => {
  const state = fixtureState();
  const wide = renderDashboard(state, {
    width: 72,
    color: false,
    now: Date.parse('2026-01-01T00:00:15.000Z')
  });
  assert.match(wide, /\|\s*Critical\s*\|\s*1\s*\|/);
  assert.match(wide, /\|\s*Total\s*\|\s*5\s*\|/);
  assert.match(wide, /\+-+\+/);
  assert.match(wide, /Recent findings/);
});

test('terminal width helper honors io, env, columns and clamps to 32..120', () => {
  assert.equal(getTerminalWidth({ width: 40, env: { REVENANT_WIDTH: '60' } }), 40);
  assert.equal(getTerminalWidth({ columns: 55, env: { REVENANT_WIDTH: '60' } }), 55);
  assert.equal(getTerminalWidth({ env: { REVENANT_WIDTH: '60', COLUMNS: '90' } }), 60);
  assert.equal(getTerminalWidth({ env: { COLUMNS: '90' } }), 90);
  assert.equal(getTerminalWidth({ env: { REVENANT_WIDTH: '5' } }), 32);
  assert.equal(getTerminalWidth({ env: { REVENANT_WIDTH: '999' } }), 120);
  assert.equal(getTerminalWidth({ env: {} }), 80);
});

test('status CLI honors REVENANT_WIDTH and --width overrides', async () => {
  const { home, activeOpPath } = await makeTempHome();
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-width-state-'));
  const statePath = path.join(dir, 'state.json');
  await writeFile(statePath, JSON.stringify(longEvidenceState()), 'utf8');

  const envIo = createIo([], {
    env: { HOME: home, REVENANT_WIDTH: '40' },
    activeOpPath
  });
  assert.equal(await run(['status', '--state', statePath], envIo), 0);
  assert.match(envIo.out(), /Target:/);
  for (const width of visibleLineWidths(envIo.out())) {
    assert.ok(width <= 40, `REVENANT_WIDTH=40 output exceeds bound: ${width}`);
  }

  const flagIo = createIo([], {
    env: { HOME: home },
    activeOpPath
  });
  assert.equal(
    await run(['status', '--state', statePath, '--width', '44'], flagIo),
    0
  );
  assert.match(flagIo.out(), /Target:/);
  for (const width of visibleLineWidths(flagIo.out())) {
    assert.ok(width <= 44, `--width 44 output exceeds bound: ${width}`);
  }
});

test('one-shot status command and dashboard --once print the fixture dashboard', async () => {
  const { home, activeOpPath } = await makeTempHome();
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-status-state-'));
  const statePath = path.join(dir, 'state.json');
  await writeFile(statePath, JSON.stringify(fixtureState()), 'utf8');

  const statusIo = createIo([], {
    env: { HOME: home },
    activeOpPath
  });
  const statusCode = await run(['status', '--state', statePath], statusIo);
  assert.equal(statusCode, 0, statusIo.err());
  assert.equal(statusIo.err(), '');
  const statusOut = statusIo.out();
  assert.match(statusOut, /Revenant Management Dashboard/);
  assert.match(statusOut, /Operators/);
  assert.match(statusOut, /Findings by severity/);
  assert.match(statusOut, /https:\/\/example\.test/);
  assert.match(statusOut, /Verified: 2 finding\(s\)/);
  assert.equal(statusOut.includes('\u001b['), false);

  const onceIo = createIo([], {
    env: { HOME: home },
    activeOpPath
  });
  const onceCode = await run(
    ['dashboard', '--once', '--state', statePath],
    onceIo
  );
  assert.equal(onceCode, 0, onceIo.err());
  assert.match(onceIo.out(), /Findings by severity/);
  assert.match(onceIo.out(), /Analyst/);

  const missingIo = createIo([], {
    env: { HOME: home },
    activeOpPath
  });
  const missingCode = await run(
    ['status', '--state', path.join(dir, 'missing.json')],
    missingIo
  );
  assert.equal(missingCode, 2);
  assert.match(missingIo.err(), /could not read state file/i);
});

test('CLI menu, dashboard, and status commands accept interactive and one-shot modes', async () => {
  const { home, activeOpPath } = await makeTempHome();
  const menuIo = createIo(['4\n'], { env: { HOME: home }, activeOpPath });
  assert.equal(await run(['menu'], menuIo), 0);
  assert.match(menuIo.out(), /Management Menu/);
  assert.match(menuIo.out(), /1\) Start New Operation/);
  assert.match(menuIo.out(), /4\) Exit/);

  const dashboardIo = createIo(['4\n'], {
    env: { HOME: home },
    activeOpPath
  });
  assert.equal(await run(['dashboard'], dashboardIo), 0);
  assert.match(dashboardIo.out(), /Management Menu/);

  const helpIo = createIo([], { env: { HOME: home }, activeOpPath });
  assert.equal(await run(['menu', '--help'], helpIo), 0);
  assert.match(helpIo.out(), /Usage: revenant menu/);
  assert.match(USAGE, /revenant menu \| dashboard/);
  assert.match(USAGE, /revenant status \[--state <path>\]/);
  assert.ok(USAGE.includes('192.0.2.10'));
  assert.ok(USAGE.includes('https://example.test'));

  const fixture = fixtureState();
  const statePath = path.join(home, 'fixture-state.json');
  await writeFile(statePath, JSON.stringify(fixture), 'utf8');
  const statusIo = createIo([], { env: { HOME: home }, activeOpPath });
  assert.equal(
    await showStatus({ ...statusIo, statePath }),
    0
  );
  assert.match(statusIo.out(), /Recon/);
  assert.match(statusIo.out(), /Findings by severity/);
});

test('stopActiveOperation handles missing metadata and killed pids cleanly', async () => {
  const { home, activeOpPath } = await makeTempHome();
  const io = createIo([], {
    env: { HOME: home },
    activeOpPath
  });
  assert.equal(await stopActiveOperation(io), false);
  assert.match(io.out(), /No active operation to stop/);

  await mkdir(path.dirname(activeOpPath), { recursive: true });
  await writeFile(
    activeOpPath,
    JSON.stringify({
      id: 'op-gone',
      pid: 777,
      target: 'https://example.test',
      engine: 'dummy',
      statePath: '',
      startedAt: '2026-01-01T00:00:00.000Z',
      status: 'running'
    }),
    'utf8'
  );
  const goneIo = createIo([], {
    env: { HOME: home },
    activeOpPath,
    kill: () => {
      const error = new Error('no such process');
      error.code = 'ESRCH';
      throw error;
    }
  });
  assert.equal(await stopActiveOperation(goneIo), true);
  assert.match(goneIo.out(), /was not running; marked stopped/);
  const stopped = JSON.parse(await readFile(activeOpPath, 'utf8'));
  assert.equal(stopped.status, 'stopped');
});
