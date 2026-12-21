import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import {
  LIGOLO_BINARY,
  DEFAULT_PROXY_ADDR,
  LIGOLO_ACTIONS,
  validateHostPort,
  buildLigoloArgv,
  formatLigoloCommand,
  createLigoloController
} from '../src/tools/ligolo.js';

function fakeSpawner() {
  const spawned = [];
  let nextPid = 5000;
  const spawnImpl = (binary, argv, options) => {
    const pid = nextPid;
    nextPid += 1;
    spawned.push({ binary, argv, options, pid });
    return {
      pid,
      unref() {},
      on() {},
      kill() {}
    };
  };
  return { spawned, spawnImpl };
}

function fakeProcessTable() {
  const alive = new Set();
  const kills = [];
  const isAliveImpl = (pid) => alive.has(pid);
  const killImpl = (pid, signal) => {
    kills.push({ pid, signal });
    alive.delete(pid);
    return true;
  };
  const markAlive = (pid) => alive.add(pid);
  return { alive, kills, isAliveImpl, killImpl, markAlive };
}

test('validateHostPort accepts host:port forms and rejects unsafe or malformed values', () => {
  for (const value of ['127.0.0.1:11601', 'example.test:443', '[::1]:11601', '10.0.0.5:80']) {
    assert.equal(validateHostPort(value).ok, true, `${value} should be accepted`);
  }
  for (const value of [
    '',
    '127.0.0.1',
    '127.0.0.1:0',
    '127.0.0.1:70000',
    '999.1.1.1:80',
    'bad host:80',
    'host:80;rm -rf /',
    'host:80$(id)',
    'user@host:80',
    '-host:80',
    '[::1]80'
  ]) {
    const result = validateHostPort(value);
    assert.equal(result.ok, false, `${JSON.stringify(value)} should be rejected`);
    assert.equal(typeof result.error, 'string');
  }
});

test('buildLigoloArgv and formatLigoloCommand produce the documented argument vectors', () => {
  assert.deepEqual(buildLigoloArgv({ mode: 'proxy' }), [
    'proxy',
    '-daemon',
    '-nobanner',
    '-selfcert',
    '-laddr',
    DEFAULT_PROXY_ADDR
  ]);
  assert.deepEqual(
    buildLigoloArgv({ mode: 'proxy', addr: '10.0.0.5:11601' }),
    ['proxy', '-daemon', '-nobanner', '-selfcert', '-laddr', '10.0.0.5:11601']
  );
  assert.deepEqual(buildLigoloArgv({ mode: 'agent', addr: '10.0.0.5:11601' }), [
    'agent',
    '-connect',
    '10.0.0.5:11601'
  ]);
  assert.deepEqual(
    buildLigoloArgv({ mode: 'agent', addr: '10.0.0.5:11601', ignoreCert: true }),
    ['agent', '-connect', '10.0.0.5:11601', '-ignore-cert']
  );
  assert.throws(() => buildLigoloArgv({ mode: 'tunnel' }), /Unknown ligolo mode/);
  assert.equal(
    formatLigoloCommand(['proxy', '-laddr', '127.0.0.1:11601']),
    `${LIGOLO_BINARY} proxy -laddr 127.0.0.1:11601`
  );
});

test('controller starts a detached proxy, records pid/log, reports status, and stops it', async () => {
  const runDir = await mkdtemp(path.join(tmpdir(), 'revenant-ligolo-'));
  const { spawned, spawnImpl } = fakeSpawner();
  const table = fakeProcessTable();
  let clock = 1700000000000;
  const controller = createLigoloController({
    runDir,
    spawnImpl,
    isAliveImpl: table.isAliveImpl,
    killImpl: table.killImpl,
    now: () => clock,
    waitImpl: async () => {}
  });

  const started = await controller.execute({ action: 'start_proxy', addr: '127.0.0.1:11602' });
  assert.equal(started.ok, true);
  assert.equal(started.role, 'proxy');
  assert.equal(started.pid, 5000);
  assert.equal(spawned.length, 1);
  assert.equal(spawned[0].binary, 'ligolo-ng');
  assert.deepEqual(spawned[0].argv, [
    'proxy',
    '-daemon',
    '-nobanner',
    '-selfcert',
    '-laddr',
    '127.0.0.1:11602'
  ]);
  assert.equal(spawned[0].options.detached, true);
  assert.equal(spawned[0].options.stdio[0], 'ignore');
  assert.ok(started.logFile.startsWith(path.join(runDir, 'ligolo')));
  table.markAlive(5000);
  const pidText = (await readFile(started.pidFile, 'utf8')).trim();
  assert.equal(pidText, '5000');
  const logText = await readFile(started.logFile, 'utf8');
  assert.match(logText, /\[liga-start\].*ligolo-ng proxy -daemon -nobanner -selfcert -laddr 127\.0\.0\.1:11602/);

  // Starting again while alive returns the existing process without spawning.
  const again = await controller.execute({ action: 'start_proxy', addr: '127.0.0.1:11602' });
  assert.equal(again.alreadyRunning, true);
  assert.equal(again.pid, 5000);
  assert.equal(spawned.length, 1);

  const status = await controller.execute({ action: 'status' });
  assert.equal(status.proxy.running, true);
  assert.equal(status.proxy.pid, 5000);
  assert.equal(status.proxy.addr, '127.0.0.1:11602');
  assert.ok(Array.isArray(status.proxy.lastLogLines));
  assert.equal(status.agent.running, false);

  const stopped = await controller.execute({ action: 'stop_proxy' });
  assert.equal(stopped.ok, true);
  assert.equal(stopped.stopped, true);
  assert.deepEqual(table.kills, [{ pid: 5000, signal: 'SIGTERM' }]);
  const afterStop = await controller.execute({ action: 'status' });
  assert.equal(afterStop.proxy.running, false);
  const secondStop = await controller.execute({ action: 'stop_proxy' });
  assert.equal(secondStop.stopped, false);
});

test('controller starts an agent connected to the tracked proxy and honours ignoreCert', async () => {
  const runDir = await mkdtemp(path.join(tmpdir(), 'revenant-ligolo-agent-'));
  const { spawned, spawnImpl } = fakeSpawner();
  const table = fakeProcessTable();
  const controller = createLigoloController({
    runDir,
    spawnImpl,
    isAliveImpl: table.isAliveImpl,
    killImpl: table.killImpl,
    now: () => 1700000000000,
    waitImpl: async () => {}
  });

  const proxy = await controller.execute({ action: 'start_proxy', addr: '10.0.0.9:11601' });
  table.markAlive(proxy.pid);
  const agent = await controller.execute({ action: 'start_agent', ignoreCert: true });
  assert.equal(agent.ok, true);
  assert.equal(agent.role, 'agent');
  table.markAlive(agent.pid);
  assert.equal(spawned.length, 2);
  assert.deepEqual(spawned[1].argv, [
    'agent',
    '-connect',
    '10.0.0.9:11601',
    '-ignore-cert'
  ]);

  const badAgent = await controller.execute({ action: 'start_agent', addr: 'bad host;id' });
  assert.match(badAgent.error, /disallowed|valid/i);
  assert.equal(spawned.length, 2);

  const badIgnore = await controller.execute({ action: 'start_agent', ignoreCert: 'yes' });
  assert.match(badIgnore.error, /boolean/i);

  const stoppedAgent = await controller.execute({ action: 'stop_agent' });
  assert.equal(stoppedAgent.stopped, true);
  const status = await controller.execute({ action: 'status' });
  assert.equal(status.proxy.running, true);
  assert.equal(status.agent.running, false);
});

test('command action returns exact manual pivot commands without executing anything', async () => {
  const runDir = await mkdtemp(path.join(tmpdir(), 'revenant-ligolo-cmd-'));
  const { spawned, spawnImpl } = fakeSpawner();
  const controller = createLigoloController({
    runDir,
    spawnImpl,
    now: () => 1700000000000
  });
  const info = await controller.execute({
    action: 'command',
    addr: '203.0.113.10:11601',
    ignoreCert: true
  });
  assert.equal(info.ok, true);
  assert.equal(info.executed, false);
  assert.equal(info.proxy, 'ligolo-ng proxy -daemon -nobanner -selfcert -laddr 203.0.113.10:11601');
  assert.equal(info.agent, 'ligolo-ng agent -connect 203.0.113.10:11601 -ignore-cert');
  assert.equal(spawned.length, 0);
  const status = await controller.execute({ action: 'status' });
  assert.ok(status.commands.some((command) => command.includes('ligolo-ng proxy')));
});

test('controller rejects invalid arguments and cleans up tracked children on stop', async () => {
  const runDir = await mkdtemp(path.join(tmpdir(), 'revenant-ligolo-cleanup-'));
  const { spawned, spawnImpl } = fakeSpawner();
  const table = fakeProcessTable();
  const controller = createLigoloController({
    runDir,
    spawnImpl,
    isAliveImpl: table.isAliveImpl,
    killImpl: table.killImpl,
    now: () => 1700000000000,
    waitImpl: async () => {}
  });

  assert.match((await controller.execute(null)).error, /object/i);
  assert.match((await controller.execute({ action: 'nope' })).error, /must be one of/i);
  assert.match(
    (await controller.execute({ action: 'start_proxy', addr: '127.0.0.1:1; whoami' })).error,
    /disallowed|valid/i
  );
  assert.equal(spawned.length, 0);

  const proxy = await controller.execute({ action: 'start_proxy' });
  table.markAlive(proxy.pid);
  const agent = await controller.execute({ action: 'start_agent' });
  table.markAlive(agent.pid);
  assert.equal(controller.trackedPids().length, 2);

  const cleanup = controller.cleanup();
  assert.equal(cleanup.length, 2);
  assert.ok(cleanup.every((entry) => entry.signal === 'SIGTERM'));
  assert.equal(controller.trackedPids().length, 0);
  for (const entry of cleanup) {
    assert.equal(table.alive.has(entry.pid), false);
  }
  const status = await controller.execute({ action: 'status' });
  assert.equal(status.proxy.running, false);
  assert.equal(status.agent.running, false);
});

test('spawn failure is reported as an error result instead of throwing', async () => {
  const runDir = await mkdtemp(path.join(tmpdir(), 'revenant-ligolo-fail-'));
  const controller = createLigoloController({
    runDir,
    spawnImpl: () => {
      throw new Error('spawn ligolo-ng ENOENT');
    },
    isAliveImpl: () => false,
    killImpl: () => true,
    now: () => 1700000000000
  });
  const result = await controller.execute({ action: 'start_proxy' });
  assert.match(result.error, /Failed to spawn ligolo-ng proxy/);
  assert.match(result.error, /ENOENT/);
  assert.deepEqual(LIGOLO_ACTIONS, [
    'start_proxy',
    'stop_proxy',
    'status',
    'start_agent',
    'stop_agent',
    'command'
  ]);
});
