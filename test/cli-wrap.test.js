import test from 'node:test';
import assert from 'node:assert/strict';
import { Readable, Writable } from 'node:stream';
import { mkdtemp, readFile, readdir } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { run, USAGE } from '../src/cli.js';
import { startLocalHttpsServer } from './fixtures/local-https-server.js';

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

function ioWithInput(input, env = {}) {
  const stdout = captureStream();
  const stderr = captureStream();
  return {
    stdin: Readable.from(input === null ? [] : [/^\s*(y|yes)\s*$/i.test(String(input)) ? `${String(input).replace(/\r?\n$/, '')}\ny\n` : input]),
    stdout: stdout.stream,
    stderr: stderr.stream,
    env,
    out: stdout.text,
    err: stderr.text
  };
}

test('revenant scan <url> and flags after subcommand run the scan engine', async () => {
  const fixture = await startLocalHttpsServer();
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-cli-subscan-'));
  const statePath = path.join(dir, 'state.json');
  try {
    const io = ioWithInput('y\n', {});
    const code = await run(
      ['scan', '--insecure', '--state', statePath, fixture.url],
      io
    );
    assert.equal(code, 0, io.err());
    assert.equal(io.err(), '');
    assert.match(io.out(), /engine=scan/);
    assert.ok(io.out().includes('Next steps'));
    const state = JSON.parse(await readFile(statePath, 'utf8'));
    assert.equal(state.engine, 'scan');
    assert.equal(state.status, 'completed');
  } finally {
    await fixture.close();
  }
});

test('revenant ai <url> maps to the default ai engine and requires a key after approval', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-cli-subai-'));
  const statePath = path.join(dir, 'state.json');
  const io = ioWithInput('y\n', {});
  const code = await run(['ai', '--state', statePath, 'https://example.test'], io);
  assert.equal(code, 2);
  assert.match(io.err(), /^Error: /);
  assert.match(io.err(), /DEEPSEEK_API_KEY/);
  assert.match(io.out(), /Approve this plan\? \[y\/N\] /);
  const files = await readdir(dir);
  assert.deepEqual(files, []);
});

test('revenant dummy <url> subcommand runs the offline dummy engine', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-cli-subdummy-'));
  const statePath = path.join(dir, 'state.json');
  const io = ioWithInput('y\n', {});
  const code = await run(
    ['dummy', '--state', statePath, '--concurrency', '2', 'https://example.test'],
    io
  );
  assert.equal(code, 0, io.err());
  assert.match(io.out(), /engine=dummy/);
  assert.match(io.out(), /Findings by severity:/);
  assert.match(io.out(), /Next steps/);
  const state = JSON.parse(await readFile(statePath, 'utf8'));
  assert.equal(state.engine, 'dummy');
  assert.equal(state.concurrency, 2);
});

test('revenant help and revenant version aliases work', async () => {
  const help = ioWithInput('', {});
  const helpCode = await run(['help'], help);
  assert.equal(helpCode, 0);
  assert.equal(help.err(), '');
  assert.match(help.out(), /Usage:/);
  assert.match(help.out(), /Quick start:/);
  assert.match(help.out(), /Subcommand aliases/);
  assert.ok(USAGE.includes('revenant install'));

  const version = ioWithInput('', {});
  const versionCode = await run(['version'], version);
  assert.equal(versionCode, 0);
  assert.equal(version.err(), '');
  assert.match(version.out(), /^revenant \d+\.\d+\.\d+\n$/);
});

test('revenant install --dry-run prints the launcher plan without writing files', async () => {
  const home = await mkdtemp(path.join(tmpdir(), 'revenant-cli-install-'));
  const io = ioWithInput('', { HOME: home });
  const code = await run(['install', '--dry-run'], io);
  assert.equal(code, 0);
  assert.equal(io.err(), '');
  assert.match(io.out(), /Install \(dry run\)/);
  assert.ok(io.out().includes(path.join(home, '.local', 'bin', 'revenant')));
  assert.match(io.out(), /PATH/);
  assert.deepEqual(await readdir(home), []);
});

test('scripts/install.sh passes shell syntax check', () => {
  const result = spawnSync('sh', ['-n', 'scripts/install.sh'], {
    cwd: process.cwd(),
    encoding: 'utf8'
  });
  assert.equal(result.status, 0, result.stderr);
});
