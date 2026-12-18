import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { Readable, Writable } from 'node:stream';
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

function ioWithInput(input, env = {}, spawn) {
  const stdout = captureStream();
  const stderr = captureStream();
  return {
    stdin: Readable.from(input === null ? [] : [/^\s*(y|yes)\s*$/i.test(String(input)) ? `${String(input).replace(/\r?\n$/, '')}\ny\n` : input]),
    stdout: stdout.stream,
    stderr: stderr.stream,
    env,
    ...(spawn ? { spawn } : {}),
    out: stdout.text,
    err: stderr.text
  };
}

function fakeSpawn(exitCode = 0) {
  const calls = [];
  const spawn = (command, args, options) => {
    const child = new EventEmitter();
    calls.push({ command, args, options, child });
    queueMicrotask(() => child.emit('close', exitCode, null));
    return child;
  };
  return { spawn, calls };
}

test('test-live rejects missing, invalid, non-http, credentialed, and extra arguments with exit 2', async () => {
  const cases = [
    [],
    ['not-a-url'],
    ['ftp://example.test'],
    ['https://user:pass@example.test'],
    ['https://example.test', 'extra'],
    ['--bogus', 'https://example.test']
  ];

  for (const argv of cases) {
    const fake = fakeSpawn(0);
    const io = ioWithInput('', {}, fake.spawn);
    const code = await run(['test-live', ...argv], io);
    assert.equal(code, 2, `argv: ${JSON.stringify(argv)}`);
    assert.match(io.err(), /Error:/);
    assert.equal(io.out(), '');
    assert.equal(fake.calls.length, 0, `argv: ${JSON.stringify(argv)}`);
  }
});

test('test-live missing URL prints a clear error', async () => {
  const io = ioWithInput('', {}, fakeSpawn(0).spawn);
  const code = await run(['test-live'], io);
  assert.equal(code, 2);
  assert.match(io.err(), /missing URL/i);
});

test('test-live spawns node --test with the live URL env and inherits stdio', async () => {
  const fake = fakeSpawn(0);
  const io = ioWithInput('', { PATH: '/usr/bin' }, fake.spawn);
  const code = await run(['test-live', 'https://example.test'], io);

  assert.equal(code, 0);
  assert.equal(io.err(), '');
  assert.equal(fake.calls.length, 1);
  const call = fake.calls[0];
  assert.equal(call.command, process.execPath);
  assert.deepEqual(call.args.slice(0, 1), ['--test']);
  assert.ok(call.args[1].endsWith('test/live.test.js'));
  assert.equal(call.options.stdio, 'inherit');
  assert.equal(call.options.env.REVENANT_LIVE_URL, 'https://example.test');
  assert.equal('REVENANT_LIVE_INSECURE' in call.options.env, false);
  assert.equal(call.options.env.PATH, '/usr/bin');
});

test('test-live --insecure sets REVENANT_LIVE_INSECURE=1 and forwards the exit code', async () => {
  const fake = fakeSpawn(3);
  const io = ioWithInput(
    '',
    { REVENANT_LIVE_INSECURE: 'stale' },
    fake.spawn
  );
  const code = await run(
    ['test-live', '--insecure', 'https://example.test'],
    io
  );

  assert.equal(code, 3);
  assert.equal(fake.calls.length, 1);
  assert.equal(fake.calls[0].options.env.REVENANT_LIVE_URL, 'https://example.test');
  assert.equal(fake.calls[0].options.env.REVENANT_LIVE_INSECURE, '1');
});

test('test-live reports spawn errors clearly and exits 1', async () => {
  const spawn = () => {
    const child = new EventEmitter();
    queueMicrotask(() => child.emit('error', new Error('spawn failed')));
    return child;
  };
  const io = ioWithInput('', {}, spawn);
  const code = await run(['test-live', 'https://example.test'], io);
  assert.equal(code, 1);
  assert.match(io.err(), /Error:/);
  assert.match(io.err(), /spawn failed/);
});

test('test-live help and main help mention the command', async () => {
  const fake = fakeSpawn(0);
  const io = ioWithInput('', {}, fake.spawn);
  const code = await run(['test-live', '--help'], io);
  assert.equal(code, 0);
  assert.match(io.out(), /Usage: revenant test-live <url> \[--insecure\]/);
  assert.equal(fake.calls.length, 0);
  assert.match(USAGE, /revenant test-live <url> \[--insecure\]/);
});
