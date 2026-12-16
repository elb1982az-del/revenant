import test from 'node:test';
import assert from 'node:assert/strict';
import { Readable, Writable } from 'node:stream';
import { mkdtemp, readFile, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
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

function ioWithInput(input, env = {}) {
  const stdout = captureStream();
  const stderr = captureStream();
  return {
    stdin: Readable.from(input === null ? [] : [input]),
    stdout: stdout.stream,
    stderr: stderr.stream,
    env,
    out: stdout.text,
    err: stderr.text
  };
}

test('CLI rejects invalid engine, concurrency, unknown options, and missing option values with exit 2', async () => {
  const cases = [
    ['--engine', 'bogus', 'https://example.test'],
    ['--engine', 'https://example.test'],
    ['--engine'],
    ['--concurrency', '0', 'https://example.test'],
    ['--concurrency', '9', 'https://example.test'],
    ['--concurrency', 'abc', 'https://example.test'],
    ['--concurrency', '3.5', 'https://example.test'],
    ['--concurrency'],
    ['--state'],
    ['--state', '--engine', 'dummy', 'https://example.test'],
    ['--unknown', 'https://example.test']
  ];

  for (const argv of cases) {
    const io = ioWithInput('y\n');
    const code = await run(argv, io);
    assert.equal(code, 2, `argv: ${JSON.stringify(argv)}`);
    assert.match(io.err(), /Error:/);
    assert.equal(io.out(), '', `argv: ${JSON.stringify(argv)}`);
  }
});

test('CLI explicit deepseek engine with missing key exits 2 after approval without dispatching', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-cli-key-'));
  const statePath = path.join(dir, 'state.json');
  const io = ioWithInput('y\n', {});
  const code = await run(
    ['--engine', 'deepseek', '--state', statePath, 'https://example.test'],
    io
  );

  assert.equal(code, 2);
  assert.match(io.err(), /DEEPSEEK_API_KEY/);
  assert.ok(!io.err().includes('Bearer'));
  const files = await readdir(dir);
  assert.deepEqual(files, []);
});

test('CLI approval with --engine dummy --state writes state, prints path and findings, exits 0', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-cli-dummy-'));
  const statePath = path.join(dir, 'state.json');
  const io = ioWithInput('y\n', {});
  const code = await run(
    ['--engine', 'dummy', '--state', statePath, '--concurrency', '4', 'https://example.test'],
    io
  );

  assert.equal(code, 0);
  assert.match(io.out(), /Approved/);
  assert.match(io.out(), /Started: scope/);
  assert.match(io.out(), /Completed: report/);
  assert.match(io.out(), /Findings:/);
  assert.ok(io.out().includes(statePath));

  const state = JSON.parse(await readFile(statePath, 'utf8'));
  assert.equal(state.schema, 'revenant.state.v1');
  assert.equal(state.concurrency, 4);
  assert.equal(state.engine, 'dummy');
  assert.equal(state.status, 'completed');
  assert.equal(Object.keys(state.steps).length, 8);
  assert.ok(state.findings.length >= 8);
  assert.ok(io.out().includes(state.findings[0].title));
  assert.equal(io.err(), '');
});

test('CLI supports --option=value forms and dummy denial/EOF still report no requests', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-cli-eq-'));
  const statePath = path.join(dir, 'state.json');
  const approved = ioWithInput('yes\n', {});
  const approvedCode = await run(
    [
      '--engine=dummy',
      `--state=${statePath}`,
      '--concurrency=2',
      'https://example.test'
    ],
    approved
  );
  assert.equal(approvedCode, 0);
  const state = JSON.parse(await readFile(statePath, 'utf8'));
  assert.equal(state.concurrency, 2);

  const denied = ioWithInput('n\n', {});
  const deniedCode = await run(['--engine', 'dummy', 'https://example.test'], denied);
  assert.equal(deniedCode, 1);
  assert.match(denied.out(), /not approved/i);
  assert.match(denied.out(), /no requests were sent/i);

  const eof = ioWithInput(null, {});
  const eofCode = await run(['--engine', 'dummy', 'https://example.test'], eof);
  assert.equal(eofCode, 1);
  assert.match(eof.out(), /aborted/i);
  assert.match(eof.out(), /no requests were sent/i);
});
