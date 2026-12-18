import test from 'node:test';
import assert from 'node:assert/strict';
import { Readable, Writable } from 'node:stream';
import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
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

function ioWithInput(input) {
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

test('--help lists usage and exits 0', async () => {
  const io = ioWithInput('');
  const code = await run(['--help'], io);
  assert.equal(code, 0);
  assert.match(io.out(), /Usage:/);
  assert.match(io.out(), /revenant/);
  assert.equal(io.err(), '');
  assert.ok(USAGE.includes('Usage:'));
});

test('--version prints version and exits 0', async () => {
  const io = ioWithInput('');
  const code = await run(['--version'], io);
  assert.equal(code, 0);
  assert.match(io.out(), /^revenant \d+\.\d+\.\d+\n$/);
});

test('missing or invalid target exits 2 with error on stderr', async () => {
  for (const argv of [[], ['not a url'], ['ftp://example.test'], ['https://user:pass@example.test'], ['--bogus'], ['https://example.test', 'extra']]) {
    const io = ioWithInput('');
    const code = await run(argv, io);
    assert.equal(code, 2, `argv: ${JSON.stringify(argv)}`);
    assert.match(io.err(), /Error:/);
    assert.equal(io.out(), '');
  }
});

test('preview includes banner, target, plan, single prompt, and no requests statement', async () => {
  const io = ioWithInput('n\n');
  await run(['https://example.test'], io);
  const out = io.out();

  assert.match(out, /Revenant/);
  assert.match(out, /authorized/i);
  assert.ok(out.includes('https://example.test'));
  assert.ok(out.includes('No requests have been sent.'));
  assert.match(out, /Approve this plan\? \[y\/N\] /);
  assert.equal((out.match(/Approve this plan\? \[y\/N\] /g) ?? []).length, 1);
});

test('explicit approvals (case-insensitive, trimmed) run the dummy dispatcher and exit 0', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-cli-'));
  let index = 0;
  for (const answer of ['y\n', 'Y\n', 'yes\n', 'YES\n', '  Yes  \n']) {
    const statePath = path.join(dir, `state-${index}.json`);
    index += 1;
    const io = ioWithInput(answer);
    const code = await run(
      ['--engine', 'dummy', '--state', statePath, 'https://example.test'],
      io
    );
    assert.equal(code, 0, `answer: ${JSON.stringify(answer)}`);
    assert.match(io.out(), /Approved/);
    assert.match(io.out(), /dispatcher/i);
    assert.ok(io.out().includes(statePath));
    assert.match(io.out(), /findings/i);
    const state = JSON.parse(await readFile(statePath, 'utf8'));
    assert.equal(state.status, 'completed');
  }
});

test('denials and other answers exit 1 and state no requests were sent', async () => {
  for (const answer of ['n\n', 'N\n', 'no\n', '\n', 'maybe\n', 'yep\n']) {
    const io = ioWithInput(answer);
    const code = await run(['https://example.test'], io);
    assert.equal(code, 1, `answer: ${JSON.stringify(answer)}`);
    assert.match(io.out(), /not approved/i);
    assert.match(io.out(), /no requests were sent/i);
    assert.doesNotMatch(io.out(), /^Approved/m);
  }
});

test('EOF on stdin is treated as aborted, not approved, exits 1', async () => {
  const io = ioWithInput(null);
  const code = await run(['https://example.test'], io);
  assert.equal(code, 1);
  assert.match(io.out(), /aborted/i);
  assert.match(io.out(), /eof/i);
  assert.match(io.out(), /no requests were sent/i);
});

test('non-answer input at EOF is not approved', async () => {
  const io = ioWithInput('maybe');
  const code = await run(['https://example.test'], io);
  assert.equal(code, 1);
  assert.match(io.out(), /not approved/i);
  assert.match(io.out(), /no requests were sent/i);
});
