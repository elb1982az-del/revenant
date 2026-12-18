import test from 'node:test';
import assert from 'node:assert/strict';
import { Readable, Writable } from 'node:stream';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { validateTarget } from '../src/plan.js';
import { safeGet } from '../src/web/http.js';
import { run } from '../src/cli.js';

const LIVE_URL = (process.env.REVENANT_LIVE_URL ?? '').trim();
const LIVE_INSECURE = process.env.REVENANT_LIVE_INSECURE === '1';
const SKIP_REASON = 'set REVENANT_LIVE_URL=...';
const skip = LIVE_URL === '' ? SKIP_REASON : false;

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

test(
  'live target validates as an http(s) URL without credentials',
  { skip, timeout: 15000 },
  () => {
    const target = validateTarget(LIVE_URL);
    const parsed = new URL(LIVE_URL.trim());
    assert.equal(target.protocol, parsed.protocol);
    assert.ok(
      target.protocol === 'http:' || target.protocol === 'https:',
      'live target must use http or https'
    );
    assert.equal(parsed.username, '');
    assert.equal(parsed.password, '');
  }
);

test(
  'live target responds to a bounded read-only HTTP request',
  { skip, timeout: 30000 },
  async () => {
    const response = await safeGet(LIVE_URL, {
      insecureTls: LIVE_INSECURE,
      timeoutMs: 15000,
      maxBytes: 1024 * 1024
    });
    assert.ok(
      Number.isInteger(response.status) &&
        response.status >= 100 &&
        response.status <= 599,
      `expected a valid HTTP status, got ${response.status}`
    );
    assert.ok(
      response.headers &&
        typeof response.headers === 'object' &&
        !Array.isArray(response.headers),
      'expected a response headers object'
    );
  }
);

test(
  'live web engine CLI completes the eight-step pipeline',
  { skip, timeout: 180000 },
  async () => {
    const target = validateTarget(LIVE_URL);
    const dir = await mkdtemp(path.join(tmpdir(), 'revenant-live-web-'));
    const statePath = path.join(dir, 'state.json');
    try {
      const argv = ['--engine', 'web'];
      if (LIVE_INSECURE) {
        argv.push('--insecure');
      }
      argv.push('--state', statePath, LIVE_URL);

      const io = ioWithInput('y\n', { DEEPSEEK_API_KEY: '' });
      const code = await run(argv, io);
      assert.equal(code, 0, `web CLI exited ${code}: ${io.err()}`);
      assert.equal(io.err(), '');

      const state = JSON.parse(await readFile(statePath, 'utf8'));
      assert.equal(state.status, 'completed');
      assert.equal(Object.keys(state.steps).length, 8);
      for (const [stepId, step] of Object.entries(state.steps)) {
        assert.equal(step.status, 'completed', `step ${stepId} was ${step.status}`);
      }
      const failed = Object.values(state.steps).filter(
        (step) => step.status === 'failed' || step.status === 'blocked'
      );
      assert.equal(failed.length, 0);
      assert.ok(Array.isArray(state.findings), 'findings array should be present');
      assert.ok(
        state.steps.routes.summary.includes(target.origin),
        'route summary should mention the live origin'
      );
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }
);

test(
  'live scan engine CLI completes and records findings and verifications',
  { skip, timeout: 120000 },
  async () => {
    const target = validateTarget(LIVE_URL);
    const dir = await mkdtemp(path.join(tmpdir(), 'revenant-live-scan-'));
    const statePath = path.join(dir, 'state.json');
    try {
      const argv = ['--engine', 'scan'];
      if (LIVE_INSECURE) {
        argv.push('--insecure');
      }
      argv.push('--state', statePath, LIVE_URL);

      const io = ioWithInput('y\n', { DEEPSEEK_API_KEY: '' });
      const code = await run(argv, io);
      assert.equal(code, 0, `scan CLI exited ${code}: ${io.err()}`);
      assert.equal(io.err(), '');

      const state = JSON.parse(await readFile(statePath, 'utf8'));
      assert.equal(state.status, 'completed');
      assert.ok(Array.isArray(state.findings), 'findings array should be present');
      assert.ok(
        Array.isArray(state.verifications),
        'verifications array should be present'
      );
      assert.ok(
        state.steps.report.summary.includes(target.origin),
        'scan summary should mention the live origin'
      );
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }
);
