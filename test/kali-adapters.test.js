import test from 'node:test';
import assert from 'node:assert/strict';
import { Readable, Writable } from 'node:stream';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import {
  KALI_TOOL_NAMES,
  KALI_ADAPTERS,
  runKaliAdapter,
  listKaliAdapters
} from '../src/tools/kali-adapters.js';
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

function fakeExec({ installed = true, runs = [] } = {}) {
  const calls = [];
  const execFileImpl = (command, args, options, callback) => {
    calls.push({ command, args: [...args] });
    if (command === 'which') {
      if (installed) callback(null, `/usr/bin/${args[0]}\n`, '');
      else {
        const error = new Error('not found');
        error.code = 1;
        callback(error, '', '');
      }
      return;
    }
    const index = calls.filter((call) => call.command === command).length - 1;
    const entry = runs[Math.min(index, runs.length - 1)];
    if (entry && entry.error) {
      const error = new Error(entry.error);
      error.code = entry.code ?? 1;
      callback(error, entry.stdout || '', entry.stderr || '');
      return;
    }
    callback(null, entry?.stdout || '', entry?.stderr || '');
  };
  return { execFileImpl, calls };
}

test('Kali adapter registry includes every requested tool', () => {
  const required = [
    'nikto', 'sqlmap', 'whatweb', 'wpscan', 'ffuf', 'gobuster', 'dirb', 'hydra',
    'nuclei', 'subfinder', 'httpx', 'katana', 'dnsx', 'tlsx', 'amass', 'masscan',
    'searchsploit', 'msfconsole'
  ];
  for (const name of required) {
    assert.ok(KALI_TOOL_NAMES.includes(name), `missing adapter ${name}`);
    assert.equal(typeof KALI_ADAPTERS[name].buildArgs, 'function');
    assert.equal(typeof KALI_ADAPTERS[name].parse, 'function');
  }
});

test('tool adapter records a finding only when raw output proves it on both runs', async () => {
  const line = '+ /admin: Admin login page exposed';
  const { execFileImpl, calls } = fakeExec({
    runs: [
      { stdout: `+ Target IP: 127.0.0.1\n${line}\n` },
      { stdout: `+ Target IP: 127.0.0.1\n${line}\n` }
    ]
  });
  const result = await runKaliAdapter(
    'nikto',
    { url: 'http://127.0.0.1:8080/' },
    { execFileImpl }
  );
  assert.equal(result.available, true);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.tool, 'nikto');
  assert.equal(finding.verified, true);
  assert.equal(finding.source, 'tool');
  assert.match(finding.evidence, /Admin login page exposed/);
  assert.equal(finding.verification.attempts, 2);
  assert.equal(finding.verification.reproduced, true);
  assert.equal(finding.verification.raw.first.request.method, 'TOOL');
  assert.match(finding.verification.raw.first.response.body, /Admin login page exposed/);
  assert.match(finding.verification.raw.second.response.body, /Admin login page exposed/);
  assert.equal(finding.verification.proof.matched_snippet, line);
  const toolCalls = calls.filter((call) => call.command === 'nikto');
  assert.equal(toolCalls.length, 2, 'adapter must run the tool twice');
  assert.deepEqual(toolCalls[0].args, toolCalls[1].args);
});

test('tool adapter drops findings when the second run does not reproduce proof', async () => {
  const { execFileImpl } = fakeExec({
    runs: [
      { stdout: '+ /admin: Admin login page exposed\n' },
      { stdout: '+ /robots.txt: Robots file\n' }
    ]
  });
  const result = await runKaliAdapter(
    'nikto',
    { url: 'http://127.0.0.1:8080/' },
    { execFileImpl }
  );
  assert.equal(result.findings.length, 0);
  assert.equal(result.dropped.length, 1);
  assert.match(result.dropped[0].reason, /Second tool run/i);
});

test('tool adapter reports missing binary cleanly and runs nothing', async () => {
  const { execFileImpl, calls } = fakeExec({ installed: false });
  const result = await runKaliAdapter('ffuf', { url: 'https://example.test/' }, { execFileImpl });
  assert.equal(result.available, false);
  assert.match(result.error, /not installed/i);
  assert.equal(result.findings.length, 0);
  assert.equal(calls.filter((call) => call.command === 'ffuf').length, 0);
});

test('ffuf adapter parses JSONL and keeps a stable raw proof', async () => {
  const jsonLine = JSON.stringify({
    input: { FUZZ: 'admin' },
    status: 200,
    length: 123,
    url: 'https://example.test/admin',
    duration: 123456
  });
  const { execFileImpl } = fakeExec({ runs: [{ stdout: `${jsonLine}\n` }] });
  const result = await runKaliAdapter('ffuf', { url: 'https://example.test/' }, { execFileImpl });
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].verified, true);
  assert.match(result.findings[0].verification.raw.first.request.headers['x-tool-args'], /paths\.txt/);
});

test('hydra adapter requires explicit credentials and redacts password from raw evidence', async () => {
  const skipped = await runKaliAdapter('hydra', { host: 'example.test' }, { execFileImpl: fakeExec().execFileImpl });
  assert.equal(skipped.skipped, true);
  assert.match(skipped.reason, /explicit username/i);

  const line = '[80][http-get] host: example.test login: admin password: super-secret-value';
  const { execFileImpl } = fakeExec({ runs: [{ stdout: `${line}\n` }] });
  const result = await runKaliAdapter(
    'hydra',
    { host: 'example.test' },
    { execFileImpl, username: 'admin', password: 'super-secret-value', service: 'http-get' }
  );
  assert.equal(result.findings.length, 1);
  const serialized = JSON.stringify(result.findings[0]);
  assert.equal(serialized.includes('super-secret-value'), false);
  assert.equal(result.findings[0].verified, true);
});

test('listKaliAdapters reports installed and missing adapters', async () => {
  const { execFileImpl } = fakeExec({ installed: true });
  const rows = await listKaliAdapters({ execFileImpl });
  assert.equal(rows.length, KALI_TOOL_NAMES.length);
  assert.ok(rows.every((row) => row.installed === true));
});

test('CLI tools command shows plan preview and waits for y/N before any tool runs', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'revenant-tools-cli-'));
  const statePath = path.join(dir, 'tools-state.json');
  try {
    const line = 'https://example.test [200 OK] WordPress[6.0]';
    const denied = fakeExec({ runs: [{ stdout: `${line}\n` }] });
    const denyOut = captureStream();
    const denyErr = captureStream();
    const denyCode = await run(
      ['tools', 'https://example.test', '--tool', 'whatweb', '--state', statePath],
      {
        stdin: Readable.from(['n\n']),
        stdout: denyOut.stream,
        stderr: denyErr.stream,
        env: {},
        execFileImpl: denied.execFileImpl
      }
    );
    assert.equal(denyCode, 1);
    assert.match(denyOut.text(), /Tool adapters/);
    assert.match(denyOut.text(), /No tool has been run yet/);
    assert.match(denyOut.text(), /Approve this plan\? \[y\/N\]/);
    assert.equal(denied.calls.filter((call) => call.command === 'whatweb').length, 0);
    assert.equal(denied.calls.length, 0, 'no probe or execFile may run before approval');

    const allowed = fakeExec({ runs: [{ stdout: `${line}\n` }] });
    const allowOut = captureStream();
    const allowErr = captureStream();
    const allowCode = await run(
      ['tools', 'https://example.test', '--tool', 'whatweb', '--state', statePath],
      {
        stdin: Readable.from(['y\n']),
        stdout: allowOut.stream,
        stderr: allowErr.stream,
        env: {},
        execFileImpl: allowed.execFileImpl
      }
    );
    assert.equal(allowCode, 0, allowErr.text());
    assert.equal(allowed.calls.filter((call) => call.command === 'whatweb').length, 2);
    assert.match(allowOut.text(), /verified reproducible: 1/);
    const state = JSON.parse(await readFile(statePath, 'utf8'));
    assert.equal(state.findings.length, 1);
    assert.equal(state.findings[0].verified, true);
    assert.equal(state.findings[0].tool, 'whatweb');
    assert.equal(state.verified, 1);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
