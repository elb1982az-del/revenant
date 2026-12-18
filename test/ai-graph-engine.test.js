import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { Readable, Writable } from 'node:stream';
import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import {
  createAiEngine,
  createAiReportAgent,
  extractConcreteLeads,
  AI_SYSTEM_PROMPT,
  DEFAULT_MAX_ITERATIONS,
  DEFAULT_TOKEN_BUDGET,
  HARD_MAX_ITERATIONS,
  MAX_HISTORY_TOOL_CHARS
} from '../src/web/ai-engine.js';
import { run } from '../src/cli.js';

function fakeResponse(payload) {
  return {
    ok: true,
    status: 200,
    async json() {
      return payload;
    }
  };
}

function toolCallMessage(toolCalls) {
  return {
    choices: [
      {
        message: {
          role: 'assistant',
          content: null,
          tool_calls: toolCalls
        }
      }
    ]
  };
}

function call(name, args, id = `call_${name}_${Math.random().toString(16).slice(2)}`) {
  return {
    id,
    type: 'function',
    function: { name, arguments: JSON.stringify(args) }
  };
}

function lastUserContext(body) {
  const messages = Array.isArray(body?.messages) ? body.messages : [];
  for (let index = messages.length - 1; index >= 0; index -= 1) {
    if (messages[index].role === 'user') {
      try {
        return JSON.parse(messages[index].content);
      } catch {
        return null;
      }
    }
  }
  return null;
}

function lastToolResult(body) {
  const messages = Array.isArray(body?.messages) ? body.messages : [];
  for (let index = messages.length - 1; index >= 0; index -= 1) {
    if (messages[index].role === 'tool') {
      try {
        return JSON.parse(messages[index].content);
      } catch {
        return null;
      }
    }
  }
  return null;
}

async function startProofServer() {
  const requests = [];
  const counts = new Map();
  const server = http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    requests.push({ method: req.method, path: url.pathname });
    const count = (counts.get(url.pathname) ?? 0) + 1;
    counts.set(url.pathname, count);
    const send = (status, body) => {
      const buffer = Buffer.from(body, 'utf8');
      res.writeHead(status, {
        'content-type': 'text/plain; charset=utf-8',
        'content-length': buffer.length
      });
      res.end(buffer);
    };
    if (url.pathname === '/leak-a') {
      send(200, 'LEAK_A_PROOF marker');
      return;
    }
    if (url.pathname === '/leak-b') {
      send(200, 'LEAK_B_PROOF marker');
      return;
    }
    if (url.pathname === '/chain-a') {
      send(
        200,
        'CHAIN_A_PROOF marker next /admin/chain-b token {"accessToken": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.c2lnbmF0dXJlMTIzNDU2Nzg5MA"}'
      );
      return;
    }
    if (url.pathname === '/chain-b') {
      send(200, 'CHAIN_B_PROOF marker next /admin/chain-finish');
      return;
    }
    if (url.pathname === '/plain-proof') {
      send(200, 'PLAIN_ONLY_PROOF marker');
      return;
    }
    if (url.pathname === '/flaky') {
      send(200, count === 1 ? 'FLAKY_PROOF marker' : 'clean response without marker');
      return;
    }
    send(404, 'not found');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}`,
    requests,
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(resolve);
      })
  };
}

function webContext(serverUrl) {
  return {
    target: { url: `${serverUrl}/`, origin: serverUrl },
    step: { id: 'report', title: 'Findings and reporting', description: 'Report.' },
    prerequisites: []
  };
}

function verifyArgs(serverUrl, route, proofSnippet, title = 'Verified leak') {
  return {
    finding: {
      title,
      severity: 'high',
      description: 'Raw response contains the proof marker.',
      evidence: `Proof ${proofSnippet}`
    },
    request: { method: 'GET', url: `${serverUrl}${route}` },
    proof: { type: 'body-includes', snippet: proofSnippet, status: 200 }
  };
}

test('static system prompt has no hardcoded tool names and describes the shared graph', () => {
  assert.match(AI_SYSTEM_PROMPT, /Fact-Intent Graph/i);
  assert.match(AI_SYSTEM_PROMPT, /Facts are strictly verified/i);
  assert.match(AI_SYSTEM_PROMPT, /Intents are directions/i);
  assert.match(AI_SYSTEM_PROMPT, /Hints are operator guidance/i);
  assert.match(AI_SYSTEM_PROMPT, /never claim/i);
  for (const hardcoded of [
    'nikto',
    'sqlmap',
    'whatweb',
    'wpscan',
    'ffuf',
    'gobuster',
    'nuclei',
    'subfinder',
    'masscan',
    'msfconsole'
  ]) {
    assert.equal(
      AI_SYSTEM_PROMPT.toLowerCase().includes(hardcoded),
      false,
      `prompt must not hardcode ${hardcoded}`
    );
  }
});

test('runtime Kali arsenal is discovered dynamically per invocation and drives the tool schema', async () => {
  let rows = [
    {
      name: 'alpha-scan',
      binary: 'alpha',
      description: 'Alpha runtime scanner',
      installed: true,
      path: '/usr/bin/alpha'
    },
    {
      name: 'missing-tool',
      binary: 'missing',
      description: 'Not installed scanner',
      installed: false,
      path: null
    }
  ];
  const bodies = [];
  const fetchImpl = async (_url, options) => {
    const body = JSON.parse(options.body);
    bodies.push(body);
    return fakeResponse(
      toolCallMessage([call('complete_intent', { status: 'done', summary: 'Done.' })])
    );
  };
  const agent = createAiEngine({
    apiKey: 'test-key-not-real',
    fetchImpl,
    workers: 1,
    listKaliAdaptersImpl: async () => rows,
    env: {}
  });
  await agent(webContext('https://example.test'));
  const firstTools = bodies[0].tools;
  const firstKali = firstTools.find((tool) => tool.function.name === 'kali_tool');
  assert.ok(firstKali);
  assert.deepEqual(firstKali.function.parameters.properties.tool.enum, ['alpha-scan']);
  assert.match(firstKali.function.description, /Alpha runtime scanner/);
  assert.equal(
    firstKali.function.description.includes('missing-tool'),
    false
  );
  assert.ok(bodies[0].messages[0].content.includes('Fact-Intent Graph'));
  assert.equal(
    bodies[0].messages[0].content.includes('alpha-scan'),
    false,
    'runtime arsenal belongs in per-call context, not the static prompt'
  );

  rows = [
    {
      name: 'gamma-probe',
      binary: 'gamma',
      description: 'Gamma runtime prober',
      installed: true,
      path: '/usr/bin/gamma'
    }
  ];
  bodies.length = 0;
  await agent(webContext('https://example.test'));
  const secondKali = bodies[0].tools.find(
    (tool) => tool.function.name === 'kali_tool'
  );
  assert.deepEqual(secondKali.function.parameters.properties.tool.enum, ['gamma-probe']);
  assert.match(secondKali.function.description, /Gamma runtime prober/);

  rows = [];
  bodies.length = 0;
  await agent(webContext('https://example.test'));
  assert.equal(
    bodies[0].tools.some((tool) => tool.function.name === 'kali_tool'),
    false,
    'kali_tool must be absent when no installed adapters are discovered'
  );
});

test('parallel workers claim distinct intents, read hints, run concurrently, and write verified facts to the shared graph', async () => {
  const server = await startProofServer();
  try {
    let activeFetch = 0;
    let maxActiveFetch = 0;
    const perWorkerIntent = new Map();
    const seenHints = [];
    const seenWorkerIds = new Set();

    const fetchImpl = async (_url, options) => {
      const body = JSON.parse(options.body);
      activeFetch += 1;
      maxActiveFetch = Math.max(maxActiveFetch, activeFetch);
      try {
        await new Promise((resolve) => setTimeout(resolve, 50));
        const context = lastUserContext(body);
        assert.ok(context, 'model call must include graph context');
        seenWorkerIds.add(context.workerId);
        for (const hint of context.hints ?? []) {
          seenHints.push(hint.text);
        }
        assert.ok(Array.isArray(context.facts));
        assert.ok(context.intents && Array.isArray(context.intents.open));
        assert.ok(Array.isArray(context.intents.claimed));
        assert.ok(Array.isArray(context.intents.done));
        const key = `${context.workerId}:${context.currentIntent.id}`;
        const phase = (perWorkerIntent.get(key) ?? 0) + 1;
        perWorkerIntent.set(key, phase);
        if (context.currentIntent.id === 'intent-001') {
          if (phase === 1) {
            return fakeResponse(
              toolCallMessage([
                call('propose_intent', {
                  direction: 'Verify the /leak-b proof marker',
                  title: 'Secondary leak verification',
                  priority: 4,
                  rationale: 'Parallel worker should verify this direction.'
                })
              ])
            );
          }
          if (phase === 2) {
            return fakeResponse(
              toolCallMessage([
                call(
                  'verify_finding',
                  verifyArgs(server.url, '/leak-a', 'LEAK_A_PROOF', 'Leak A'),
                  'call_verify_a'
                )
              ])
            );
          }
          return fakeResponse(
            toolCallMessage([
              call('complete_intent', {
                status: 'done',
                summary: 'Worker one verified leak A.'
              })
            ])
          );
        }
        if (phase === 1) {
          return fakeResponse(
            toolCallMessage([
              call(
                'verify_finding',
                verifyArgs(server.url, '/leak-b', 'LEAK_B_PROOF', 'Leak B'),
                'call_verify_b'
              )
            ])
          );
        }
        return fakeResponse(
          toolCallMessage([
            call('complete_intent', {
              status: 'done',
              summary: 'Worker two verified leak B.'
            })
          ])
        );
      } finally {
        activeFetch -= 1;
      }
    };

    const agent = createAiEngine({
      apiKey: 'test-key-not-real',
      fetchImpl,
      workers: 2,
      hints: ['focus admin', 'check headers'],
      listKaliAdaptersImpl: async () => [],
      env: {}
    });
    const result = await agent(webContext(server.url));

    assert.ok(maxActiveFetch >= 2, `expected overlapping workers, maxActive=${maxActiveFetch}`);
    assert.equal(seenWorkerIds.size, 2);
    assert.ok(seenHints.includes('focus admin'));
    assert.ok(seenHints.includes('check headers'));

    assert.equal(result.findings.length, 2);
    const urls = result.findings.map((fact) => fact.url).sort();
    assert.deepEqual(urls, [`${server.url}/leak-a`, `${server.url}/leak-b`]);
    for (const fact of result.findings) {
      assert.equal(fact.verified, true);
      assert.equal(fact.source, 'ai-verified');
      assert.equal(fact.synthetic, false);
      assert.equal(fact.verification.attempts, 2);
      assert.equal(fact.verification.reproduced, true);
      assert.ok(fact.verification.raw.first);
      assert.ok(fact.verification.raw.second);
      assert.ok(fact.raw_evidence);
    }
    assert.equal(result.verifications.length, 2);
    assert.ok(result.verifications.every((record) => typeof record.findingId === 'string'));

    const graph = result.graph;
    assert.equal(graph.schema, 'revenant.fact-intent-graph.v1');
    assert.equal(graph.facts.length, 2);
    assert.equal(graph.hints.length, 2);
    const proposed = graph.intents.find((intent) => intent.id === 'intent-002');
    assert.ok(proposed);
    assert.equal(proposed.status, 'done');
    assert.equal(proposed.claimedBy, 'worker-2');
    assert.equal(graph.intents.find((intent) => intent.id === 'intent-001').status, 'done');
    assert.equal(graph.workers.length, 2);
    assert.ok(graph.workers.every((worker) => worker.status === 'done'));
    assert.ok(graph.workers.every((worker) => worker.factsAdded === 1));
    assert.equal(result.telemetry.workers, 2);
    assert.ok(result.aiTrace.some((entry) => entry.workerId === 'worker-1'));
    assert.ok(result.aiTrace.some((entry) => entry.workerId === 'worker-2'));
    assert.ok(result.aiTrace.length <= 200);
  } finally {
    await server.close();
  }
});

test('verify_finding performs two fresh raw requests, adds a Fact only on strict success, and rejects flaky or model-claimed findings', async () => {
  const server = await startProofServer();
  try {
    let phase = 0;
    const fetchImpl = async (_url, options) => {
      const body = JSON.parse(options.body);
      phase += 1;
      if (phase === 1) {
        return fakeResponse(
          toolCallMessage([
            call('verify_finding', verifyArgs(server.url, '/leak-a', 'LEAK_A_PROOF'))
          ])
        );
      }
      const toolResult = lastToolResult(body);
      assert.equal(toolResult.verified, true);
      assert.equal(toolResult.added, true);
      return fakeResponse(
        toolCallMessage([
          call('complete_intent', { status: 'done', summary: 'Verified leak A.' })
        ])
      );
    };
    const agent = createAiEngine({
      apiKey: 'test-key-not-real',
      fetchImpl,
      workers: 1,
      listKaliAdaptersImpl: async () => [],
      env: {}
    });
    const result = await agent(webContext(server.url));
    assert.equal(result.findings.length, 1);
    const fact = result.findings[0];
    assert.equal(fact.source, 'ai-verified');
    assert.equal(fact.verified, true);
    assert.equal(fact.synthetic, false);
    assert.equal(fact.confirmed, true);
    assert.equal(fact.url, `${server.url}/leak-a`);
    assert.equal(fact.method, 'GET');
    assert.equal(fact.status, 200);
    assert.equal(fact.verification.raw.first.response.body, 'LEAK_A_PROOF marker');
    assert.equal(fact.verification.raw.second.response.body, 'LEAK_A_PROOF marker');
    assert.equal(fact.verification.raw.first.request.method, 'GET');
    assert.equal(fact.verification.raw.second.request.url, `${server.url}/leak-a`);
    assert.equal(fact.raw_evidence.response.status, 200);
    assert.equal(
      server.requests.filter((request) => request.path === '/leak-a').length,
      2
    );

    // Flaky server: proof appears on the first raw response but not the second.
    let flakyPhase = 0;
    let flakyToolResult = null;
    const flakyFetch = async (_url, options) => {
      const body = JSON.parse(options.body);
      flakyPhase += 1;
      if (flakyPhase === 1) {
        return fakeResponse(
          toolCallMessage([
            call('verify_finding', verifyArgs(server.url, '/flaky', 'FLAKY_PROOF'))
          ])
        );
      }
      flakyToolResult = lastToolResult(body);
      return fakeResponse(
        toolCallMessage([
          call('complete_intent', { status: 'done', summary: 'Flaky check done.' })
        ])
      );
    };
    const flakyAgent = createAiEngine({
      apiKey: 'test-key-not-real',
      fetchImpl: flakyFetch,
      workers: 1,
      listKaliAdaptersImpl: async () => [],
      env: {}
    });
    const flakyResult = await flakyAgent(webContext(server.url));
    assert.equal(flakyPhase, 2);
    assert.ok(flakyToolResult);
    assert.equal(flakyToolResult.verified, false);
    assert.match(flakyToolResult.reason, /second raw response|proof/i);
    assert.equal(flakyResult.findings.length, 0);
    assert.equal(flakyResult.graph.facts.length, 0);
    assert.equal(
      server.requests.filter((request) => request.path === '/flaky').length,
      2
    );

    // Model claims verified:true in text without calling verify_finding.
    let claimPhase = 0;
    const claimFetch = async () => {
      claimPhase += 1;
      if (claimPhase === 1) {
        return fakeResponse({
          choices: [
            {
              message: {
                role: 'assistant',
                content:
                  '{"summary":"Done","findings":[{"title":"Model claim","verified":true}]}'
              }
            }
          ]
        });
      }
      throw new Error('model should finish after content without tool call');
    };
    const claimAgent = createAiEngine({
      apiKey: 'test-key-not-real',
      fetchImpl: claimFetch,
      workers: 1,
      listKaliAdaptersImpl: async () => [],
      env: {}
    });
    const claimResult = await claimAgent(webContext(server.url));
    assert.equal(claimResult.findings.length, 0);
    assert.equal(claimResult.graph.facts.length, 0);
    assert.equal(claimResult.graph.intents[0].status, 'done');
  } finally {
    await server.close();
  }
});

test('kali_tool adds a strict-verified Fact only when the real adapter reproduces proof on both runs', async () => {
  const server = await startProofServer();
  try {
    const line = 'https://example.test [200 OK] HTTPServer[nginx], Title[Example]\n';
    const makeFetch = (assertResult) => {
      let phase = 0;
      return async (_url, options) => {
        const body = JSON.parse(options.body);
        phase += 1;
        if (phase === 1) {
          return fakeResponse(
            toolCallMessage([call('kali_tool', { tool: 'whatweb' })])
          );
        }
        assertResult(lastToolResult(body), body);
        return fakeResponse(
          toolCallMessage([
            call('complete_intent', { status: 'done', summary: 'Tool run done.' })
          ])
        );
      };
    };
    const makeExec = (secondOutput) => {
      let toolRuns = 0;
      return (command, args, options, callback) => {
        if (command === 'which') {
          callback(null, `/usr/bin/${args[0]}\n`, '');
          return;
        }
        toolRuns += 1;
        callback(null, toolRuns === 1 ? line : secondOutput, '');
      };
    };
    const installed = async () => [
      {
        name: 'whatweb',
        binary: 'whatweb',
        description: 'Runtime fingerprint adapter',
        installed: true,
        path: '/usr/bin/whatweb'
      }
    ];

    const stableAgent = createAiEngine({
      apiKey: 'test-key-not-real',
      fetchImpl: makeFetch((toolResult) => {
        assert.equal(toolResult.tool, 'whatweb');
        assert.equal(toolResult.factsAdded, 1);
        assert.equal(toolResult.findings.length, 1);
        assert.equal(toolResult.findings[0].verified, true);
      }),
      workers: 1,
      execFileImpl: makeExec(line),
      listKaliAdaptersImpl: installed,
      env: {}
    });
    const stableResult = await stableAgent(webContext(server.url));
    assert.equal(stableResult.findings.length, 1);
    assert.equal(stableResult.findings[0].tool, 'whatweb');
    assert.equal(stableResult.findings[0].verified, true);
    assert.equal(stableResult.findings[0].verification.attempts, 2);
    assert.equal(stableResult.findings[0].verification.reproduced, true);
    assert.match(
      stableResult.findings[0].verification.raw.first.response.body,
      /HTTPServer/
    );

    const flakyAgent = createAiEngine({
      apiKey: 'test-key-not-real',
      fetchImpl: makeFetch((toolResult) => {
        assert.equal(toolResult.factsAdded, 0);
        assert.equal(toolResult.findings.length, 0);
        assert.ok(toolResult.droppedCount >= 1);
      }),
      workers: 1,
      execFileImpl: makeExec('https://example.test [200 OK] Different[value]\n'),
      listKaliAdaptersImpl: installed,
      env: {}
    });
    const flakyResult = await flakyAgent(webContext(server.url));
    assert.equal(flakyResult.findings.length, 0);
    assert.equal(flakyResult.graph.facts.length, 0);
  } finally {
    await server.close();
  }
});

test('propose_intent adds an Intent and complete_intent marks each claimed Intent done', async () => {
  let phase = 0;
  const fetchImpl = async (_url, options) => {
    phase += 1;
    const body = JSON.parse(options.body);
    if (phase === 1) {
      return fakeResponse(
        toolCallMessage([
          call('propose_intent', {
            direction: 'Explore a newly proposed direction',
            title: 'Proposed direction',
            priority: 2
          })
        ])
      );
    }
    if (phase === 2) {
      const toolResult = lastToolResult(body);
      assert.equal(toolResult.ok, true);
      assert.ok(toolResult.intentId);
      return fakeResponse(
        toolCallMessage([
          call('complete_intent', { status: 'done', summary: 'Initial intent complete.' })
        ])
      );
    }
    return fakeResponse(
      toolCallMessage([
        call('complete_intent', { status: 'done', summary: 'Proposed intent complete.' })
      ])
    );
  };
  const agent = createAiReportAgent({
    apiKey: 'test-key-not-real',
    fetchImpl,
    workers: 1,
    listKaliAdaptersImpl: async () => [],
    env: {}
  });
  const result = await agent(webContext('https://example.test'));
  const intents = result.graph.intents;
  assert.equal(intents.length, 2);
  assert.equal(intents[0].status, 'done');
  assert.equal(intents[0].summary, 'Initial intent complete.');
  assert.equal(intents[1].status, 'done');
  assert.equal(intents[1].summary, 'Proposed intent complete.');
  assert.equal(intents[1].direction, 'Explore a newly proposed direction');
  assert.equal(result.intents.length, 2);
});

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

test('CLI shows hints and workers before the y/N gate and performs no network, probe, or LLM calls on denial or EOF', async () => {
  for (const input of ['n\n', null]) {
    let fetchCalls = 0;
    let execCalls = 0;
    let httpCalls = 0;
    const stdout = captureStream();
    const stderr = captureStream();
    const io = {
      stdin: Readable.from(input === null ? [] : [/^\s*(y|yes)\s*$/i.test(String(input)) ? `${String(input).replace(/\r?\n$/, '')}\ny\n` : input]),
      stdout: stdout.stream,
      stderr: stderr.stream,
      env: {},
      fetchImpl: async () => {
        fetchCalls += 1;
        throw new Error('no model call expected before approval');
      },
      aiEngineOptions: {
        execFileImpl: (...args) => {
          execCalls += 1;
          const callback = args[args.length - 1];
          if (typeof callback === 'function') callback(new Error('no probe'));
        },
        listKaliAdaptersImpl: async () => {
          execCalls += 1;
          return [];
        },
        httpRequestImpl: async () => {
          httpCalls += 1;
          throw new Error('no request expected');
        }
      }
    };
    const code = await run(
      [
        '--engine',
        'ai',
        '--hint',
        'focus admin',
        '--workers',
        '2',
        'http://127.0.0.1:9/'
      ],
      io
    );
    assert.equal(code, 1);
    const out = stdout.text();
    assert.match(out, /Hints \(1\)/);
    assert.match(out, /focus admin/);
    assert.match(out, /AI workers: 2/);
    assert.match(out, /Approve this plan\? \[y\/N\]/);
    assert.match(out, /no requests were sent/i);
    assert.equal(fetchCalls, 0);
    assert.equal(execCalls, 0);
    assert.equal(httpCalls, 0);
  }
});

test('CLI approval runs the parallel graph engine and persists graph hints/intents/verified facts in state', async () => {
  const server = await startProofServer();
  const dir = await mkdtemp(path.join(tmpdir(), 'revenant-cli-graph-'));
  const statePath = path.join(dir, 'state.json');
  try {
    let modelCalls = 0;
    const fetchImpl = async () => {
      modelCalls += 1;
      if (modelCalls === 1) {
        return fakeResponse(
          toolCallMessage([
            call('verify_finding', verifyArgs(server.url, '/leak-a', 'LEAK_A_PROOF'))
          ])
        );
      }
      return fakeResponse(
        toolCallMessage([
          call('complete_intent', { status: 'done', summary: 'CLI graph chain complete.' })
        ])
      );
    };
    const stdout = captureStream();
    const stderr = captureStream();
    const io = {
      stdin: Readable.from(['y\ny\n']),
      stdout: stdout.stream,
      stderr: stderr.stream,
      env: { DEEPSEEK_API_KEY: 'test-key-not-real' },
      fetchImpl,
      aiEngineOptions: {
        listKaliAdaptersImpl: async () => []
      }
    };
    const code = await run(
      [
        '--engine',
        'ai',
        '--hint',
        'focus admin',
        '--workers',
        '2',
        '--state',
        statePath,
        server.url
      ],
      io
    );
    assert.equal(code, 0, stderr.text());
    assert.equal(stderr.text(), '');
    assert.match(stdout.text(), /Fact-Intent Graph: 1 verified fact/);
    assert.match(stdout.text(), /AI workers: 2/);
    assert.match(stdout.text(), /focus admin/);

    const state = JSON.parse(await readFile(statePath, 'utf8'));
    assert.equal(state.status, 'completed');
    assert.ok(state.graph && typeof state.graph === 'object');
    assert.equal(state.graph.schema, 'revenant.fact-intent-graph.v1');
    assert.equal(state.graph.hints.length, 1);
    assert.equal(state.graph.hints[0].text, 'focus admin');
    assert.equal(state.graph.facts.length, 1);
    assert.equal(state.graph.facts[0].verified, true);
    assert.equal(state.graph.facts[0].verification.raw.first.response.status, 200);
    assert.ok(state.graph.intents.length >= 1);
    assert.ok(state.graph.intents.every((intent) => intent.status === 'done'));
    assert.equal(state.steps.report.graph.facts.length, 1);
    assert.equal(state.findings.some((finding) => finding.verified === true), true);
  } finally {
    await server.close();
  }
});

test('evidence-backed intents are claimed before unrelated high-priority intents while zero-evidence paths and retries stay claimable', async () => {
  const server = await startProofServer();
  try {
    let phase = 0;
    let factId = null;
    let linkedSeen = null;
    let retrySeen = null;
    let unrelatedSeen = null;

    const fetchImpl = async (_url, options) => {
      const body = JSON.parse(options.body);
      phase += 1;
      const context = lastUserContext(body);
      if (phase === 1) {
        return fakeResponse(
          toolCallMessage([
            call(
              'verify_finding',
              verifyArgs(server.url, '/chain-a', 'CHAIN_A_PROOF', 'Leak A')
            )
          ])
        );
      }
      if (phase === 2) {
        factId = context.facts?.[0]?.id ?? null;
        assert.ok(factId, 'follow-up intent context must include the verified Fact');
        return fakeResponse(
          toolCallMessage([
            call('propose_intent', {
              direction: 'Check unrelated administration area',
              title: 'Unrelated high priority',
              priority: 9,
              rationale: 'No connection to an existing Fact.'
            }),
            call('propose_intent', {
              direction: 'Retest leak-a proof marker',
              title: 'Evidence-backed follow-up',
              priority: 1,
              rationale: 'Builds on the verified leak-a Fact.',
              target: `${server.url}/leak-a`,
              parentFactId: factId
            }),
            call('complete_intent', {
              status: 'done',
              summary: 'Initial verification done.'
            })
          ])
        );
      }
      if (phase === 3) {
        linkedSeen = context.currentIntent;
        return fakeResponse(
          toolCallMessage([
            call('propose_intent', {
              direction: 'Retry initial exploration around leak-a',
              title: 'Retry initial',
              priority: 0,
              retryOf: 'intent-001'
            }),
            call('complete_intent', {
              status: 'done',
              summary: 'Evidence follow-up done.'
            })
          ])
        );
      }
      if (phase === 4) {
        retrySeen = context.currentIntent;
        return fakeResponse(
          toolCallMessage([
            call('complete_intent', { status: 'done', summary: 'Retry done.' })
          ])
        );
      }
      if (phase === 5) {
        unrelatedSeen = context.currentIntent;
        return fakeResponse(
          toolCallMessage([
            call('complete_intent', {
              status: 'done',
              summary: 'Unrelated zero-evidence intent still completed.'
            })
          ])
        );
      }
      throw new Error(
        `unexpected extra model call phase=${phase} intent=${context?.currentIntent?.id}`
      );
    };

    const agent = createAiEngine({
      apiKey: 'test-key-not-real',
      fetchImpl,
      workers: 1,
      listKaliAdaptersImpl: async () => [],
      env: {}
    });
    const result = await agent(webContext(server.url));

    assert.ok(linkedSeen, 'evidence-backed intent should be claimed before unrelated one');
    assert.equal(linkedSeen.title, 'Evidence-backed follow-up');
    assert.ok(linkedSeen.evidenceScore > 0);
    assert.ok(linkedSeen.linkedFactIds.includes(factId));
    assert.equal(linkedSeen.parentFactId, factId);
    assert.ok(linkedSeen.evidenceReasons.some((reason) => /parent Fact/i.test(reason)));

    assert.ok(retrySeen, 'retry intent should be claimable');
    assert.equal(retrySeen.title, 'Retry initial');
    assert.equal(retrySeen.retryOf, 'intent-001');
    assert.ok(retrySeen.evidenceScore > 0);

    assert.ok(unrelatedSeen, 'zero-evidence intent must not be hard-blocked');
    assert.equal(unrelatedSeen.title, 'Unrelated high priority');
    assert.equal(unrelatedSeen.evidenceScore, 0);

    assert.equal(result.graph.intents.length, 5);
    assert.ok(result.graph.intents.every((intent) => intent.status === 'done'));
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0].verified, true);
    assert.equal(result.findings[0].intentId, 'intent-001');
  } finally {
    await server.close();
  }
});

test('worker history trims large tool results to proof-relevant snippets and caps history', async () => {
  const hugeBody = `${'A'.repeat(20000)} SQL syntax error near UNION SELECT ${'FLAG{history_proof_ok}'} ${'B'.repeat(20000)}`;
  const bodies = [];
  let phase = 0;
  const fetchImpl = async (_url, options) => {
    const body = JSON.parse(options.body);
    bodies.push(body);
    phase += 1;
    if (phase === 1) {
      return fakeResponse(
        toolCallMessage([
          call('http_request', { method: 'GET', url: 'https://example.test/huge' })
        ])
      );
    }
    if (phase === 2) {
      return fakeResponse(
        toolCallMessage([
          call('complete_intent', { status: 'done', summary: 'History trimmed.' })
        ])
      );
    }
    throw new Error(`unexpected phase ${phase}`);
  };
  const agent = createAiReportAgent({
    apiKey: 'test-key-not-real',
    fetchImpl,
    workers: 1,
    maxHistoryChars: 12000,
    maxHistoryMessages: 8,
    httpRequestImpl: async () => ({
      status: 200,
      headers: { 'content-type': 'text/plain', 'x-huge': 'Z'.repeat(1000) },
      body: hugeBody
    }),
    listKaliAdaptersImpl: async () => [],
    env: {}
  });
  const result = await agent(webContext('https://example.test'));
  assert.equal(result.findings.length, 0);
  assert.equal(bodies.length, 2);
  const toolMessage = bodies[1].messages.find((message) => message.role === 'tool');
  assert.ok(toolMessage);
  assert.ok(toolMessage.content.length <= MAX_HISTORY_TOOL_CHARS);
  assert.ok(toolMessage.content.length < hugeBody.length / 4);
  const parsed = JSON.parse(toolMessage.content);
  assert.equal(parsed.status, 200);
  assert.equal(parsed.historyTruncated, true);
  assert.equal(parsed.bodyTruncated, true);
  assert.equal(parsed.bodyLength, hugeBody.length);
  assert.ok(Array.isArray(parsed.proofSnippets));
  assert.ok(parsed.proofSnippets.some((snippet) => /FLAG\{history_proof_ok\}/.test(snippet)));
  assert.ok(parsed.proofSnippets.some((snippet) => /sql|syntax/i.test(snippet)));
  assert.ok(!parsed.body.includes('A'.repeat(5000)));
});

test('worker history is windowed when it exceeds maxHistoryChars/messages', async () => {
  const bodies = [];
  let phase = 0;
  const fetchImpl = async (_url, options) => {
    const body = JSON.parse(options.body);
    bodies.push(body);
    phase += 1;
    if (phase <= 4) {
      return fakeResponse(
        toolCallMessage([
          call('http_request', {
            method: 'GET',
            url: `https://example.test/page-${phase}`
          })
        ])
      );
    }
    return fakeResponse(
      toolCallMessage([
        call('complete_intent', { status: 'done', summary: 'Windowed history done.' })
      ])
    );
  };
  const agent = createAiReportAgent({
    apiKey: 'test-key-not-real',
    fetchImpl,
    workers: 1,
    maxHistoryChars: 8000,
    maxHistoryMessages: 4,
    httpRequestImpl: async () => ({
      status: 200,
      headers: { 'content-type': 'text/plain' },
      body: `${'X'.repeat(3000)} proof marker`
    }),
    listKaliAdaptersImpl: async () => [],
    env: {}
  });
  await agent(webContext('https://example.test'));
  assert.equal(bodies.length, 5);
  const finalHistory = bodies[4].messages.filter(
    (message) => message.role === 'assistant' || message.role === 'tool'
  );
  assert.ok(
    finalHistory.length <= 4,
    `history must be capped, got ${finalHistory.length} messages`
  );
});

test('repeated identical tool calls are blocked and maxIterations stops runaway workers', async () => {
  assert.equal(DEFAULT_MAX_ITERATIONS, 100);
  let httpCalls = 0;
  let modelCalls = 0;
  const fetchImpl = async () => {
    modelCalls += 1;
    return fakeResponse(
      toolCallMessage([
        call('http_request', {
          method: 'GET',
          url: 'https://example.test/same-request?q=1'
        })
      ])
    );
  };
  const agent = createAiReportAgent({
    apiKey: 'test-key-not-real',
    fetchImpl,
    workers: 1,
    maxIterations: 5,
    maxRepeatedCalls: 2,
    httpRequestImpl: async () => {
      httpCalls += 1;
      return { status: 200, headers: {}, body: 'ok' };
    },
    listKaliAdaptersImpl: async () => [],
    env: {}
  });
  const result = await agent(webContext('https://example.test'));
  assert.equal(modelCalls, 5, 'maxIterations must stop the worker loop');
  assert.equal(httpCalls, 2, 'identical requests beyond maxRepeatedCalls must not execute');
  const blocked = result.aiTrace.filter(
    (entry) => entry.type === 'tool_result' && entry.repeatBlocked === true
  );
  assert.ok(blocked.length >= 1);
  assert.ok(blocked.every((entry) => entry.status === 'error'));
  assert.match(result.graph.intents[0].summary, /maximum of 5 iteration/i);
});

test('raw DeepSeek API error body is saved in the intent summary and worker_error trace', async () => {
  const rawBody =
    '{"error":{"message":"maximum context length exceeded","type":"invalid_request_error","code":"context_length_exceeded"}}';
  const fetchImpl = async () => ({
    ok: false,
    status: 400,
    async text() {
      return rawBody;
    }
  });
  const agent = createAiReportAgent({
    apiKey: 'test-key-not-real',
    fetchImpl,
    workers: 1,
    listKaliAdaptersImpl: async () => [],
    env: {}
  });
  const result = await agent(webContext('https://example.test'));
  assert.equal(result.graph.intents[0].status, 'blocked');
  assert.match(result.graph.intents[0].summary, /status 400/);
  assert.match(result.graph.intents[0].summary, /maximum context length exceeded/);
  const errorEntry = result.aiTrace.find((entry) => entry.type === 'worker_error');
  assert.ok(errorEntry);
  assert.equal(errorEntry.apiStatus, 400);
  assert.equal(errorEntry.apiErrorBody, rawBody);
  assert.equal(errorEntry.apiErrorBodyTruncated, false);
  assert.equal(errorEntry.intentId, 'intent-001');
  assert.equal(result.telemetry.workerErrors, 1);
});

test('verified findings close the intent, block endpoint/payload retries, and chain to the next intent', async () => {
  const server = await startProofServer();
  try {
    let phase = 0;
    let followA = null;
    let followB = null;
    let blockedResults = [];
    const fetchImpl = async (_url, options) => {
      const body = JSON.parse(options.body);
      phase += 1;
      const context = lastUserContext(body);
      if (phase === 1) {
        return fakeResponse(
          toolCallMessage([
            call(
              'verify_finding',
              verifyArgs(server.url, '/chain-a', 'CHAIN_A_PROOF', 'Leak A')
            )
          ])
        );
      }
      if (phase === 2) {
        followA = context.currentIntent;
        assert.equal(context.currentIntent.id, 'intent-002');
        assert.match(context.currentIntent.title, /^Chain follow-up:/);
        return fakeResponse(
          toolCallMessage([
            call(
              'verify_finding',
              verifyArgs(server.url, '/chain-a', 'CHAIN_A_PROOF', 'Retry Leak A')
            ),
            call('http_request', {
              method: 'GET',
              url: `${server.url}/chain-a`
            })
          ])
        );
      }
      if (phase === 3) {
        blockedResults = body.messages
          .filter((message) => message.role === 'tool')
          .map((message) => {
            try {
              return JSON.parse(message.content);
            } catch {
              return null;
            }
          })
          .filter(Boolean);
        return fakeResponse(
          toolCallMessage([
            call(
              'verify_finding',
              verifyArgs(server.url, '/chain-b', 'CHAIN_B_PROOF', 'Leak B')
            )
          ])
        );
      }
      if (phase === 4) {
        followB = context.currentIntent;
        assert.match(context.currentIntent.title, /^Chain follow-up:/);
        return fakeResponse(
          toolCallMessage([
            call('complete_intent', {
              status: 'done',
              summary: 'Chain complete.'
            })
          ])
        );
      }
      throw new Error(`unexpected extra model call phase=${phase}`);
    };

    const agent = createAiEngine({
      apiKey: 'test-key-not-real',
      fetchImpl,
      workers: 1,
      listKaliAdaptersImpl: async () => [],
      env: {}
    });
    const result = await agent(webContext(server.url));

    assert.equal(phase, 4);
    assert.equal(result.findings.length, 2);
    const factA = result.findings[0];
    const factB = result.findings[1];
    assert.equal(factA.intentId, 'intent-001');
    assert.equal(factB.intentId, 'intent-002');

    const intents = result.graph.intents;
    assert.equal(intents.length, 3);
    assert.equal(intents[0].status, 'done');
    assert.equal(intents[0].closed, true);
    assert.equal(intents[0].closedByFactId, factA.id);
    assert.match(intents[0].summary, /Closed on verified Fact/);
    assert.equal(intents[1].createdBy, 'engine-chain');
    assert.equal(intents[1].parentFactId, factA.id);
    assert.equal(intents[1].closed, true);
    assert.equal(intents[1].closedByFactId, factB.id);
    assert.match(intents[1].direction, /Do not retry/);
    assert.equal(intents[2].createdBy, 'engine-chain');
    assert.equal(intents[2].parentFactId, factB.id);
    assert.equal(intents[2].status, 'done');

    assert.ok(followA && followA.title.startsWith('Chain follow-up:'));
    assert.ok(followB && followB.title.startsWith('Chain follow-up:'));
    assert.ok(
      blockedResults.length >= 2,
      'both retry attempts must return blocked errors'
    );
    assert.ok(
      blockedResults.every((entry) =>
        /Blocked retry|already verified/i.test(
          String(entry.error || entry.reason || '')
        )
      )
    );
    assert.equal(
      server.requests.filter((request) => request.path === '/chain-a').length,
      2,
      'blocked retry must not send additional requests'
    );
    assert.equal(
      server.requests.filter((request) => request.path === '/chain-b').length,
      2
    );
    assert.equal(
      result.graph.blockedRequests.some(
        (entry) =>
          entry.url === `${server.url}/chain-a` && entry.factId === factA.id
      ),
      true
    );
    assert.equal(
      result.graph.blockedRequests.some(
        (entry) =>
          entry.url === `${server.url}/chain-b` && entry.factId === factB.id
      ),
      true
    );
    assert.match(intents[1].direction, /Concrete lead/);
    assert.match(intents[1].direction, /\/admin\/chain-b/);
    assert.match(intents[1].direction, /token eyJ/);
    assert.equal(intents[1].target, `${server.url}/admin/chain-b`);
    assert.match(intents[2].direction, /\/admin\/chain-finish/);
    assert.equal(result.telemetry.stopReason, 'goal_reached');
  } finally {
    await server.close();
  }
});

test('extractConcreteLeads returns only real endpoints and tokens from verified raw evidence', () => {
  const fact = {
    id: 'fact-1',
    url: 'https://example.test/base',
    verification: {
      raw: {
        first: {
          response: {
            status: 200,
            headers: { location: '/admin/redirect-target' },
            body:
              'nothing but words; self /base; static /logo.png; tag </div>; next /api/users/42 and token {"accessToken": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.c2lnbmF0dXJlMTIzNDU2Nzg5MA"}'
          }
        }
      },
      proof: { matched_snippet: 'nothing but words' }
    }
  };
  const leads = extractConcreteLeads(fact, { targetOrigin: 'https://example.test' });
  const endpoints = leads.filter((lead) => lead.kind === 'endpoint').map((lead) => lead.value);
  const tokens = leads.filter((lead) => lead.kind === 'token').map((lead) => lead.value);
  assert.ok(endpoints.includes('/admin/redirect-target'));
  assert.ok(endpoints.includes('/api/users/42'));
  assert.equal(endpoints.includes('/base'), false, 'verified endpoint must not be reused');
  assert.equal(endpoints.includes('/logo.png'), false, 'static assets are not leads');
  assert.equal(tokens.some((token) => token.startsWith('eyJhbGci')), true);
  assert.deepEqual(
    extractConcreteLeads({
      id: 'fact-2',
      url: 'https://example.test/plain',
      verification: {
        raw: { first: { response: { status: 200, headers: {}, body: 'PLAIN_MARKER only' } } },
        proof: { matched_snippet: 'PLAIN_MARKER only' }
      }
    }),
    []
  );
});

test('chain follow-up is skipped when a verified Fact has no concrete lead and the run stops', async () => {
  const server = await startProofServer();
  try {
    let modelCalls = 0;
    let probeIntentSeen = null;
    const fetchImpl = async (_url, options) => {
      modelCalls += 1;
      if (modelCalls === 1) {
        return fakeResponse(
          toolCallMessage([
            call(
              'verify_finding',
              verifyArgs(server.url, '/plain-proof', 'PLAIN_ONLY_PROOF', 'Plain finding')
            )
          ])
        );
      }
      if (modelCalls === 2) {
        probeIntentSeen = lastUserContext(JSON.parse(options.body)).currentIntent;
        return fakeResponse(
          toolCallMessage([
            call('complete_intent', {
              status: 'done',
              summary: 'Known-route probes found nothing concrete.'
            })
          ])
        );
      }
      throw new Error('no model call expected after fingerprint probes find nothing');
    };
    const agent = createAiEngine({
      apiKey: 'test-key-not-real',
      fetchImpl,
      workers: 1,
      listKaliAdaptersImpl: async () => [],
      env: {}
    });
    const result = await agent(webContext(server.url));
    assert.equal(modelCalls, 2);
    assert.equal(result.findings.length, 1);
    assert.equal(result.graph.intents.length, 2);
    assert.equal(result.graph.intents[0].closed, true);
    assert.ok(probeIntentSeen, 'fingerprint probe intent must be claimed before stopping');
    assert.match(probeIntentSeen.title, /^Fingerprint probe:/);
    assert.equal(result.graph.intents[1].createdBy, 'engine-chain-probe');
    assert.equal(result.graph.intents[1].parentFactId, result.findings[0].id);
    assert.match(result.graph.intents[1].direction, /robots\.txt/);
    assert.match(result.graph.intents[1].direction, /openapi\.json/);
    assert.match(result.graph.intents[1].direction, /\/graphql/);
    assert.match(result.graph.intents[1].direction, /\/api\/Users/);
    assert.equal(result.graph.intents[1].status, 'done');
    assert.equal(result.telemetry.stopReason, 'no_concrete_lead');
    assert.match(result.graph.intents[0].summary, /chain continues|no concrete lead/i);
    assert.match(result.summary, /no concrete lead/i);
  } finally {
    await server.close();
  }
});

test('fingerprint probe that finds a concrete lead continues the chain instead of stopping', async () => {
  const server = await startProofServer();
  try {
    let modelCalls = 0;
    let followUpSeen = null;
    const fetchImpl = async (_url, options) => {
      modelCalls += 1;
      const context = lastUserContext(JSON.parse(options.body));
      if (modelCalls === 1) {
        return fakeResponse(
          toolCallMessage([
            call(
              'verify_finding',
              verifyArgs(server.url, '/plain-proof', 'PLAIN_ONLY_PROOF', 'Plain finding')
            )
          ])
        );
      }
      if (modelCalls === 2) {
        assert.match(context.currentIntent.title, /^Fingerprint probe:/);
        return fakeResponse(
          toolCallMessage([
            call(
              'verify_finding',
              verifyArgs(server.url, '/chain-b', 'CHAIN_B_PROOF', 'Probe revealed leak')
            )
          ])
        );
      }
      followUpSeen = context.currentIntent;
      assert.match(context.currentIntent.title, /^Chain follow-up:/);
      return fakeResponse(
        toolCallMessage([
          call('complete_intent', { status: 'done', summary: 'Lead follow-up done.' })
        ])
      );
    };
    const agent = createAiEngine({
      apiKey: 'test-key-not-real',
      fetchImpl,
      workers: 1,
      listKaliAdaptersImpl: async () => [],
      env: {}
    });
    const result = await agent(webContext(server.url));
    assert.equal(modelCalls, 3);
    assert.ok(followUpSeen);
    assert.equal(result.findings.length, 2);
    const intents = result.graph.intents;
    assert.equal(intents.length, 3);
    assert.equal(intents[1].createdBy, 'engine-chain-probe');
    assert.equal(intents[2].createdBy, 'engine-chain');
    assert.match(intents[2].direction, /\/admin\/chain-finish/);
    assert.equal(result.telemetry.stopReason, 'goal_reached');
  } finally {
    await server.close();
  }
});

test('per-run token budget stops the graph run and reports token_budget', async () => {
  let modelCalls = 0;
  let httpCalls = 0;
  const fetchImpl = async () => {
    modelCalls += 1;
    return fakeResponse({
      ...toolCallMessage([
        call('http_request', {
          method: 'GET',
          url: `https://example.test/step-${modelCalls}`
        })
      ]),
      usage: { prompt_tokens: 300, completion_tokens: 100, total_tokens: 400 }
    });
  };
  const agent = createAiReportAgent({
    apiKey: 'test-key-not-real',
    fetchImpl,
    workers: 1,
    tokenBudget: 700,
    httpRequestImpl: async () => {
      httpCalls += 1;
      return { status: 200, headers: {}, body: 'ok' };
    },
    listKaliAdaptersImpl: async () => [],
    env: {}
  });
  const result = await agent(webContext('https://example.test'));
  assert.equal(modelCalls, 2);
  assert.equal(httpCalls, 1);
  assert.equal(result.telemetry.tokens.total, 800);
  assert.equal(result.telemetry.tokenBudget, 700);
  assert.equal(result.telemetry.stopReason, 'token_budget');
  assert.match(result.graph.intents[0].summary, /Token budget reached \(800\/700 tokens\)/i);
  assert.match(result.summary, /token_budget/i);
});

test('hard max-iteration cap clamps Infinity and token budget never becomes Infinity', async () => {
  let modelCalls = 0;
  const fetchImpl = async () => {
    modelCalls += 1;
    return fakeResponse(
      toolCallMessage([
        call('http_request', {
          method: 'GET',
          url: `https://example.test/run-${modelCalls}`
        })
      ])
    );
  };
  const agent = createAiReportAgent({
    apiKey: 'test-key-not-real',
    fetchImpl,
    workers: 1,
    maxIterations: Infinity,
    maxRepeatedCalls: 2,
    httpRequestImpl: async () => ({ status: 200, headers: {}, body: 'ok' }),
    listKaliAdaptersImpl: async () => [],
    env: {}
  });
  const result = await agent(webContext('https://example.test'));
  assert.equal(modelCalls, HARD_MAX_ITERATIONS);
  assert.equal(result.telemetry.iterations, HARD_MAX_ITERATIONS);
  assert.equal(result.telemetry.maxIterations, HARD_MAX_ITERATIONS);
  assert.equal(result.telemetry.maxRunIterations, HARD_MAX_ITERATIONS);
  assert.equal(result.telemetry.stopReason, 'iteration_limit');
  assert.match(result.graph.intents[0].summary, /hard run maximum/);

  const infAgent = createAiReportAgent({
    apiKey: 'test-key-not-real',
    fetchImpl: async () =>
      fakeResponse(
        toolCallMessage([
          call('complete_intent', { status: 'done', summary: 'Done.' })
        ])
      ),
    workers: 1,
    listKaliAdaptersImpl: async () => [],
    env: {
      REVENANT_AI_MAX_ITERATIONS: 'Infinity',
      REVENANT_AI_TOKEN_BUDGET: 'Infinity'
    }
  });
  const infResult = await infAgent(webContext('https://example.test'));
  assert.equal(infResult.telemetry.maxIterations, HARD_MAX_ITERATIONS);
  assert.equal(infResult.telemetry.maxRunIterations, HARD_MAX_ITERATIONS);
  assert.equal(infResult.telemetry.tokenBudget, DEFAULT_TOKEN_BUDGET);
  assert.equal(Number.isFinite(infResult.telemetry.tokenBudget), true);
});

test('operator abort signal stops the chain with stopped_by_operator', async () => {
  const controller = new AbortController();
  let modelCalls = 0;
  let httpCalls = 0;
  const fetchImpl = async () => {
    modelCalls += 1;
    controller.abort();
    return fakeResponse(
      toolCallMessage([
        call('http_request', {
          method: 'GET',
          url: 'https://example.test/never-sent'
        })
      ])
    );
  };
  const agent = createAiReportAgent({
    apiKey: 'test-key-not-real',
    fetchImpl,
    workers: 1,
    signal: controller.signal,
    httpRequestImpl: async () => {
      httpCalls += 1;
      return { status: 200, headers: {}, body: 'ok' };
    },
    listKaliAdaptersImpl: async () => [],
    env: {}
  });
  const result = await agent(webContext('https://example.test'));
  assert.equal(modelCalls, 1);
  assert.equal(httpCalls, 0);
  assert.equal(result.telemetry.stopReason, 'stopped_by_operator');
  assert.match(result.graph.intents[0].summary, /Stopped by operator/i);
});
