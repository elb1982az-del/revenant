import test from 'node:test';
import assert from 'node:assert/strict';
import { startLocalHttpsServer } from './fixtures/local-https-server.js';
import { safeGet } from '../src/web/http.js';
import { createReconAgent } from '../src/web/recon.js';
import { createAnalysisAgent } from '../src/web/analysis.js';
import { createWebEngine } from '../src/web/engine.js';

function targetFromFixture(fixture) {
  return { url: `${fixture.url}/`, origin: fixture.url };
}

test('safeGet enforces GET/HEAD-only, URL restrictions, and default TLS verification', async () => {
  await assert.rejects(() => safeGet('ftp://example.test/'), /http/i);
  await assert.rejects(() => safeGet('https://user:pass@example.test/'), /credential/i);
  await assert.rejects(
    () => safeGet('https://example.test/', { method: 'POST' }),
    /GET and HEAD/i
  );
  await assert.rejects(
    () => safeGet('https://example.test/', { method: 'PUT' }),
    /GET and HEAD/i
  );
  await assert.rejects(
    () => safeGet('https://example.test/', { method: 'GET', body: 'x' }),
    /body/i
  );

  const fixture = await startLocalHttpsServer();
  try {
    await assert.rejects(
      () => safeGet(`${fixture.url}/api`, { timeoutMs: 3000, maxBytes: 100000 }),
      /self-signed|certificate|unable to verify/i
    );

    const response = await safeGet(`${fixture.url}/api`, {
      insecureTls: true,
      timeoutMs: 3000,
      maxBytes: 100000
    });
    assert.equal(response.status, 200);
    assert.equal(response.url, `${fixture.url}/api`);
    assert.match(response.headers['content-type'], /application\/json/);
    assert.equal(Object.keys(response.headers).every((key) => key === key.toLowerCase()), true);

    const head = await safeGet(`${fixture.url}/api`, {
      method: 'HEAD',
      insecureTls: true,
      timeoutMs: 3000,
      maxBytes: 100000
    });
    assert.equal(head.status, 405);
    assert.equal(head.body, '');

    await assert.rejects(
      () =>
        safeGet(`${fixture.url}/api`, {
          insecureTls: true,
          maxBytes: 5,
          timeoutMs: 3000
        }),
      /maximum size/i
    );
  } finally {
    await fixture.close();
  }
});

test('Recon against local fixture discovers rest/openapi, graphql, websocket, and login with real same-origin findings', async () => {
  const fixture = await startLocalHttpsServer();
  try {
    const agent = createReconAgent({ insecureTls: true });
    const result = await agent({
      target: targetFromFixture(fixture),
      step: {
        id: 'routes',
        title: 'Route and asset inventory',
        description: 'Map routes.'
      },
      prerequisites: [],
      unrelated: { secret: 'must be ignored' }
    });

    assert.equal(typeof result.summary, 'string');
    assert.ok(result.endpoints.rest.length >= 1);
    assert.ok(result.endpoints.openapi.length >= 1);
    assert.ok(result.endpoints.graphql.length >= 1);
    assert.ok(result.endpoints.websocket.length >= 1);
    assert.ok(result.endpoints.login.length >= 1);

    const kinds = new Set(result.findings.map((finding) => finding.kind));
    for (const kind of ['rest', 'openapi', 'graphql', 'websocket', 'login']) {
      assert.ok(kinds.has(kind), `expected finding kind ${kind}`);
    }
    assert.equal(result.findings.length <= 50, true);

    for (const finding of result.findings) {
      assert.equal(finding.synthetic, false);
      assert.equal(finding.source, 'recon');
      assert.equal(finding.category, 'endpoint');
      assert.equal(finding.method, 'GET');
      assert.ok(['rest', 'graphql', 'websocket', 'login'].includes(finding.endpointType));
      assert.match(finding.evidence, /HTTP \d{3}/);
      assert.equal(new URL(finding.url).origin, fixture.url);
      assert.equal(new URL(finding.url).search, '');
    }

    const openapiFinding = result.findings.find((finding) => finding.kind === 'openapi');
    assert.equal(openapiFinding.title, 'OpenAPI specification');
    assert.match(openapiFinding.evidence, /openapi=3\.0\.3/);
    assert.match(openapiFinding.evidence, /\/api\/items/);
    assert.match(openapiFinding.evidence, /\/api\/users/);

    const websocketFinding = result.findings.find((finding) => finding.kind === 'websocket');
    assert.equal(websocketFinding.status, 101);

    for (const urls of Object.values(result.endpoints)) {
      for (const url of urls) {
        assert.equal(new URL(url).origin, fixture.url);
      }
    }

    assert.ok(fixture.requests.length <= 20);
    assert.ok(fixture.requests.length > 0);
    assert.ok(fixture.requests.every((request) => request.method === 'GET'));
    assert.ok(fixture.requests.every((request) => !request.path.includes('?')));
  } finally {
    await fixture.close();
  }
});

test('Analysis summarizes prerequisite findings deterministically without fixed selections', async () => {
  const fixture = await startLocalHttpsServer();
  try {
    const target = targetFromFixture(fixture);
    const recon = createReconAgent({ insecureTls: true });
    const reconResult = await recon({
      target,
      step: { id: 'routes', title: 'Route and asset inventory', description: 'Map routes.' },
      prerequisites: []
    });

    const context = {
      target,
      step: { id: 'report', title: 'Findings and reporting', description: 'Report.' },
      prerequisites: [
        {
          id: 'routes',
          title: 'Route and asset inventory',
          summary: reconResult.summary,
          findings: reconResult.findings
        },
        {
          id: 'auth',
          title: 'Authentication and session review',
          summary: 'Synthetic only.',
          findings: [
            {
              id: 'auth-synthetic-1',
              category: 'planning',
              title: 'Synthetic finding',
              synthetic: true
            }
          ]
        }
      ]
    };

    const analysis = createAnalysisAgent();
    const first = await analysis(context);
    const second = await analysis(context);
    assert.deepEqual(first, second);
    assert.deepEqual(first.findings, []);
    assert.equal(typeof first.summary, 'string');
    assert.match(first.summary, /Collected \d+ prerequisite finding/);
  } finally {
    await fixture.close();
  }
});

test('Recon AI hook receives clean context and merges AI findings and endpoints', async () => {
  const fixture = await startLocalHttpsServer();
  try {
    const recorded = [];
    let calls = 0;
    const aiFinding = {
      id: 'ai-recon-extra-1',
      title: 'AI-discovered GraphQL endpoint',
      endpointType: 'graphql',
      kind: 'graphql',
      url: `${fixture.url}/ai-graphql`,
      method: 'GET',
      status: 200,
      evidence: 'HTTP 200 JSON GraphQL response observed by AI.',
      confidence: 'high',
      synthetic: true
    };
    const aiAgent = async (aiContext) => {
      calls += 1;
      recorded.push(aiContext);
      return {
        summary: 'Fake recon summary.',
        observations: [{ url: 'https://evil.invalid/x' }],
        findings: [
          { id: 'bogus' },
          aiFinding,
          {
            ...aiFinding,
            id: 'ai-recon-duplicate',
            title: 'Duplicate GraphQL endpoint'
          }
        ],
        endpoints: {
          graphql: [
            `${fixture.url}/ai-graphql`,
            `${fixture.url}/ai-graphql`
          ],
          rest: [`${fixture.url}/ai-rest`, 'https://other.example/api']
        }
      };
    };

    const agent = createReconAgent({ insecureTls: true, aiAgent });
    const result = await agent({
      target: targetFromFixture(fixture),
      step: { id: 'routes', title: 'Route and asset inventory', description: 'Map routes.' },
      prerequisites: [{ id: 'scope', summary: 'secret prerequisite summary', findings: [] }],
      state: { runId: 'forbidden' },
      apiKey: 'forbidden'
    });

    assert.equal(calls, 1);
    assert.equal(recorded.length, 1);
    const aiContext = recorded[0];
    assert.deepEqual(Object.keys(aiContext).sort(), ['observations', 'step', 'target']);
    assert.deepEqual(Object.keys(aiContext.target).sort(), ['origin', 'url']);
    assert.deepEqual(Object.keys(aiContext.step).sort(), ['description', 'id', 'title']);
    assert.ok(Array.isArray(aiContext.observations));
    for (const observation of aiContext.observations) {
      assert.deepEqual(
        Object.keys(observation).sort(),
        ['endpointType', 'evidence', 'kind', 'status', 'url']
      );
    }
    const serialized = JSON.stringify(aiContext);
    for (const forbidden of ['state', 'apiKey', 'secret prerequisite', 'forbidden', 'DEEPSEEK']) {
      assert.equal(serialized.includes(forbidden), false, `must not include ${forbidden}`);
    }
    assert.equal(result.summary.includes('Fake recon summary.'), true);

    const merged = result.findings.find((finding) => finding.id === 'ai-recon-extra-1');
    assert.ok(merged);
    assert.equal(merged.synthetic, false);
    assert.equal(merged.source, 'ai');
    assert.equal(merged.endpointType, 'graphql');
    assert.equal(merged.kind, 'graphql');
    assert.equal(merged.url, `${fixture.url}/ai-graphql`);
    assert.equal(result.findings.some((finding) => finding.id === 'bogus'), false);
    assert.equal(
      result.findings.filter(
        (finding) => finding.url === `${fixture.url}/ai-graphql`
      ).length,
      1
    );

    assert.ok(result.endpoints.graphql.includes(`${fixture.url}/ai-graphql`));
    assert.equal(
      result.endpoints.graphql.filter(
        (url) => url === `${fixture.url}/ai-graphql`
      ).length,
      1
    );
    assert.ok(result.endpoints.rest.includes(`${fixture.url}/ai-rest`));
    assert.ok(result.endpoints.rest.includes('https://other.example/api'));

    const throwing = createReconAgent({
      insecureTls: true,
      aiAgent: async () => {
        throw new Error('recon ai failure');
      }
    });
    await assert.rejects(
      () =>
        throwing({
          target: targetFromFixture(fixture),
          step: { id: 'routes', title: 'Route and asset inventory', description: 'Map routes.' },
          prerequisites: []
        }),
      /recon ai failure/
    );
  } finally {
    await fixture.close();
  }
});

test('Analysis AI hook receives clean findings context and merges AI findings', async () => {
  const recorded = [];
  const aiAgent = async (aiContext) => {
    recorded.push(aiContext);
    return {
      summary: 'Fake analysis summary.',
      findings: [
        { id: 'bogus' },
        {
          id: 'ai-analysis-finding-1',
          title: 'AI analysis finding',
          severity: 'high',
          description: 'AI description.',
          evidence: 'AI evidence.',
          url: 'https://example.test/ai-finding',
          synthetic: true,
          source: 'recon'
        }
      ]
    };
  };

  const findings = [
    {
      id: 'recon-openapi-1',
      category: 'endpoint',
      endpointType: 'rest',
      kind: 'openapi',
      title: 'OpenAPI specification',
      url: 'https://example.test/openapi.json',
      method: 'GET',
      status: 200,
      evidence: 'HTTP 200 JSON; openapi=3.0.3; paths=/api/items',
      confidence: 'high',
      synthetic: false,
      source: 'recon',
      secretExtra: 'must not leak'
    },
    {
      id: 'recon-login-1',
      category: 'endpoint',
      endpointType: 'login',
      kind: 'login',
      title: 'Login page',
      url: 'https://example.test/login',
      method: 'GET',
      status: 200,
      evidence: 'HTTP 200 HTML; password input form detected',
      confidence: 'high',
      synthetic: false,
      source: 'recon'
    }
  ];
  const context = {
    target: { url: 'https://example.test/', origin: 'https://example.test' },
    step: { id: 'report', title: 'Findings and reporting', description: 'Report.' },
    prerequisites: [{ id: 'routes', title: 'Routes', summary: 's', findings }],
    state: { forbidden: true },
    apiKey: 'secret'
  };

  const analysis = createAnalysisAgent({ aiAgent });
  const result = await analysis(context);

  assert.equal(recorded.length, 1);
  const aiContext = recorded[0];
  assert.deepEqual(Object.keys(aiContext).sort(), ['findings', 'step', 'target']);
  assert.deepEqual(Object.keys(aiContext.target).sort(), ['origin', 'url']);
  assert.deepEqual(Object.keys(aiContext.step).sort(), ['description', 'id', 'title']);
  for (const finding of aiContext.findings) {
    assert.equal('secretExtra' in finding, false);
    assert.equal('state' in finding, false);
  }
  const serialized = JSON.stringify(aiContext);
  for (const forbidden of ['state', 'apiKey', 'secret', 'must not leak', 'DEEPSEEK']) {
    assert.equal(serialized.includes(forbidden), false, `must not include ${forbidden}`);
  }

  assert.equal(result.summary, 'Fake analysis summary.');
  const aiFinding = result.findings.find(
    (finding) => finding.id === 'ai-analysis-finding-1'
  );
  assert.ok(aiFinding);
  assert.equal(aiFinding.source, 'ai');
  assert.equal(aiFinding.synthetic, false);
  assert.equal(aiFinding.severity, 'high');
  assert.equal(aiFinding.url, 'https://example.test/ai-finding');
  assert.equal(result.findings.some((finding) => finding.id === 'bogus'), false);

  const throwing = createAnalysisAgent({
    aiAgent: async () => {
      throw new Error('analysis ai failure');
    }
  });
  await assert.rejects(() => throwing(context), /analysis ai failure/);
});

test('Web engine routes routes to recon, report to analysis, and other steps to fallback', async () => {
  const calls = [];
  const makeAgent = (name, result) => async (context) => {
    calls.push({ name, stepId: context.step.id });
    return result;
  };
  const engine = createWebEngine({
    reconAgent: makeAgent('recon', { summary: 'recon', findings: [], endpoints: {} }),
    analysisAgent: makeAgent('analysis', {
      summary: 'analysis',
      findings: []
    }),
    fallbackAgent: makeAgent('fallback', { summary: 'fallback', findings: [] })
  });

  const base = { target: { url: 'https://example.test/', origin: 'https://example.test' } };
  assert.equal((await engine({ ...base, step: { id: 'routes' } })).summary, 'recon');
  assert.equal((await engine({ ...base, step: { id: 'report' } })).summary, 'analysis');
  assert.equal((await engine({ ...base, step: { id: 'scope' } })).summary, 'fallback');
  assert.deepEqual(calls.map((call) => `${call.stepId}:${call.name}`), [
    'routes:recon',
    'report:analysis',
    'scope:fallback'
  ]);
});
