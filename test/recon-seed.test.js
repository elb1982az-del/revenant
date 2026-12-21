import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {
  createAiReportAgent,
  seedReconIntents
} from '../src/web/ai-engine.js';
import { createFactIntentGraph } from '../src/web/fact-intent-graph.js';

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

let callCounter = 0;
function call(name, args, id = `call_${name}_${(callCounter += 1)}`) {
  return {
    id,
    type: 'function',
    function: { name, arguments: JSON.stringify(args) }
  };
}

async function startReconServer() {
  const requests = [];
  const server = http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    requests.push({ method: req.method, path: url.pathname });
    const send = (status, headers, body = '') => {
      const buffer = Buffer.from(body, 'utf8');
      res.writeHead(status, { 'content-length': buffer.length, ...headers });
      res.end(buffer);
    };
    if (url.pathname === '/') {
      send(
        200,
        { 'content-type': 'text/html' },
        `<!doctype html><html><head><script src="/assets/app.js"></script>
         <script src="https://cdn.other.test/lib.js"></script></head>
         <body>
           <a href="/dashboard">Dashboard</a>
           <a href="/admin/users">Users</a>
           <a href="/static/logo.png">logo</a>
           <a href="#anchor">skip</a>
           <form action="/sessions/login" method="post">
             <input type="hidden" name="csrf_token" value="tok-123">
             <input type="password" name="password">
           </form>
         </body></html>`
      );
      return;
    }
    if (url.pathname === '/assets/app.js') {
      send(
        200,
        { 'content-type': 'application/javascript' },
        `fetch("/api/widgets/list");
         axios.post("/api/widgets/create", {});
         const t = \`/api/widgets/\${id}\`;
         const u = new URL("/api/bundle/session", location.origin);
         const raw = "/api/bundle/export";`
      );
      return;
    }
    if (url.pathname === '/robots.txt') {
      send(
        200,
        { 'content-type': 'text/plain' },
        'User-agent: *\nDisallow: /private/\nDisallow: /secret/debug\nAllow: /\n'
      );
      return;
    }
    if (url.pathname === '/sitemap.xml') {
      const origin = `http://${req.headers.host}`;
      send(
        200,
        { 'content-type': 'application/xml' },
        `<?xml version="1.0"?><urlset><url><loc>${origin}/reports/annual</loc></url><url><loc>${origin}/</loc></url></urlset>`
      );
      return;
    }
    if (url.pathname === '/openapi.json') {
      send(
        200,
        { 'content-type': 'application/json' },
        JSON.stringify({
          openapi: '3.0.0',
          paths: { '/api/v1/openapi/ping': {}, '/api/v1/openapi/items': {} }
        })
      );
      return;
    }
    send(404, { 'content-type': 'text/plain' }, 'not found');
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

test('seedReconIntents discovers links, robots, sitemap, docs, JS bundles, forms and CSRF inputs', async () => {
  const server = await startReconServer();
  try {
    const graph = createFactIntentGraph({
      target: { url: `${server.url}/`, origin: server.url }
    });
    const result = await seedReconIntents({
      targetUrl: `${server.url}/`,
      targetOrigin: server.url,
      graph,
      httpRequest: (await import('../src/web/http.js')).rawRequest,
      timeoutMs: 5000,
      maxBytes: 512 * 1024
    });

    const targets = result.intents.map((intent) => intent.target);
    assert.ok(targets.includes(`${server.url}/dashboard`), 'HTML link seeded');
    assert.ok(targets.includes(`${server.url}/admin/users`), 'HTML link seeded');
    assert.ok(targets.includes(`${server.url}/private/`), 'robots.txt Disallow seeded');
    assert.ok(targets.includes(`${server.url}/secret/debug`), 'robots.txt Disallow seeded');
    assert.ok(
      targets.includes(`${server.url}/reports/annual`),
      'sitemap.xml <loc> seeded'
    );
    assert.ok(
      targets.includes(`${server.url}/api/widgets/list`),
      'JS bundle fetch endpoint seeded'
    );
    assert.ok(
      targets.includes(`${server.url}/api/widgets/create`),
      'JS bundle axios endpoint seeded'
    );
    assert.ok(
      targets.includes(`${server.url}/api/widgets/`),
      'JS template literal prefix seeded'
    );
    assert.ok(
      targets.includes(`${server.url}/api/bundle/session`),
      'new URL(...) endpoint seeded'
    );
    assert.ok(
      targets.includes(`${server.url}/api/bundle/export`),
      'string literal endpoint seeded'
    );
    assert.ok(
      targets.includes(`${server.url}/api/v1/openapi/ping`),
      'OpenAPI path seeded'
    );
    assert.equal(
      targets.includes(`${server.url}/`),
      false,
      'root must not be seeded'
    );
    assert.equal(
      targets.some((target) => target.endsWith('.png')),
      false,
      'static assets must not be seeded'
    );
    assert.equal(
      targets.some((target) => target.includes('cdn.other.test')),
      false,
      'cross-origin scripts must not be fetched/seeded'
    );
    assert.ok(result.intents.length <= 30, 'seed intents are capped');
    assert.ok(
      result.intents.every((intent) => intent.createdBy === 'engine-recon')
    );
    assert.ok(
      result.intents.some(
        (intent) =>
          intent.target.endsWith('/private/') && /robots\.txt/.test(intent.rationale)
      )
    );
    assert.ok(
      result.intents.some(
        (intent) =>
          intent.target.endsWith('/dashboard') && /HTML link/.test(intent.rationale)
      )
    );
    assert.ok(
      result.intents.some(
        (intent) =>
          intent.target.endsWith('/api/widgets/list') &&
          /JS bundle/.test(intent.rationale)
      )
    );
    assert.ok(
      result.intents.some(
        (intent) =>
          intent.target.endsWith('/reports/annual') &&
          /sitemap\.xml/.test(intent.rationale)
      )
    );

    // Login form and hidden CSRF input detected without leaking the value.
    assert.ok(result.loginForms.length >= 1);
    assert.equal(result.loginForms[0].action, '/sessions/login');
    assert.equal(result.loginForms[0].method, 'POST');
    assert.ok(result.loginForms[0].fields.includes('csrf_token'));
    assert.ok(result.csrfInputs.length >= 1);
    assert.equal(result.csrfInputs[0].name, 'csrf_token');
    assert.equal(
      JSON.stringify(result.csrfInputs).includes('tok-123'),
      false,
      'CSRF input values are not stored in seeded metadata'
    );

    // Workers can claim the seeded intents from the graph.
    const claimed = graph.claimNextIntent('worker-1');
    assert.ok(claimed);
    assert.equal(claimed.createdBy, 'engine-recon');
  } finally {
    await server.close();
  }
});

test('seedReconIntents skips duplicates of existing graph intents and stays bounded', async () => {
  const server = await startReconServer();
  try {
    const graph = createFactIntentGraph({
      target: { url: `${server.url}/`, origin: server.url }
    });
    graph.addIntent({
      direction: 'Existing direction for dashboard',
      target: `${server.url}/dashboard`,
      createdBy: 'engine'
    });
    const result = await seedReconIntents({
      targetUrl: `${server.url}/`,
      targetOrigin: server.url,
      graph,
      httpRequest: (await import('../src/web/http.js')).rawRequest,
      maxIntents: 3
    });
    assert.equal(result.intents.length, 3);
    const targets = result.intents.map((intent) => intent.target);
    assert.equal(targets.includes(`${server.url}/dashboard`), false);
  } finally {
    await server.close();
  }
});

test('seedReconIntents never throws when recon requests fail', async () => {
  const graph = createFactIntentGraph({
    target: { url: 'https://unreachable.test/', origin: 'https://unreachable.test' }
  });
  const result = await seedReconIntents({
    targetUrl: 'https://unreachable.test/',
    targetOrigin: 'https://unreachable.test',
    graph,
    httpRequest: async () => {
      throw new Error('network down');
    },
    maxRequests: 4
  });
  assert.ok(result.requests > 0 && result.requests <= 4);
  assert.equal(result.intents.length, 0);
  assert.ok(result.notes.some((note) => /network down/.test(note)));
});

test('AI report agent runs deterministic recon before workers and workers claim seeded intents', async () => {
  const server = await startReconServer();
  try {
    const seenIntents = [];
    const fetchImpl = async (_url, options) => {
      const body = JSON.parse(options.body);
      const userMessage = [...body.messages]
        .reverse()
        .find((message) => message.role === 'user');
      const context = JSON.parse(userMessage.content);
      seenIntents.push(context.currentIntent);
      if (seenIntents.length === 1) {
        assert.equal(context.currentIntent.createdBy, 'engine-recon');
        assert.ok(
          context.reconNotes &&
            context.reconNotes.loginForms.length >= 1 &&
            context.reconNotes.csrfInputs.length >= 1
        );
      }
      return fakeResponse({
        ...toolCallMessage([
          call(
            'complete_intent',
            { status: 'done', summary: 'Checked seeded route.' },
            `call_complete_${seenIntents.length}`
          )
        ]),
        usage: { prompt_tokens: 60, completion_tokens: 40, total_tokens: 100 }
      });
    };
    const agent = createAiReportAgent({
      apiKey: 'test-key',
      fetchImpl,
      workers: 1,
      listKaliAdaptersImpl: async () => [],
      env: { REVENANT_AI_TOKEN_BUDGET: '350' }
    });
    const result = await agent({
      target: { url: `${server.url}/`, origin: server.url },
      step: { id: 'report', title: 'Report', description: 'Report.' },
      prerequisites: []
    });
    assert.ok(
      seenIntents.length >= 2,
      `workers must claim seeded intents, saw ${seenIntents.length}`
    );
    const seededSeen = seenIntents.filter(
      (intent) => intent.createdBy === 'engine-recon'
    );
    assert.ok(seededSeen.length >= 2);
    assert.equal(
      seenIntents.some((intent) => intent.createdBy === 'engine'),
      false,
      'seeded intents replace the generic initial exploration intent'
    );
    // Seeded recon intents are claimed first; after they are exhausted the
    // engine continues with another-door intents rather than stopping.
    const seededPrefix = result.graph.intents.filter(
      (intent) => intent.createdBy === 'engine-recon'
    );
    assert.ok(seededPrefix.length >= 2);
    assert.ok(
      result.graph.intents
        .slice(0, seededPrefix.length)
        .every((intent) => intent.createdBy === 'engine-recon')
    );
    assert.ok(result.telemetry.recon.requests > 0);
    assert.ok(result.telemetry.recon.seededIntents >= 2);
    assert.ok(result.telemetry.recon.bundles >= 1);
    assert.ok(result.aiTrace.some((entry) => entry.type === 'recon_seed_note'));
  } finally {
    await server.close();
  }
});
