import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {
  seedOpenApiIntents,
  seedGraphqlIntents,
  seedReconIntents
} from '../src/web/ai-engine.js';
import { rawRequest } from '../src/web/http.js';
import { createFactIntentGraph } from '../src/web/fact-intent-graph.js';

function send(res, status, headers, body = '') {
  const buffer = Buffer.from(String(body), 'utf8');
  res.writeHead(status, { 'content-length': buffer.length, ...headers });
  res.end(buffer);
}

async function startSeedFixture({ openapiPaths, graphqlFields, extraRoutes = {} } = {}) {
  const requests = [];
  const server = http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      requests.push({ method: req.method, path: url.pathname, body });
      if (url.pathname === '/openapi.json' && openapiPaths) {
        send(res, 200, { 'content-type': 'application/json' }, JSON.stringify({ openapi: '3.0.0', paths: openapiPaths }));
        return;
      }
      if ((url.pathname === '/graphql' || url.pathname === '/api/graphql') && graphqlFields) {
        let parsed = null;
        try {
          parsed = JSON.parse(body);
        } catch {
          parsed = null;
        }
        if (parsed && typeof parsed.query === 'string' && parsed.query.includes('__schema')) {
          send(res, 200, { 'content-type': 'application/json' }, JSON.stringify({
            data: { __schema: { queryType: { fields: graphqlFields } } }
          }));
          return;
        }
        send(res, 400, { 'content-type': 'application/json' }, JSON.stringify({ errors: [{ message: 'bad query' }] }));
        return;
      }
      if (extraRoutes[url.pathname]) {
        const route = extraRoutes[url.pathname];
        send(res, route.status ?? 200, route.headers ?? { 'content-type': 'text/html' }, route.body ?? '');
        return;
      }
      send(res, 404, { 'content-type': 'text/plain' }, 'not found');
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}`,
    requests,
    close: () => new Promise((resolve) => {
      server.closeAllConnections?.();
      server.close(resolve);
    })
  };
}

function makeGraph(url) {
  return createFactIntentGraph({ target: { url: `${url}/`, origin: url } });
}

test('seedOpenApiIntents builds GET/POST intents with synthesized JSON body and servers base path', async () => {
  const fixture = await startSeedFixture({
    openapiPaths: {
      '/pets': {
        get: {
          summary: 'List pets',
          parameters: [{ name: 'limit', in: 'query' }]
        },
        post: {
          summary: 'Create pet',
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  required: ['name', 'age', 'active', 'tags', 'owner'],
                  properties: {
                    name: { type: 'string' },
                    age: { type: 'integer' },
                    active: { type: 'boolean' },
                    tags: { type: 'array', items: { type: 'string' } },
                    owner: { type: 'object', properties: { id: { type: 'integer' } } }
                  }
                }
              }
            }
          }
        }
      },
      '/pets/{id}': {
        delete: { summary: 'Delete pet' }
      }
    }
  });
  try {
    const graph = makeGraph(fixture.url);
    const result = await seedOpenApiIntents({
      targetUrl: `${fixture.url}/`,
      targetOrigin: fixture.url,
      graph,
      httpRequest: rawRequest
    });
    assert.equal(result.spec, '/openapi.json');
    assert.equal(result.intents.length, 3);
    assert.ok(result.intents.every((intent) => intent.createdBy === 'engine-openapi'));

    const post = result.intents.find((intent) => intent.title.includes('POST /pets'));
    assert.ok(post, JSON.stringify(result.intents.map((intent) => intent.title)));
    assert.equal(post.target, `${fixture.url}/pets`);
    assert.match(post.title, /POST \/pets/);
    assert.match(post.direction, /body=\{"name":"test","age":1,"active":true,"tags":\[\],"owner":\{\}\}/);
    assert.match(post.direction, /POST \/pets/);

    const get = result.intents.find((intent) => intent.title.includes('GET /pets'));
    assert.ok(get);
    assert.match(get.direction, /params=limit/);
    assert.match(get.direction, /GET \/pets/);

    const del = result.intents.find((intent) => intent.title.includes('DELETE /pets/'));
    assert.ok(del);
    assert.equal(del.target, `${fixture.url}/pets/{id}`);
  } finally {
    await fixture.close();
  }
});

test('seedOpenApiIntents applies relative servers[0].url base path', async () => {
  const fixture = await startSeedFixture({
    openapiPaths: { '/items': { get: {} } }
  });
  try {
    const graph = makeGraph(fixture.url);
    // Inject a spec with servers via a custom httpRequest wrapper.
    const result = await seedOpenApiIntents({
      targetUrl: `${fixture.url}/`,
      targetOrigin: fixture.url,
      graph,
      httpRequest: async (url, options) => {
        if (String(url).endsWith('/openapi.json')) {
          return {
            status: 200,
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
              openapi: '3.0.0',
              servers: [{ url: '/api/v2' }],
              paths: { '/items': { get: {}, post: { requestBody: { content: { 'application/json': { schema: { type: 'object', required: ['x'], properties: { x: { type: 'string' } } } } } } } } }
            })
          };
        }
        return { status: 404, headers: {}, body: '' };
      }
    });
    assert.equal(result.intents.length, 2);
    assert.ok(result.intents.every((intent) => intent.target === `${fixture.url}/api/v2/items`));
    const post = result.intents.find((intent) => intent.title.includes('POST'));
    assert.match(post.direction, /body=\{"x":"test"\}/);
  } finally {
    await fixture.close();
  }
});

test('seedOpenApiIntents respects the 40-intent cap and skips duplicate intents', async () => {
  const paths = {};
  for (let i = 0; i < 30; i += 1) {
    paths[`/resource-${i}`] = { get: {}, post: {} };
  }
  const fixture = await startSeedFixture({ openapiPaths: paths });
  try {
    const graph = makeGraph(fixture.url);
    graph.addIntent({
      direction: 'Existing intent for resource 0',
      target: `${fixture.url}/resource-0`,
      createdBy: 'engine'
    });
    const result = await seedOpenApiIntents({
      targetUrl: `${fixture.url}/`,
      targetOrigin: fixture.url,
      graph,
      httpRequest: rawRequest
    });
    assert.equal(result.intents.length, 40, 'capped at 40 seeded intents');
    assert.equal(
      result.intents.some(
        (intent) => intent.target === `${fixture.url}/resource-0` && /^OpenAPI/.test(intent.title)
      ),
      false,
      'existing target is skipped'
    );
    // A second pass seeds nothing new (all targets are duplicates now).
    const second = await seedOpenApiIntents({
      targetUrl: `${fixture.url}/`,
      targetOrigin: fixture.url,
      graph,
      httpRequest: rawRequest
    });
    assert.equal(second.intents.length, 0);
  } finally {
    await fixture.close();
  }
});

test('seedGraphqlIntents seeds one intent per query field with sample query and caps at 30', async () => {
  const fields = Array.from({ length: 40 }, (_, index) => ({
    name: `field${index}`,
    args: index === 0 ? [{ name: 'id' }] : []
  }));
  const fixture = await startSeedFixture({ graphqlFields: fields });
  try {
    const graph = makeGraph(fixture.url);
    const result = await seedGraphqlIntents({
      targetUrl: `${fixture.url}/`,
      targetOrigin: fixture.url,
      graph,
      httpRequest: rawRequest
    });
    assert.equal(result.endpoint, '/graphql');
    assert.equal(result.intents.length, 30, 'capped at 30 GraphQL intents');
    assert.ok(result.intents.every((intent) => intent.createdBy === 'engine-graphql'));
    const first = result.intents[0];
    assert.equal(first.target, `${fixture.url}/graphql`);
    assert.match(first.title, /GraphQL: field0/);
    assert.match(first.direction, /\{ field0 \}/);
    assert.match(first.direction, /args: id/);
    assert.equal(result.intents[1].title, 'GraphQL: field1');

    // Second pass: all included targets are duplicates, so nothing is seeded.
    const second = await seedGraphqlIntents({
      targetUrl: `${fixture.url}/`,
      targetOrigin: fixture.url,
      graph,
      httpRequest: rawRequest
    });
    assert.equal(second.intents.length, 0);
  } finally {
    await fixture.close();
  }
});

test('OpenAPI and GraphQL seeding do not crash when endpoints 404 or time out', async () => {
  const fixture = await startSeedFixture({ extraRoutes: { '/slow': { status: 200, body: 'ok' } } });
  try {
    const graph = makeGraph(fixture.url);
    const openapi = await seedOpenApiIntents({
      targetUrl: `${fixture.url}/`,
      targetOrigin: fixture.url,
      graph,
      httpRequest: rawRequest
    });
    assert.equal(openapi.intents.length, 0);
    assert.equal(openapi.spec, null);

    const graphql = await seedGraphqlIntents({
      targetUrl: `${fixture.url}/`,
      targetOrigin: fixture.url,
      graph,
      httpRequest: rawRequest
    });
    assert.equal(graphql.intents.length, 0);
    assert.equal(graphql.endpoint, null);

    // Throwing/timeout transports are handled silently.
    const timingOut = async () => {
      throw new Error('Request timed out after 10ms.');
    };
    const g2 = makeGraph('https://unreachable.test');
    const apiThrow = await seedOpenApiIntents({
      targetUrl: 'https://unreachable.test/',
      targetOrigin: 'https://unreachable.test',
      graph: g2,
      httpRequest: timingOut
    });
    assert.equal(apiThrow.intents.length, 0);
    const gqlThrow = await seedGraphqlIntents({
      targetUrl: 'https://unreachable.test/',
      targetOrigin: 'https://unreachable.test',
      graph: g2,
      httpRequest: timingOut
    });
    assert.equal(gqlThrow.intents.length, 0);
  } finally {
    await fixture.close();
  }
});

test('seedReconIntents drives OpenAPI and GraphQL seeding end to end', async () => {
  const fixture = await startSeedFixture({
    openapiPaths: {
      '/api/orders': {
        get: {},
        post: {
          requestBody: {
            content: {
              'application/json': {
                schema: { type: 'object', required: ['sku', 'qty'], properties: { sku: { type: 'string' }, qty: { type: 'integer' } } }
              }
            }
          }
        }
      }
    },
    graphqlFields: [{ name: 'viewer' }, { name: 'orders' }],
    extraRoutes: {
      '/': {
        status: 200,
        headers: { 'content-type': 'text/html' },
        body: '<!doctype html><html><body><a href="/home">Home</a></body></html>'
      }
    }
  });
  try {
    const graph = makeGraph(fixture.url);
    const result = await seedReconIntents({
      targetUrl: `${fixture.url}/`,
      targetOrigin: fixture.url,
      graph,
      httpRequest: rawRequest
    });
    const openapi = result.intents.filter((intent) => intent.createdBy === 'engine-openapi');
    const graphql = result.intents.filter((intent) => intent.createdBy === 'engine-graphql');
    assert.equal(openapi.length, 2);
    assert.equal(graphql.length, 2);
    const post = openapi.find((intent) => intent.title.includes('POST /api/orders'));
    assert.match(post.direction, /body=\{"sku":"test","qty":1\}/);
    assert.ok(graphql.some((intent) => intent.direction.includes('{ viewer }')));
    assert.ok(graphql.some((intent) => intent.direction.includes('{ orders }')));
    assert.equal(result.openapi.seededIntents, 2);
    assert.equal(result.graphql.seededIntents, 2);
    // The OpenAPI path was also recorded as a recon guess; it must not be
    // duplicated with engine-recon.
    const orderIntents = result.intents.filter(
      (intent) => intent.target === `${fixture.url}/api/orders`
    );
    assert.equal(orderIntents.length, 2, 'GET and POST OpenAPI intents only, no recon duplicate');
    assert.ok(orderIntents.every((intent) => intent.createdBy === 'engine-openapi'));
  } finally {
    await fixture.close();
  }
});
