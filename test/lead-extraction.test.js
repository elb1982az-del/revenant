import test from 'node:test';
import assert from 'node:assert/strict';
import {
  extractConcreteLeads,
  extractEndpointLeadsFromText,
  FINGERPRINT_PROBE_PATHS,
  DEFAULT_TOKEN_BUDGET
} from '../src/web/ai-engine.js';

function factWithBody(body, { url = 'https://target.test/page', headers = {} } = {}) {
  return {
    id: 'fact-leads',
    url,
    verification: {
      raw: {
        first: {
          request: { method: 'GET', url },
          response: { status: 200, headers, body }
        },
        second: {
          request: { method: 'GET', url },
          response: { status: 200, headers, body }
        }
      },
      proof: { matched_snippet: body.slice(0, 80) }
    }
  };
}

function endpointsOf(leads) {
  return leads.filter((lead) => lead.kind === 'endpoint').map((lead) => lead.value);
}

test('extractConcreteLeads mines HTML attribute URLs and skips inline/static/asset links', () => {
  const body = `
    <html><body>
      <a href="/account/settings">settings</a>
      <a href="#top">top</a>
      <a href="javascript:void(0)">js</a>
      <a href="mailto:admin@target.test">mail</a>
      <form action="/api/profile/update" method="post"></form>
      <img src="/static/logo.png">
      <script src="https://target.test/assets/app.min.js"></script>
      <div data-url="/internal/panel"></div>
      <a href="https://evil.example/steal">external</a>
    </body></html>`;
  const leads = extractConcreteLeads(factWithBody(body), {
    targetOrigin: 'https://target.test'
  });
  const endpoints = endpointsOf(leads);
  assert.ok(endpoints.includes('/account/settings'));
  assert.ok(endpoints.includes('/api/profile/update'));
  assert.ok(endpoints.includes('/internal/panel'));
  assert.equal(endpoints.includes('/assets/app.min.js'), false, 'static asset rejected');
  assert.equal(endpoints.includes('/static/logo.png'), false, 'image rejected');
  assert.equal(endpoints.some((path) => path.includes('evil.example')), false);
  assert.equal(endpoints.some((path) => path.toLowerCase().includes('javascript')), false);
  assert.equal(endpoints.some((path) => path.toLowerCase().includes('mailto')), false);
});

test('extractConcreteLeads mines inline JS fetch/axios/XHR/location/router calls', () => {
  const body = `
    <script>
      fetch("/api/orders/recent");
      axios.post("/api/checkout/confirm", {});
      axios.delete('/api/cart/items/1');
      xhr.open("GET", "/api/internal/export");
      window.location.href = "/login/redirect";
      router.push("/admin/dashboard");
      var u = "/api/session/rotate";
    </script>`;
  const endpoints = endpointsOf(
    extractConcreteLeads(factWithBody(body), { targetOrigin: 'https://target.test' })
  );
  for (const expected of [
    '/api/orders/recent',
    '/api/checkout/confirm',
    '/api/cart/items/1',
    '/api/internal/export',
    '/login/redirect',
    '/admin/dashboard',
    '/api/session/rotate'
  ]) {
    assert.ok(endpoints.includes(expected), `expected ${expected} in ${endpoints.join(', ')}`);
  }
});

test('extractConcreteLeads reduces template literals to their static prefix', () => {
  const body = "const url = `/api/users/${id}/profile`; fetch(`/api/v2/tokens/${token}`);";
  const endpoints = endpointsOf(
    extractConcreteLeads(factWithBody(body), { targetOrigin: 'https://target.test' })
  );
  assert.ok(endpoints.includes('/api/users/'));
  assert.ok(endpoints.includes('/api/v2/tokens/'));
  assert.equal(endpoints.some((path) => path.includes('${')), false);
});

test('extractConcreteLeads rejects cross-origin absolute URLs and keeps caps', () => {
  const lines = [];
  for (let index = 0; index < 60; index += 1) {
    lines.push(`<a href="/api/item/${index}">x</a>`);
  }
  lines.push('<a href="https://other.test/secret/path">o</a>');
  const leads = extractConcreteLeads(factWithBody(lines.join('\n')), {
    targetOrigin: 'https://target.test'
  });
  const endpoints = endpointsOf(leads);
  assert.ok(leads.length <= 30, 'total leads per fact must stay capped');
  assert.equal(endpoints.includes('/secret/path'), false);
  assert.ok(endpoints.every((endpoint) => endpoint.startsWith('/')));
});

test('extractEndpointLeadsFromText supports new URL and template prefixes (JS bundle mining)', () => {
  const bundle = `
    const a = new URL("/api/bundle/upload", location.origin);
    const b = \`/api/bundle/items/\${itemId}\`;
    const c = "/api/bundle/export";
  `;
  const endpoints = extractEndpointLeadsFromText(bundle, {
    allowedOrigins: ['https://target.test'],
    maxLeads: 30
  });
  assert.ok(endpoints.includes('/api/bundle/upload'));
  assert.ok(endpoints.includes('/api/bundle/items/'));
  assert.ok(endpoints.includes('/api/bundle/export'));
});

test('fingerprint probe path list includes the expanded real-target routes and stays bounded', () => {
  for (const path of [
    '/swagger-ui.html',
    '/swagger-ui/',
    '/api/docs',
    '/v2/api-docs',
    '/v3/api-docs',
    '/api/v1',
    '/api/graphql',
    '/actuator',
    '/actuator/health',
    '/.well-known/security.txt',
    '/server-status',
    '/.well-known/openid-configuration'
  ]) {
    assert.ok(FINGERPRINT_PROBE_PATHS.includes(path), `missing ${path}`);
  }
  assert.ok(new Set(FINGERPRINT_PROBE_PATHS).size === FINGERPRINT_PROBE_PATHS.length);
  assert.ok(FINGERPRINT_PROBE_PATHS.length <= 40, 'probe list must stay bounded');
});

test('default token budget is 1500000', () => {
  assert.equal(DEFAULT_TOKEN_BUDGET, 1500000);
});
