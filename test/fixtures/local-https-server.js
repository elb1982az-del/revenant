import https from 'node:https';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const LAB_USERNAME = 'labadmin';
const LAB_PASSWORD = 'rvn-lab-2026';
const LAB_COOKIE = 'session=lab-authenticated; Path=/; HttpOnly; SameSite=Lax';

function sendResponse(res, status, headers, body = '') {
  const payload = Buffer.from(body, 'utf8');
  res.writeHead(status, {
    'content-length': payload.length,
    ...headers
  });
  res.end(payload);
}

function sendText(res, status, body, extraHeaders = {}) {
  sendResponse(
    res,
    status,
    { 'content-type': 'text/plain; charset=utf-8', ...extraHeaders },
    body
  );
}

function sendHtml(res, status, body, extraHeaders = {}) {
  sendResponse(
    res,
    status,
    { 'content-type': 'text/html; charset=utf-8', ...extraHeaders },
    body
  );
}

function sendJson(res, status, value, extraHeaders = {}) {
  sendResponse(
    res,
    status,
    { 'content-type': 'application/json; charset=utf-8', ...extraHeaders },
    JSON.stringify(value)
  );
}

function readRequestBody(req, maxBytes = 4096) {
  return new Promise((resolve) => {
    const chunks = [];
    let totalBytes = 0;
    req.on('data', (chunk) => {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      if (totalBytes < maxBytes) {
        const remaining = maxBytes - totalBytes;
        const slice = buffer.subarray(0, remaining);
        chunks.push(slice);
        totalBytes += slice.length;
      }
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', () => resolve(Buffer.concat(chunks).toString('utf8')));
  });
}

async function generateSelfSignedCert(certDir) {
  const keyPath = path.join(certDir, 'key.pem');
  const certPath = path.join(certDir, 'cert.pem');
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      keyPath,
      '-out',
      certPath,
      '-days',
      '1',
      '-subj',
      '/CN=127.0.0.1',
      '-addext',
      'subjectAltName=IP:127.0.0.1'
    ],
    { stdio: 'ignore' }
  );
  const [key, cert] = await Promise.all([readFile(keyPath), readFile(certPath)]);
  return { key, cert };
}

/**
 * Start a local self-signed HTTPS fixture for local-lab recon and exploit tests.
 * Records every request method/path/body preview for assertions. The SQL and
 * credential surfaces are synthetic and loopback-only test-lab endpoints.
 */
export async function startLocalHttpsServer() {
  const certDir = await mkdtemp(path.join(tmpdir(), 'revenant-local-https-'));
  let key;
  let cert;
  try {
    ({ key, cert } = await generateSelfSignedCert(certDir));
  } catch (error) {
    await rm(certDir, { recursive: true, force: true });
    throw error;
  }

  const db = new DatabaseSync(':memory:');
  db.exec('CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT)');
  db.exec(
    "INSERT INTO items(name) VALUES ('alpha-item'), ('beta-item'), ('gamma-item')"
  );

  const requests = [];
  const sockets = new Set();
  let failedLoginAttempts = 0;

  function parseLoginBody(rawBody, contentType) {
    const trimmed = rawBody.trim();
    if (
      contentType.includes('application/json') ||
      trimmed.startsWith('{')
    ) {
      try {
        const parsed = JSON.parse(rawBody);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          return {
            username: typeof parsed.username === 'string' ? parsed.username : '',
            password: typeof parsed.password === 'string' ? parsed.password : ''
          };
        }
      } catch {
        // Fall through to form parsing.
      }
    }
    const params = new URLSearchParams(rawBody);
    return {
      username: params.get('username') ?? '',
      password: params.get('password') ?? ''
    };
  }

  function recordRequest(req, body = '') {
    const entry = {
      method: req.method,
      path: req.url || '/',
      bodyPreview: String(body).slice(0, 200),
      headers: { ...req.headers },
      host: req.headers.host || '',
      origin: req.headers.origin || null
    };
    requests.push(entry);
    return entry;
  }

  const server = https.createServer({ key, cert }, async (req, res) => {
    const requestPath = req.url || '/';
    let rawBody = '';
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      rawBody = await readRequestBody(req, 4096);
    }
    recordRequest(req, rawBody);

    let pathname;
    try {
      pathname = new URL(requestPath, 'https://127.0.0.1').pathname;
    } catch {
      pathname = requestPath;
    }

    if (pathname === '/ws' && req.method !== 'GET') {
      sendText(res, 426, 'Upgrade Required\n', { Upgrade: 'websocket' });
      return;
    }

    if (req.method === 'POST' && pathname === '/graphql') {
      let parsed;
      try {
        parsed = JSON.parse(rawBody);
      } catch {
        parsed = null;
      }
      const query =
        parsed && typeof parsed === 'object' && typeof parsed.query === 'string'
          ? parsed.query
          : '';
      if (query.includes('__typename')) {
        sendJson(res, 200, { data: { __typename: 'Query' } });
      } else {
        sendJson(res, 400, {
          errors: [
            {
              message:
                'GraphQL endpoint error: only the local fixture query is accepted.'
            }
          ]
        });
      }
      return;
    }

    if (req.method === 'POST' && pathname === '/login') {
      const contentType = String(req.headers['content-type'] || '').toLowerCase();
      const credentials = parseLoginBody(rawBody, contentType);
      if (
        credentials.username === LAB_USERNAME &&
        credentials.password === LAB_PASSWORD
      ) {
        failedLoginAttempts = 0;
        sendText(res, 302, '', {
          Location: '/',
          'Set-Cookie': LAB_COOKIE
        });
        return;
      }

      failedLoginAttempts += 1;
      if (failedLoginAttempts >= 10) {
        sendJson(
          res,
          429,
          { ok: false, locked: true },
          { 'Retry-After': '30' }
        );
      } else {
        sendJson(res, 401, { ok: false });
      }
      return;
    }

    if (req.method !== 'GET') {
      sendText(res, 405, 'Method Not Allowed\n', { Allow: 'GET' });
      return;
    }

    switch (pathname) {
      case '/': {
        sendHtml(
          res,
          200,
          [
            '<!doctype html>',
            '<html>',
            '<head><title>Revenant Local HTTPS Fixture</title></head>',
            '<body>',
            '<h1>Local HTTPS Fixture</h1>',
            '<ul>',
            '<li><a href="/openapi.json">OpenAPI specification</a></li>',
            '<li><a href="/graphql">GraphQL endpoint</a></li>',
            '<li><a href="/login">Login</a></li>',
            '<li><a href="/search">Search</a></li>',
            '<li><a href="/ws">WebSocket</a></li>',
            '</ul>',
            '</body>',
            '</html>'
          ].join('\n')
        );
        return;
      }
      case '/openapi.json': {
        sendJson(res, 200, {
          openapi: '3.0.3',
          info: {
            title: 'Revenant Local Fixture API',
            version: '1.0.0'
          },
          paths: {
            '/api/items': {
              get: {
                summary: 'List items'
              }
            },
            '/api/users': {
              get: {
                summary: 'List users'
              }
            }
          }
        });
        return;
      }
      case '/graphql': {
        sendJson(res, 400, {
          errors: [
            {
              message:
                'GraphQL endpoint error: this local fixture does not execute GraphQL queries.'
            }
          ]
        });
        return;
      }
      case '/login': {
        sendHtml(
          res,
          200,
          [
            '<!doctype html>',
            '<html>',
            '<head><title>Fixture Login</title></head>',
            '<body>',
            '<h1>Sign in</h1>',
            '<form method="post" action="/login">',
            '<label>Username <input type="text" name="username"></label>',
            '<label>Password <input type="password" name="password"></label>',
            '<button type="submit">Sign in</button>',
            '</form>',
            '</body>',
            '</html>'
          ].join('\n'),
          { 'set-cookie': 'session=demo-session; Path=/' }
        );
        return;
      }
      case '/search': {
        let queryValue = '';
        try {
          queryValue =
            new URL(requestPath, 'https://127.0.0.1').searchParams.get('q') ?? '';
        } catch {
          queryValue = '';
        }
        sendHtml(
          res,
          200,
          [
            '<!doctype html>',
            '<html>',
            '<head><title>Fixture Search</title></head>',
            '<body>',
            '<h1>Search</h1>',
            '<form method="get" action="/search">',
            '<label>Query <input type="text" name="q"></label>',
            '<button type="submit">Search</button>',
            '</form>',
            `<div class="result">${queryValue}</div>`,
            '</body>',
            '</html>'
          ].join('\n')
        );
        return;
      }
      case '/ws': {
        sendText(res, 426, 'Upgrade Required\n', {
          Upgrade: 'websocket',
          Connection: 'Upgrade'
        });
        return;
      }
      case '/api': {
        sendJson(res, 200, {
          service: 'revenant-local-fixture',
          resources: ['/api/items', '/api/users', '/api/search']
        });
        return;
      }
      case '/api/users': {
        sendJson(res, 200, {
          users: [
            { id: 1, name: 'demo-user-1' },
            { id: 2, name: 'demo-user-2' }
          ]
        });
        return;
      }
      case '/api/search': {
        let queryValue = '';
        try {
          queryValue =
            new URL(requestPath, 'https://127.0.0.1').searchParams.get('q') ?? '';
        } catch {
          queryValue = '';
        }
        try {
          const rows = db
            .prepare(
              `SELECT id, name FROM items WHERE name LIKE '%${queryValue}%'`
            )
            .all();
          sendJson(res, 200, { query: queryValue, rows });
        } catch {
          sendJson(res, 500, { error: 'SQL error in local fixture' });
        }
        return;
      }
      default: {
        sendText(res, 404, 'Not Found\n');
      }
    }
  });

  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });

  server.on('upgrade', (req, socket) => {
    const requestPath = req.url || '/';
    const entry = recordRequest(req, '');
    entry.frames = 0;
    sockets.add(socket);
    socket.on('data', (chunk) => {
      entry.frames += Buffer.isBuffer(chunk) ? chunk.length : Buffer.byteLength(String(chunk));
    });
    socket.on('close', () => sockets.delete(socket));

    let pathname;
    try {
      pathname = new URL(requestPath, 'https://127.0.0.1').pathname;
    } catch {
      pathname = requestPath;
    }

    if (pathname === '/ws' && req.method === 'GET') {
      const requestedUpgrade = String(req.headers.upgrade || '').toLowerCase();
      if (requestedUpgrade === 'websocket') {
        const clientKey = req.headers['sec-websocket-key'];
        const accept =
          typeof clientKey === 'string' && clientKey !== ''
            ? createHash('sha1')
                .update(`${clientKey}${WS_GUID}`)
                .digest('base64')
            : '';
        const lines = [
          'HTTP/1.1 101 Switching Protocols',
          'Upgrade: websocket',
          'Connection: Upgrade'
        ];
        if (accept !== '') {
          lines.push(`Sec-WebSocket-Accept: ${accept}`);
        }
        lines.push('', '');
        // Complete the handshake headers and close; never process frames.
        socket.end(lines.join('\r\n'));
        return;
      }
      socket.end(
        'HTTP/1.1 426 Upgrade Required\r\nUpgrade: websocket\r\nConnection: close\r\nContent-Length: 18\r\n\r\nUpgrade Required\n'
      );
      return;
    }

    socket.end(
      'HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: 10\r\n\r\nNot Found\n'
    );
  });

  try {
    await new Promise((resolve, reject) => {
      const onError = (error) => {
        server.off('listening', onListening);
        reject(error);
      };
      const onListening = () => {
        server.off('error', onError);
        resolve();
      };
      server.once('error', onError);
      server.once('listening', onListening);
      server.listen(0, '127.0.0.1');
    });
  } catch (error) {
    for (const socket of sockets) {
      try {
        socket.destroy();
      } catch {
        // Ignore cleanup errors.
      }
    }
    try {
      db.close();
    } catch {
      // Ignore database cleanup errors.
    }
    await rm(certDir, { recursive: true, force: true });
    throw error;
  }

  const address = server.address();
  const port = typeof address === 'object' && address ? address.port : 0;

  let closed = false;
  async function close() {
    if (closed) {
      return;
    }
    closed = true;
    for (const socket of sockets) {
      try {
        socket.destroy();
      } catch {
        // Ignore cleanup errors.
      }
    }
    await new Promise((resolve) => {
      try {
        server.close(() => resolve());
      } catch {
        resolve();
        return;
      }
      if (typeof server.closeAllConnections === 'function') {
        try {
          server.closeAllConnections();
        } catch {
          // Ignore cleanup errors.
        }
      }
    });
    try {
      db.close();
    } catch {
      // Ignore database cleanup errors.
    }
    await rm(certDir, { recursive: true, force: true });
  }

  return {
    url: `https://127.0.0.1:${port}`,
    port,
    close,
    requests
  };
}
