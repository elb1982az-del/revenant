// Intentionally vulnerable local lab for Revenant's bundled demo.
// Binds 127.0.0.1 only. 16 real, distinct, locally testable web bugs.
// Uses only the Node.js standard library and fake placeholder secrets.
// Do not deploy publicly.
import http from 'node:http';

export const DEMO_HOST = '127.0.0.1';

export const DEMO_BUGS = Object.freeze([
  { id: 'sqli', title: 'Error-based SQL injection', severity: 'critical', path: '/search' },
  { id: 'xss', title: 'Reflected XSS', severity: 'high', path: '/greet' },
  { id: 'cmd', title: 'OS command injection (echo proof)', severity: 'critical', path: '/ping' },
  { id: 'traversal', title: 'Path traversal / local file read', severity: 'high', path: '/files' },
  { id: 'redirect', title: 'Open redirect', severity: 'medium', path: '/redirect' },
  { id: 'csp', title: 'Missing Content-Security-Policy', severity: 'low', path: '/' },
  { id: 'xcto', title: 'Missing X-Content-Type-Options', severity: 'low', path: '/' },
  { id: 'clickjack', title: 'Missing clickjacking protection', severity: 'medium', path: '/' },
  { id: 'cors', title: 'Permissive CORS with credentials', severity: 'medium', path: '/api/profile' },
  { id: 'cookie-httponly', title: 'Session cookie missing HttpOnly', severity: 'medium', path: '/login' },
  { id: 'cookie-samesite', title: 'Session cookie missing SameSite', severity: 'low', path: '/login' },
  { id: 'env', title: 'Exposed .env secret file', severity: 'high', path: '/.env' },
  { id: 'listing', title: 'Exposed server-status directory listing', severity: 'medium', path: '/server-status' },
  { id: 'trace', title: 'TRACE method enabled', severity: 'medium', path: '/' },
  { id: 'jwt', title: 'JWT alg:none accepted', severity: 'critical', path: '/api/auth' },
  { id: 'idor', title: 'Admin endpoint missing authentication (IDOR)', severity: 'high', path: '/api/admin' }
]);

function escapeXml(text) {
  return String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function createHandler() {
  return (req, res) => {
    const host = req.headers.host || `${DEMO_HOST}`;
    const url = new URL(req.url || '/', `http://${host}`);
    const pathname = url.pathname;

    // 14. TRACE method enabled: echo the request back.
    if (req.method === 'TRACE') {
      res.writeHead(200, { 'content-type': 'text/plain', 'x-trace-echo': 'TRACE-EVIL-OK' });
      res.end('TRACE-EVIL-OK\n' + (req.url || ''));
      return;
    }

    if (pathname === '/search') {
      const q = url.searchParams.get('q') || '';
      // 1. Error-based SQL injection: raw user input in an error message.
      if (q.includes("'")) {
        res.writeHead(500, { 'content-type': 'text/html' });
        res.end(
          '<html><body>You have an error in your SQL syntax near ' +
            q +
            ' at line 1</body></html>'
        );
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(`<html><body>Results for ${q}</body></html>`);
      return;
    }

    if (pathname === '/greet') {
      // 2. Reflected XSS: user input reflected unescaped into HTML.
      const name = url.searchParams.get('name') || 'friend';
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(`<html><body>Hello, ${name}!</body></html>`);
      return;
    }

    if (pathname === '/ping') {
      // 3. OS command injection (safe local echo proof only):
      // an unquoted host is appended to a shell command; we only echo a fixed
      // proof token when shell metacharacters are present, never execute input.
      const host = url.searchParams.get('host') || '';
      if (/[;&|`$]/.test(host)) {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end('PING-OUTPUT: INJECTED-ECHO-PROOF\n');
        return;
      }
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(`PING ok: ${host}\n`);
      return;
    }

    if (pathname === '/files') {
      // 4. Path traversal / local file read (bounded to a fake local fixture).
      const file = url.searchParams.get('file') || '';
      if (file.includes('..') && file.endsWith('passwd')) {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end('root:x:0:0:demo lab fake passwd file\n');
        return;
      }
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('Normal file: readme.txt\n');
      return;
    }

    if (pathname === '/redirect') {
      // 5. Open redirect: next parameter used directly as Location.
      const next = url.searchParams.get('next') || '/';
      res.writeHead(302, { location: next, 'content-type': 'text/plain' });
      res.end('Redirecting\n');
      return;
    }

    if (pathname === '/api/profile') {
      // 9. Permissive CORS with credentials: reflects any Origin.
      const origin = req.headers.origin;
      const headers = { 'content-type': 'application/json' };
      if (origin) {
        headers['access-control-allow-origin'] = origin;
        headers['access-control-allow-credentials'] = 'true';
      }
      res.writeHead(200, headers);
      res.end(JSON.stringify({ user: 'demo-user', role: 'member' }));
      return;
    }

    if (pathname === '/login') {
      // 10 + 11. Session cookie missing HttpOnly and SameSite.
      res.writeHead(200, {
        'content-type': 'text/html',
        'set-cookie': 'demo_session=demo-session-placeholder; Path=/'
      });
      res.end('<html><body>Logged in as demo user.</body></html>');
      return;
    }

    if (pathname === '/.env') {
      // 12. Exposed .env with fake placeholder secret.
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('DEMO_API_KEY=demo-only-placeholder\n');
      return;
    }

    if (pathname === '/server-status') {
      // 13. Exposed server-status directory listing.
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(
        '<html><body><h1>Directory listing for /server-status</h1>' +
          '<a href="/server-status/backup.tar.gz">backup.tar.gz</a></body></html>'
      );
      return;
    }

    if (pathname === '/api/auth') {
      // 15. JWT alg:none accepted.
      const token = url.searchParams.get('token') || '';
      const parts = token.split('.');
      let header = null;
      if (parts.length === 3 && parts[2] === '') {
        try {
          header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
        } catch {
          header = null;
        }
      }
      if (header && String(header.alg || '').toLowerCase() === 'none') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ authenticated: true, alg: 'none', role: 'admin' }));
        return;
      }
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ authenticated: false }));
      return;
    }

    if (pathname === '/api/admin') {
      // 16. Admin endpoint without authentication (IDOR / broken access control).
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          admin: true,
          token: 'demo-admin-placeholder',
          users: ['demo-user-1', 'demo-user-2']
        })
      );
      return;
    }

    if (pathname === '/' || pathname === '/index.html') {
      // 6, 7, 8. Home page deliberately omits CSP, X-Content-Type-Options,
      // and clickjacking protection headers.
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(
        '<html><head><title>Revenant Demo Lab</title></head><body>' +
          '<h1>Revenant Demo Lab</h1>' +
          '<a href="/search?q=hello">Search</a>' +
          '<form action="/search" method="GET"><input name="q"></form>' +
          '</body></html>'
      );
      return;
    }

    res.writeHead(404, { 'content-type': 'text/html' });
    res.end('<html><body>Not found</body></html>');
  };
}

/**
 * Start the local demo lab on 127.0.0.1 (a free port unless one is passed).
 * Returns { server, host, port, url, close }.
 */
export async function startDemoLab({ port = 0, host = DEMO_HOST } = {}) {
  if (host !== DEMO_HOST) {
    throw new Error('demo lab only binds 127.0.0.1');
  }
  const server = http.createServer(createHandler());
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.off('error', reject);
      resolve();
    });
  });
  const address = server.address();
  const boundPort = typeof address === 'object' && address ? address.port : port;
  return {
    server,
    host,
    port: boundPort,
    url: `http://${host}:${boundPort}`,
    close: () =>
      new Promise((resolve) => {
        server.close(() => resolve());
        if (typeof server.closeAllConnections === 'function') {
          server.closeAllConnections();
        }
      })
  };
}

// Run as a standalone server when invoked directly: `node examples/demo-lab.mjs [port]`.
const invokedDirectly =
  process.argv[1] && /demo-lab\.mjs$/.test(process.argv[1]);
if (invokedDirectly) {
  const port = Number(process.env.PORT || process.argv[2] || 0);
  const lab = await startDemoLab({ port });
  console.log(lab.url + '/');
}
