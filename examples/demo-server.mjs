// Local intentionally-vulnerable demo server for Revenant evidence/tests.
// Binds 127.0.0.1 only. Do not deploy publicly.
import http from 'node:http';

const port = Number(process.env.PORT || process.argv[2] || 8765);
const host = '127.0.0.1';

const server = http.createServer((req, res) => {
  const url = new URL(req.url || '/', `http://${host}:${port}`);

  if (url.pathname === '/') {
    res.writeHead(200, {
      'content-type': 'text/html',
      'set-cookie': 'demo_session=demo-only; Path=/'
    });
    res.end(
      '<html><head><title>Revenant Demo</title></head><body>' +
        '<a href="/search?q=hello">Search</a>' +
        '<form action="/search" method="GET"><input name="q"></form>' +
        '</body></html>'
    );
    return;
  }

  if (url.pathname === '/search') {
    const q = url.searchParams.get('q') || '';
    if (q.includes("'") || q.includes('"')) {
      res.writeHead(500, { 'content-type': 'text/html' });
      res.end('<html><body>You have an error in your SQL syntax near ' + q + '</body></html>');
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end('<html><body>Results for ' + q + '</body></html>');
    return;
  }

  if (url.pathname === '/.env') {
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('DEMO_API_KEY=demo-only-placeholder\n');
    return;
  }

  res.writeHead(404, { 'content-type': 'text/html' });
  res.end('Not found');
});

server.listen(port, host, () => {
  console.log(`http://${host}:${port}/`);
});
