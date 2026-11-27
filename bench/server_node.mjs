// Fair tuned Node.js HTTP/1.1 baseline (node:http + native OpenSSL SHA-256 /proof)
import http from 'node:http';
import crypto from 'node:crypto';

const port = Number(process.argv[2] || 18703);
const PLAIN_BODY = Buffer.from('Hello, World!');
const JSON_BODY = Buffer.from('{"message":"Hello, World!"}');
const HEALTH_BODY = Buffer.from('ok\n');
const NOT_FOUND = Buffer.from('{"error":"not found"}\n');
let seq = 0n;

const server = http.createServer((req, res) => {
  const url = req.url || '/';
  if (url === '/json') {
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Content-Length': JSON_BODY.length,
    });
    res.end(JSON_BODY);
    return;
  }
  if (url === '/plaintext') {
    res.writeHead(200, {
      'Content-Type': 'text/plain',
      'Content-Length': PLAIN_BODY.length,
    });
    res.end(PLAIN_BODY);
    return;
  }
  if (url === '/proof' || url.startsWith('/proof?')) {
    seq += 1n;
    const rawLine = `${req.method} ${url} HTTP/${req.httpVersion}|${seq}`;
    const digest = crypto.createHash('sha256').update(rawLine).digest('hex');
    const body = Buffer.from(`{"engine":"node-http","sha256":"${digest}","seq":${seq}}\n`);
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Content-Length': body.length,
    });
    res.end(body);
    return;
  }
  if (url === '/health') {
    res.writeHead(200, {
      'Content-Type': 'text/plain',
      'Content-Length': HEALTH_BODY.length,
    });
    res.end(HEALTH_BODY);
    return;
  }
  res.writeHead(404, {
    'Content-Type': 'application/json',
    'Content-Length': NOT_FOUND.length,
  });
  res.end(NOT_FOUND);
});

server.keepAliveTimeout = 15000;
server.headersTimeout = 2000;
server.maxRequestsPerSocket = 0;
server.on('connection', (sock) => sock.setNoDelay(true));

server.listen(port, '127.0.0.1', 4096, () => {
  process.stderr.write(`node-http: listening 127.0.0.1:${port}\n`);
});
