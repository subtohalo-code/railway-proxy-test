// index.js — secure, streaming, header-preserving reverse proxy
const http = require('http');
const https = require('https');

const PORT = process.env.PORT || 8080;
const UPSTREAM_BASE = process.env.UPSTREAM_BASE || 'https://api.example.com';
const UPSTREAM_API_KEY = process.env.UPSTREAM_API_KEY || '';
const UPSTREAM_HEADER_NAME = process.env.UPSTREAM_HEADER_NAME || 'authorization';
const UPSTREAM_HEADER_PREFIX = process.env.UPSTREAM_HEADER_PREFIX || 'Bearer ';
const TIMEOUT_MS = parseInt(process.env.UPSTREAM_TIMEOUT_MS || '0', 10); // 0 = no timeout

// Never forward these hop-by-hop or host-specific headers upstream
const HOP_BY_HOP = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'te', 'trailer', 'transfer-encoding', 'upgrade', 'host', 'content-length'
]);

function buildUpstreamUrl(originalUrl) {
  const base = UPSTREAM_BASE.replace(/\/+$/, '');
  // originalUrl already contains path + query
  return base + originalUrl;
}

function copyRequestHeaders(req) {
  const headers = {};
  for (const [k, v] of Object.entries(req.headers)) {
    if (HOP_BY_HOP.has(k.toLowerCase())) continue;
    // drop any client-supplied credentials that we replace
    if (k.toLowerCase() === UPSTREAM_HEADER_NAME.toLowerCase()) continue;
    headers[k] = v;
  }
  if (UPSTREAM_API_KEY) {
    headers[UPSTREAM_HEADER_NAME] = UPSTREAM_HEADER_PREFIX + UPSTREAM_API_KEY;
  }
  headers['x-forwarded-host'] = req.headers.host || '';
  headers['x-forwarded-proto'] = 'https';
  return headers;
}

function copyResponseHeaders(upstreamHeaders) {
  const headers = {};
  for (const [k, v] of Object.entries(upstreamHeaders)) {
    if (HOP_BY_HOP.has(k.toLowerCase())) continue;
    if (k.toLowerCase() === 'content-encoding') continue; // let Node stream raw
    headers[k] = v;
  }
  return headers;
}

const server = http.createServer((req, res) => {
  // Basic CORS preflight for browser callers (harmless for server-to-server)
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'access-control-allow-origin': '*',
      'access-control-allow-methods': 'GET,POST,PUT,PATCH,DELETE,HEAD,OPTIONS',
      'access-control-allow-headers': req.headers['access-control-request-headers'] || '*'
    });
    return res.end();
  }

  // Healthcheck should NOT go upstream
  if (req.url === '/health' || req.url === '/healthz') {
    res.writeHead(200, { 'content-type': 'application/json' });
    return res.end(JSON.stringify({ ok: true, upstream: UPSTREAM_BASE }));
  }

  if (req.url === '/' && req.method === 'GET') {
    res.writeHead(200, { 'content-type': 'text/plain' });
    return res.end(
      `Proxy ready. Upstream: ${UPSTREAM_BASE}\nForward any path to proxy.\n`
    );
  }

  const isHttps = UPSTREAM_BASE.startsWith('https://');
  const targetUrl = buildUpstreamUrl(req.url);
  const u = new URL(targetUrl);

  const options = {
    protocol: isHttps ? 'https:' : 'http:',
    hostname: u.hostname,
    port: u.port || (isHttps ? 443 : 80),
    path: u.pathname + u.search,
    method: req.method,
    headers: copyRequestHeaders(req),
    agent: isHttps
      ? new https.Agent({ keepAlive: true })
      : new http.Agent({ keepAlive: true })
  };

  const upstream = isHttps ? https.request(options, (upRes) => {
    res.writeHead(upRes.statusCode, copyResponseHeaders(upRes.headers));
    // Pipe in chunks — no buffering, SSE flows immediately
    upRes.pipe(res, { end: true });
    upRes.on('error', () => res.destroy());
  }) : http.request(options, (upRes) => {
    res.writeHead(upRes.statusCode, copyResponseHeaders(upRes.headers));
    upRes.pipe(res, { end: true });
    upRes.on('error', () => res.destroy());
  });

  if (TIMEOUT_MS > 0) {
    upstream.setTimeout(TIMEOUT_MS, () => upstream.destroy(new Error('upstream timeout')));
  }

  upstream.on('error', (err) => {
    if (!res.headersSent) {
      res.writeHead(502, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'bad_gateway', detail: err.message }));
    } else {
      res.destroy();
    }
  });

  // Pipe incoming request body upstream (works for POST/PUT/PATCH)
  req.pipe(upstream);
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`Proxy listening on 0.0.0.0:${PORT} → ${UPSTREAM_BASE}`);
});

process.on('SIGTERM', () => server.close(() => process.exit(0)));
