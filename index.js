// index.js — Polygate header-contract relay, plain Node, streaming, Bun cipher list.
const http = require('http');
const https = require('https');
const crypto = require('crypto');

const PORT = process.env.PORT || 8080;
const RELAY_TOKEN = process.env.POLYGATE_RELAY_TOKEN || '';
const ALLOWED_HOSTS = (process.env.POLYGATE_ALLOWED_HOSTS || '*').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);

const BUN_CIPHERS = 'TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA';

const INSTANCE = Math.random().toString(36).slice(2, 8);
const RUNTIME = 'node-bun-ciphers ' + process.versions.node;

const HOP = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'host', 'content-length']);
const IDENTITY = /^(forwarded|x-forwarded-.*|x-real-ip|true-client-ip|client-ip|cf-.*|cdn-loop|x-vercel-.*|x-nf-.*|x-amzn-.*|x-middleware-subrequest|x-invocation-id|logs-url|via|x-envoy-.*|fly-.*|x-country|x-azure-.*|x-relay-.*|host|connection|content-length)$/i;

const sameKey = (a, b) => crypto.timingSafeEqual(
  crypto.createHash('sha256').update(String(a ?? '')).digest(),
  crypto.createHash('sha256').update(b).digest()
);
const hostAllowed = (h) => !(/^[\d.]+$/.test(h) || h.includes(':') || h === 'localhost' || /\.(localhost|local|internal|lan)$/.test(h))
  && ALLOWED_HOSTS.some((a) => a === '*' || a === h || (a.startsWith('*.') && h.endsWith(a.slice(1))));

const json = (res, status, body) => {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(body));
};

// Egress IP via Cloudflare trace — same trick as the Vercel relay.
let egressCache = null;
function egressIp() {
  if (egressCache) return egressCache;
  egressCache = new Promise((resolve) => {
    const r = https.get('https://opencode.ai/cdn-cgi/trace', { timeout: 5000 }, (resp) => {
      let t = ''; resp.on('data', (c) => (t += c));
      resp.on('end', () => {
        const ip = (t.match(/^ip=(.+)$/m) || [])[1] || '';
        if (!ip) egressCache = null;
        resolve(ip);
      });
    });
    r.on('error', () => { egressCache = null; resolve(''); });
    r.on('timeout', () => { r.destroy(); egressCache = null; resolve(''); });
  });
  return egressCache;
}

// Track in-flight requests for the recycle control.
let inflight = 0, recycling = false, backstopTimer;
function leave() { clearTimeout(backstopTimer); process.exit(0); }
function leaveIfIdle() { if (recycling && inflight === 0) setTimeout(leave, 150); }
function finish() { inflight = Math.max(0, inflight - 1); leaveIfIdle(); }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const server = http.createServer(async (req, res) => {
  // Healthcheck for Railway — does not go upstream.
  if (req.url === '/health' || req.url === '/healthz') {
    res.writeHead(200, { 'content-type': 'application/json' });
    return res.end(JSON.stringify({ ok: true, instance: INSTANCE, runtime: RUNTIME }));
  }
  if (req.url === '/' && req.method === 'GET') {
    res.writeHead(200, { 'content-type': 'text/plain' });
    return res.end('Polygate relay ready.\n');
  }

  // Relay token check (if configured).
  if (RELAY_TOKEN && !sameKey(req.headers['x-relay-key'], RELAY_TOKEN)) {
    return json(res, 401, { error: 'Unauthorized relay request' });
  }

  // Control commands.
  const control = req.headers['x-relay-control'];
  if (control === 'ping' || control === 'hold' || control === 'recycle') {
    if (control === 'hold') {
      const ms = Math.min(Math.max(Number(req.headers['x-relay-hold']) || 3000, 0), 10000);
      await sleep(ms);
    }
    const body = { instance: INSTANCE, egress: await egressIp(), runtime: RUNTIME, control };
    if (control === 'recycle') {
      if (!recycling) { recycling = true; backstopTimer = setTimeout(leave, 15000); }
      leaveIfIdle();
    }
    return json(res, 200, body);
  }

  // Avoid list: report used-up egress immediately without calling upstream.
  const avoid = (req.headers['x-relay-avoid'] || '').split(',').map((x) => x.trim()).filter(Boolean);
  if (avoid.length && avoid.includes(await egressIp())) {
    const ip = await egressIp();
    res.writeHead(409, {
      'content-type': 'application/json', 'x-relay-rotate': '1',
      'x-relay-instance': INSTANCE, 'x-relay-egress': ip, 'x-relay-runtime': RUNTIME
    });
    return res.end(JSON.stringify({ error: 'The address of this instance is used up', egress: ip }));
  }

  // Target from Polygate's headers.
  const targetHeader = req.headers['x-relay-target'];
  const path = req.headers['x-relay-path'] || '/';
  if (!targetHeader) return json(res, 400, { error: 'Missing x-relay-target header' });

  let url;
  try { url = new URL(String(targetHeader).replace(/\/$/, '') + path); }
  catch { return json(res, 400, { error: 'Bad target' }); }
  if (url.protocol !== 'https:' || !hostAllowed(url.hostname.toLowerCase())) {
    return json(res, 403, { error: 'Target host not allowed' });
  }

  // Forward only non-identity headers upstream (drop x-relay-*, platform headers etc.)
  const outHeaders = {};
  for (const [k, v] of Object.entries(req.headers)) {
    if (IDENTITY.test(k)) continue;
    if (HOP.has(k.toLowerCase())) continue;
    outHeaders[k] = v;
  }
  outHeaders.host = url.host;

  inflight++;
  let handedOver = false;
  const finishOnce = () => { if (!handedOver) { handedOver = true; finish(); } };

  const upstream = https.request({
    hostname: url.hostname, port: url.port || 443,
    path: url.pathname + url.search, method: req.method,
    headers: outHeaders, ciphers: BUN_CIPHERS, agent: false
  }, (up) => {
    // Copy upstream headers, stripping hop-by-hop and length (we stream).
    const rh = {};
    for (const [k, v] of Object.entries(up.headers)) {
      if (HOP.has(k.toLowerCase())) continue;
      rh[k] = v;
    }
    rh['x-relay-runtime'] = RUNTIME;
    rh['x-relay-instance'] = INSTANCE;
    egressIp().then((ip) => {
      rh['x-relay-egress'] = ip;
      if (!res.headersSent) res.writeHead(up.statusCode, rh);
      up.on('data', (chunk) => res.write(chunk));
      up.on('end', () => { res.end(); finish(); });
      up.on('error', () => { res.destroy(); finish(); });
    });
  });

  upstream.on('error', (err) => {
    finishOnce();
    if (!res.headersSent) json(res, 502, { error: String(err && err.message || err) });
    else res.destroy();
  });

  // Stream the incoming request body upstream (SSE/posts work).
  req.on('data', (c) => upstream.write(c));
  req.on('end', () => upstream.end());
  req.on('error', () => { upstream.destroy(); finishOnce(); });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`Polygate relay listening on 0.0.0.0:${PORT} (instance ${INSTANCE})`);
});

process.on('SIGTERM', () => server.close(() => process.exit(0)));
