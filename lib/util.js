'use strict';
// Shared helpers: SSRF-guarded HTTP client, version maths, domain helpers.
const net = require('node:net');
const dns = require('node:dns');
const http = require('node:http');
const https = require('node:https');
const zlib = require('node:zlib');

const UA =
  'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 SafeWebInspector/1.0';

const allowPrivate = () => process.env.SAFEWEB_ALLOW_PRIVATE === '1';
const offline = () => process.env.SAFEWEB_OFFLINE === '1';

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return (
      a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && (b === 168 || b === 0)) ||
      (a === 198 && (b === 18 || b === 19))
    );
  }
  if (net.isIPv6(ip)) {
    const s = ip.toLowerCase();
    if (s === '::' || s === '::1') return true;
    let m = s.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (m) return isPrivateIp(m[1]);
    m = s.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (m) {
      const hi = parseInt(m[1], 16), lo = parseInt(m[2], 16);
      return isPrivateIp(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
    }
    return /^f[cd]/.test(s) || /^fe[89ab]/.test(s);
  }
  return false;
}

function bareHost(h) {
  return String(h || '').replace(/^\[|\]$/g, '').toLowerCase();
}

function isPrivateHostname(h) {
  const host = bareHost(h);
  if (net.isIP(host)) return isPrivateIp(host);
  return host === 'localhost' || /\.(localhost|local|internal|lan|home\.arpa)$/.test(host);
}

// dns.lookup replacement that refuses private addresses (also defeats DNS rebinding,
// because the address that was checked is the address that gets connected to).
function guardedLookup(hostname, options, cb) {
  if (typeof options === 'function') { cb = options; options = {}; }
  dns.lookup(hostname, { ...options, all: true }, (err, addrs) => {
    if (err) return cb(err);
    if (!allowPrivate() && addrs.some((a) => isPrivateIp(a.address))) {
      return cb(Object.assign(new Error(`Blocked private address for ${hostname}`), { code: 'EPRIVATE' }));
    }
    if (options.all) return cb(null, addrs);
    cb(null, addrs[0].address, addrs[0].family);
  });
}

/**
 * Minimal HTTP(S) GET/HEAD/OPTIONS client for scan targets.
 * - never sends a body, never follows redirects into private address space
 * - tolerates broken TLS (the TLS check reports on it separately)
 */
function request(url, opts = {}) {
  const { method = 'GET', headers = {}, timeout = 10000, maxBytes = 600000, maxRedirects = 5 } = opts;
  const redirects = [];
  const started = Date.now();

  const hop = (u, left) =>
    new Promise((resolve, reject) => {
      let parsed;
      try { parsed = new URL(u); } catch { return reject(new Error('Invalid URL')); }
      if (!/^https?:$/.test(parsed.protocol)) return reject(new Error('Unsupported protocol'));
      const host = bareHost(parsed.hostname);
      if (!allowPrivate() && isPrivateHostname(host)) {
        return reject(Object.assign(new Error(`Blocked private address: ${host}`), { code: 'EPRIVATE' }));
      }
      const mod = parsed.protocol === 'https:' ? https : http;
      let done = false;
      const finish = (fn, v) => { if (!done) { done = true; clearTimeout(hard); fn(v); } };
      const req = mod.request(
        parsed,
        {
          method,
          headers: {
            'user-agent': UA,
            accept: 'text/html,application/xhtml+xml,*/*;q=0.8',
            'accept-encoding': 'gzip, deflate, br',
            ...headers,
          },
          lookup: guardedLookup,
          rejectUnauthorized: false,
        },
        (res) => {
          const status = res.statusCode;
          const loc = res.headers.location;
          if (status >= 300 && status < 400 && loc && left > 0) {
            let next;
            try { next = new URL(loc, u).href; } catch { next = null; }
            if (next) {
              redirects.push({ url: u, status, location: next });
              res.resume();
              return finish(resolve, hop(next, left - 1));
            }
          }
          const enc = String(res.headers['content-encoding'] || '').toLowerCase();
          let stream = res;
          try {
            if (enc.includes('gzip')) stream = res.pipe(zlib.createGunzip());
            else if (enc.includes('br')) stream = res.pipe(zlib.createBrotliDecompress());
            else if (enc.includes('deflate')) stream = res.pipe(zlib.createInflate());
          } catch { stream = res; }
          const chunks = [];
          let size = 0;
          let truncated = false;
          const end = () => {
            const buf = Buffer.concat(chunks);
            finish(resolve, {
              url: u,
              status,
              headers: res.headers,
              setCookie: res.headers['set-cookie'] || [],
              body: buf.toString('utf8'),
              buf,
              truncated,
              redirects,
              remoteAddress: res.socket && res.socket.remoteAddress,
              httpVersion: res.httpVersion,
              ms: Date.now() - started,
            });
          };
          stream.on('data', (c) => {
            size += c.length;
            if (size > maxBytes) { truncated = true; chunks.push(c.subarray(0, Math.max(0, c.length - (size - maxBytes)))); req.destroy(); end(); }
            else chunks.push(c);
          });
          stream.on('end', end);
          stream.on('error', end);
          res.on('error', end);
        },
      );
      const hard = setTimeout(() => { req.destroy(); finish(reject, new Error('Request timed out')); }, timeout);
      req.on('error', (e) => finish(reject, e));
      req.end();
    });

  return hop(url, maxRedirects);
}

// JSON fetch for third-party intelligence APIs (OSV, NVD, endoflife.date...). Returns null on any failure.
async function fetchJson(url, { method = 'GET', body, headers = {}, timeout = 15000 } = {}) {
  if (offline()) return null;
  try {
    const res = await fetch(url, {
      method,
      headers: { accept: 'application/json', 'user-agent': 'safe-web-inspector', ...(body ? { 'content-type': 'application/json' } : {}), ...headers },
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(timeout),
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

function parseVer(v) {
  const m = String(v == null ? '' : v).match(/\d+(?:\.\d+)*/);
  return m ? m[0].split('.').map(Number) : null;
}

function cmpVer(a, b) {
  const x = parseVer(a), y = parseVer(b);
  if (!x || !y) return 0;
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] || 0) - (y[i] || 0);
    if (d) return d > 0 ? 1 : -1;
  }
  return 0;
}

// range: { gte, gt, lt, lte }
function inRange(v, r) {
  if (!parseVer(v)) return false;
  if (r.gte != null && cmpVer(v, r.gte) < 0) return false;
  if (r.gt != null && cmpVer(v, r.gt) <= 0) return false;
  if (r.lt != null && cmpVer(v, r.lt) >= 0) return false;
  if (r.lte != null && cmpVer(v, r.lte) > 0) return false;
  return true;
}

const SECOND_LEVEL = new Set(['co', 'com', 'org', 'net', 'gov', 'ac', 'edu', 'or', 'ne', 'go', 'mil', 'nom', 'gob']);
const HOSTING_SUFFIXES = [
  'github.io', 'githubusercontent.com', 'herokuapp.com', 'vercel.app', 'netlify.app', 'pages.dev', 'workers.dev',
  'web.app', 'firebaseapp.com', 'blogspot.com', 'cloudfront.net', 'amazonaws.com', 'azurewebsites.net',
  'appspot.com', 'wordpress.com', 'gitlab.io', 'onrender.com', 'fly.dev', 'glitch.me', 'repl.co', 'surge.sh',
];

// Heuristic eTLD+1 (no public-suffix list dependency).
function registrableDomain(hostname) {
  const host = bareHost(hostname).replace(/\.$/, '');
  if (net.isIP(host)) return host;
  const p = host.split('.');
  if (p.length <= 2) return host;
  for (const s of HOSTING_SUFFIXES) {
    if (host.endsWith('.' + s)) return p.slice(-(s.split('.').length + 1)).join('.');
  }
  const tld = p[p.length - 1], sld = p[p.length - 2];
  return p.slice(tld.length === 2 && SECOND_LEVEL.has(sld) ? -3 : -2).join('.');
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function pool(items, limit, fn) {
  const out = new Array(items.length);
  let i = 0;
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (i < items.length) {
        const idx = i++;
        try { out[idx] = await fn(items[idx], idx); } catch (e) { out[idx] = { error: e.message }; }
      }
    }),
  );
  return out;
}

let seq = 0;
/** Build a finding. severity: critical|high|medium|low|info|pass, confidence: high|medium|low */
function finding(category, severity, title, extra = {}) {
  return {
    id: `${category}-${++seq}`,
    category,
    severity,
    confidence: extra.confidence || 'high',
    title,
    detail: extra.detail || '',
    evidence: extra.evidence ? String(extra.evidence).slice(0, 600) : '',
    fix: extra.fix || '',
    noisy: extra.noisy,
    refs: extra.refs || [],
  };
}

const clip = (s, n = 200) => { s = String(s == null ? '' : s); return s.length > n ? s.slice(0, n - 1) + '…' : s; };

module.exports = {
  UA, allowPrivate, offline, isPrivateIp, isPrivateHostname, bareHost, guardedLookup, request, fetchJson,
  parseVer, cmpVer, inRange, registrableDomain, sleep, pool, finding, clip,
};
