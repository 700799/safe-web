// safe-web auth gate (Cloudflare Worker).
//
//   Browser ──(Clerk session JWT)──▶ Worker ──(repository_dispatch)──▶ GitHub Actions
//                                      │                                     │ scans, uploads
//                                      ▼                                     ▼ to R2
//                              verify login, allowlist,                 private results
//                              rate-limit, serve results                   (R2 bucket)
//
// Everything is same-origin: the Worker serves the UI *and* the API, so the Clerk token never
// leaves the origin and no GitHub/R2 secret is ever exposed to the browser.
import { verifyClerk, AuthError } from './clerk.js';
import { rateLimit, RateError } from './ratelimit.js';
import { parseAllowlist, isAllowed, hostOf, safeHost } from './allowlist.js';

const json = (obj, status = 200, extra = {}) =>
  new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...extra } });

// Config the frontend needs. The Clerk *publishable* key is public by design; the secret
// key and GitHub/R2 tokens live only in Worker secrets and never reach here.
function publicConfig(env) {
  return {
    mode: 'private',
    workerApi: '/api',
    clerkPublishableKey: env.CLERK_PUBLISHABLE_KEY || '',
    allowlist: parseAllowlist(env.ALLOWLIST),
    rateLimit: { limit: Number(env.RATE_LIMIT) || 10, windowSec: Number(env.RATE_WINDOW) || 3600 },
  };
}

async function triggerScan(env, { url, scanId, userId }) {
  if (!env.GITHUB_TOKEN || !env.GITHUB_REPO) throw new AuthError('Scanning backend is not configured.', 500);
  const res = await fetch(`https://api.github.com/repos/${env.GITHUB_REPO}/dispatches`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${env.GITHUB_TOKEN}`,
      accept: 'application/vnd.github+json',
      'content-type': 'application/json',
      'user-agent': 'safe-web-worker',
      'x-github-api-version': '2022-11-28',
    },
    body: JSON.stringify({ event_type: 'scan', client_payload: { url, scanId, requestedBy: userId, active: false } }),
  });
  if (!res.ok) throw new Error(`GitHub dispatch failed: ${res.status}`);
}

// --- results in R2
const scanKey = (id) => `results/scans/${id}.json`;
const siteKey = (host, file) => `results/sites/${safeHost(host)}/${file}`;

async function r2json(env, key) {
  const obj = env.RESULTS && (await env.RESULTS.get(key));
  return obj ? obj.json() : null;
}

async function handleApi(request, env, url) {
  const path = url.pathname.replace(/^\/api/, '') || '/';
  const { userId } = await verifyClerk(request, env); // throws AuthError on any failure

  // POST /api/scan  { url }
  if (path === '/scan' && request.method === 'POST') {
    const body = await request.json().catch(() => ({}));
    const host = hostOf(body.url);
    if (!host) return json({ error: 'Enter a valid http(s) URL.' }, 400);
    if (!isAllowed(host, parseAllowlist(env.ALLOWLIST))) {
      return json({ error: `${host} is not on the allowlist. Only approved domains can be scanned.` }, 403);
    }
    await rateLimit(env, userId); // throws RateError
    const scanId = crypto.randomUUID();
    const target = `https://${host}/`;
    if (env.RESULTS) {
      await env.RESULTS.put(scanKey(scanId), JSON.stringify({ scanId, host, target, requestedBy: userId, status: 'queued', queuedAt: new Date().toISOString() }), { httpMetadata: { contentType: 'application/json' } });
    }
    await triggerScan(env, { url: target, scanId, userId });
    return json({ scanId, host, status: 'queued' });
  }

  // GET /api/scan/:id  → status (and host result key when ready)
  let m = path.match(/^\/scan\/([0-9a-f-]{36})$/i);
  if (m && request.method === 'GET') {
    const marker = await r2json(env, scanKey(m[1]));
    if (!marker) return json({ error: 'Unknown scan id.' }, 404);
    if (marker.requestedBy && marker.requestedBy !== userId) return json({ error: 'Not your scan.' }, 403);
    return json(marker);
  }

  // GET /api/result/:host  → the full private report
  m = path.match(/^\/result\/([a-z0-9._:-]+)$/i);
  if (m && request.method === 'GET') {
    const report = await r2json(env, siteKey(m[1], 'latest.json'));
    if (!report) return json({ error: 'No report for this host yet.' }, 404);
    return json(report);
  }

  // GET /api/result/:host/screenshot.jpg
  m = path.match(/^\/result\/([a-z0-9._:-]+)\/screenshot\.jpg$/i);
  if (m && request.method === 'GET') {
    const obj = env.RESULTS && (await env.RESULTS.get(siteKey(m[1], 'screenshot.jpg')));
    if (!obj) return new Response('Not found', { status: 404 });
    return new Response(obj.body, { headers: { 'content-type': 'image/jpeg', 'cache-control': 'private, max-age=60' } });
  }

  // GET /api/list  → this user's recent scans
  if (path === '/list' && request.method === 'GET') {
    if (!env.RESULTS) return json({ scans: [] });
    const listed = await env.RESULTS.list({ prefix: 'results/scans/', limit: 200 });
    const markers = await Promise.all(listed.objects.map((o) => r2json(env, o.key).catch(() => null)));
    const mine = markers.filter((x) => x && x.requestedBy === userId).sort((a, b) => String(b.queuedAt).localeCompare(String(a.queuedAt))).slice(0, 50);
    return json({ scans: mine });
  }

  return json({ error: 'Not found' }, 404);
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    try {
      if (url.pathname === '/config.json') return json(publicConfig(env));
      if (url.pathname.startsWith('/api')) return await handleApi(request, env, url);
      // Everything else: the static UI (Workers Static Assets binding).
      if (env.ASSETS) return env.ASSETS.fetch(request);
      return new Response('Not found', { status: 404 });
    } catch (e) {
      const status = e.status || (e instanceof RateError ? 429 : e instanceof AuthError ? 401 : 500);
      const headers = e.retryAfter ? { 'retry-after': String(e.retryAfter) } : {};
      if (status >= 500) console.error('worker error', e && e.stack);
      return json({ error: status >= 500 ? 'Server error.' : e.message }, status, headers);
    }
  },
};
