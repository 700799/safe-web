import test from 'node:test';
import assert from 'node:assert';
import http from 'node:http';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { parseAllowlist, hostOf, isAllowed, safeHost } from '../src/allowlist.js';
import { verifyClerk, AuthError } from '../src/clerk.js';
import worker from '../src/index.js';

test('allowlist + host parsing', () => {
  assert.deepEqual(parseAllowlist('Example.com, *.foo.io  bad_, sub.ok.net'), ['example.com', 'foo.io', 'sub.ok.net']);
  assert.equal(hostOf('deluxedriving.com'), 'deluxedriving.com');
  assert.equal(hostOf('https://App.Example.com/path'), 'app.example.com');
  for (const bad of ['http://127.0.0.1/', 'http://localhost', 'http://10.0.0.1', 'http://169.254.169.254', 'ftp://x.com', 'https://user:pw@x.com', 'nodots']) {
    assert.equal(hostOf(bad), null, bad);
  }
  const al = parseAllowlist('example.com, deluxedriving.com');
  assert.ok(isAllowed('deluxedriving.com', al) && isAllowed('www.deluxedriving.com', al));
  assert.ok(!isAllowed('evil.com', al) && !isAllowed('notdeluxedriving.com', al));
  assert.equal(isAllowed('anything.com', []), false);
  // must match the scanner's publish slug exactly
  assert.equal(safeHost('127.0.0.1:8081'), '127.0.0.1_8081');
  assert.equal(safeHost('WWW.Example.com'), 'www.example.com');
});

// --- a local JWKS + signer standing in for Clerk
async function clerkStub() {
  const { publicKey, privateKey } = await generateKeyPair('RS256');
  const jwk = { ...(await exportJWK(publicKey)), kid: 'test-key', use: 'sig', alg: 'RS256' };
  const server = http.createServer((req, res) => {
    if (req.url.includes('/.well-known/jwks.json')) { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ keys: [jwk] })); }
    else { res.statusCode = 404; res.end(); }
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const issuer = `http://127.0.0.1:${server.address().port}`;
  const token = async (claims = {}, { sub = 'user_123', exp = '5m', iss = issuer } = {}) =>
    new SignJWT({ ...claims }).setProtectedHeader({ alg: 'RS256', kid: 'test-key' }).setIssuer(iss).setSubject(sub).setIssuedAt().setExpirationTime(exp).sign(privateKey);
  return { issuer, token, close: () => server.close() };
}

test('verifyClerk accepts valid tokens and rejects the rest', async () => {
  const c = await clerkStub();
  try {
    const env = { CLERK_ISSUER: c.issuer };
    const req = (tok) => new Request('https://x/api/scan', { headers: tok ? { authorization: 'Bearer ' + tok } : {} });
    const { userId } = await verifyClerk(req(await c.token()), env);
    assert.equal(userId, 'user_123');
    // cookie form
    const okCookie = await verifyClerk(new Request('https://x/api/x', { headers: { cookie: '__session=' + (await c.token()) } }), env);
    assert.equal(okCookie.userId, 'user_123');
    const badIssuer = await c.token({}, { iss: 'https://evil' });
    const expired = await c.token({}, { exp: '-1m' });
    await assert.rejects(() => verifyClerk(req(null), env), (e) => e instanceof AuthError);
    await assert.rejects(() => verifyClerk(req('not.a.jwt'), env), (e) => e instanceof AuthError);
    await assert.rejects(() => verifyClerk(req(badIssuer), env), (e) => e instanceof AuthError);
    await assert.rejects(() => verifyClerk(req(expired), env), (e) => e instanceof AuthError);
  } finally { c.close(); }
});

// --- fake R2 + stubbed GitHub dispatch for the handler
function fakeR2() {
  const m = new Map();
  return {
    store: m,
    async get(k) { return m.has(k) ? { json: async () => JSON.parse(m.get(k)), body: m.get(k) } : null; },
    async put(k, v) { m.set(k, typeof v === 'string' ? v : String(v)); },
    async list({ prefix }) { return { objects: [...m.keys()].filter((k) => k.startsWith(prefix)).map((key) => ({ key })) }; },
  };
}

test('worker gate: login + allowlist + dispatch', async () => {
  const c = await clerkStub();
  const realFetch = globalThis.fetch;
  const dispatched = [];
  globalThis.fetch = async (url, opts) => {
    if (String(url).startsWith('https://api.github.com/')) { dispatched.push({ url: String(url), body: JSON.parse(opts.body) }); return new Response(null, { status: 204 }); }
    return realFetch(url, opts);
  };
  try {
    const env = { CLERK_ISSUER: c.issuer, ALLOWLIST: 'deluxedriving.com', GITHUB_REPO: '700799/safe-web', GITHUB_TOKEN: 't', RESULTS: fakeR2() };
    const call = async (path, { method = 'GET', tok, body } = {}) =>
      worker.fetch(new Request('https://x' + path, { method, headers: { ...(tok ? { authorization: 'Bearer ' + tok } : {}), 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined }), env, {});

    // no token → 401
    assert.equal((await call('/api/scan', { method: 'POST', body: { url: 'deluxedriving.com' } })).status, 401);
    const tok = await c.token();
    // not on allowlist → 403, no dispatch
    const blocked = await call('/api/scan', { method: 'POST', tok, body: { url: 'evil.com' } });
    assert.equal(blocked.status, 403);
    assert.equal(dispatched.length, 0);
    // allowed → 200, dispatch fired with the normalised target + scanId
    const ok = await call('/api/scan', { method: 'POST', tok, body: { url: 'https://www.deluxedriving.com/x' } });
    assert.equal(ok.status, 200);
    const j = await ok.json();
    assert.match(j.scanId, /^[0-9a-f-]{36}$/i);
    assert.equal(dispatched.length, 1);
    assert.equal(dispatched[0].body.event_type, 'scan');
    assert.equal(dispatched[0].body.client_payload.url, 'https://www.deluxedriving.com/');
    assert.equal(dispatched[0].body.client_payload.active, false);
    // the queued marker is readable by its owner, and the config endpoint hides secrets
    const status = await call('/api/scan/' + j.scanId, { tok });
    assert.equal((await status.json()).status, 'queued');
    const cfg = await (await worker.fetch(new Request('https://x/config.json'), env, {})).json();
    assert.equal(cfg.mode, 'private');
    assert.ok(!('GITHUB_TOKEN' in cfg) && !('githubToken' in cfg));
  } finally { globalThis.fetch = realFetch; c.close(); }
});
