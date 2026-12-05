import test from 'node:test';
import assert from 'node:assert';
import { parseAllowlist, hostOf, isAllowed, safeHost } from '../lib/allowlist.js';
import { verifyTurnstile } from '../lib/turnstile.js';
import { authorizeScan } from '../lib/gate.js';
import { RateError } from '../lib/ratelimit.js';

test('allowlist + host parsing', () => {
  assert.deepEqual(parseAllowlist('Example.com, *.foo.io bad_ sub.ok.net'), ['example.com', 'foo.io', 'sub.ok.net']);
  assert.equal(hostOf('https://App.Example.com/x'), 'app.example.com');
  for (const bad of ['http://127.0.0.1/', 'http://localhost', 'http://10.0.0.1', 'ftp://x.com', 'https://u:p@x.com', 'nodots']) assert.equal(hostOf(bad), null, bad);
  const al = parseAllowlist('deluxedriving.com');
  assert.ok(isAllowed('deluxedriving.com', al) && isAllowed('www.deluxedriving.com', al));
  assert.ok(!isAllowed('evil.com', al) && !isAllowed('notdeluxedriving.com', al));
  assert.equal(isAllowed('x.com', []), false);
  assert.equal(safeHost('127.0.0.1:8081'), '127.0.0.1_8081');
});

test('turnstile verification', async () => {
  const okFetch = async () => ({ json: async () => ({ success: true }) });
  const noFetch = async () => ({ json: async () => ({ success: false, 'error-codes': ['invalid-input-response'] }) });
  assert.equal((await verifyTurnstile('tok', 'secret', '1.2.3.4', okFetch)).ok, true);
  assert.equal((await verifyTurnstile('tok', 'secret', null, noFetch)).ok, false);
  assert.equal((await verifyTurnstile('', 'secret', null, okFetch)).ok, false); // missing token
  assert.equal((await verifyTurnstile('tok', '', null, okFetch)).ok, false);    // not configured
});

test('authorizeScan enforces login, captcha, allowlist and rate limit in order', async () => {
  const env = { TURNSTILE_SECRET_KEY: 's', ALLOWLIST: 'deluxedriving.com' };
  const pass = async () => ({ ok: true });
  const noop = async () => {};
  // no login
  assert.equal((await authorizeScan({ url: 'deluxedriving.com', turnstileToken: 't', env, userId: null }, { verifyTurnstile: pass, rateLimit: noop })).status, 401);
  // captcha fails
  assert.equal((await authorizeScan({ url: 'deluxedriving.com', turnstileToken: 'bad', env, userId: 'u1' }, { verifyTurnstile: async () => ({ ok: false, reason: 'captcha-failed' }), rateLimit: noop })).status, 403);
  // bad url
  assert.equal((await authorizeScan({ url: 'http://127.0.0.1/', turnstileToken: 't', env, userId: 'u1' }, { verifyTurnstile: pass, rateLimit: noop })).status, 400);
  // not allowlisted
  const off = await authorizeScan({ url: 'evil.com', turnstileToken: 't', env, userId: 'u1' }, { verifyTurnstile: pass, rateLimit: noop });
  assert.equal(off.status, 403);
  assert.match(off.error, /allowlist/);
  // rate limited
  const rl = await authorizeScan({ url: 'deluxedriving.com', turnstileToken: 't', env, userId: 'u1' }, { verifyTurnstile: pass, rateLimit: async () => { throw new RateError(10, 3600); } });
  assert.equal(rl.status, 429);
  // success (normalises host)
  const ok = await authorizeScan({ url: 'https://WWW.deluxedriving.com/x', turnstileToken: 't', env, userId: 'u1' }, { verifyTurnstile: pass, rateLimit: noop });
  assert.deepEqual([ok.ok, ok.host], [true, 'www.deluxedriving.com']);
});
