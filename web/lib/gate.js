// The scan authorisation decision, kept pure and dependency-injected so it is unit-testable
// without Clerk or Cloudflare bindings. Order: login → CAPTCHA → valid URL → allowlist → rate limit.
import { hostOf, isAllowed, parseAllowlist } from './allowlist.js';
import { verifyTurnstile } from './turnstile.js';
import { rateLimit } from './ratelimit.js';

export async function authorizeScan({ url, turnstileToken, remoteIp, env, userId }, deps = {}) {
  const verify = deps.verifyTurnstile || verifyTurnstile;
  const limit = deps.rateLimit || rateLimit;

  if (!userId) return { status: 401, error: 'Sign in to scan.' };

  const cap = await verify(turnstileToken, env.TURNSTILE_SECRET_KEY, remoteIp);
  if (!cap.ok) return { status: 403, error: 'CAPTCHA check failed — please solve it again.', reason: cap.reason };

  const host = hostOf(url);
  if (!host) return { status: 400, error: 'Enter a valid http(s) URL.' };
  if (!isAllowed(host, parseAllowlist(env.ALLOWLIST))) {
    return { status: 403, error: `${host} is not on the allowlist. Only approved domains can be scanned.` };
  }

  try {
    await limit(env, userId);
  } catch (e) {
    return { status: e.status || 429, error: e.message, retryAfter: e.retryAfter };
  }

  return { ok: true, host };
}
