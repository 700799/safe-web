// Per-user, fixed-window rate limiting backed by Workers KV.
// KV is eventually consistent, so this is best-effort (a burst across colos can slip a few
// over the limit). That is fine for abuse control; for a hard guarantee switch the store to a
// Durable Object. No KV bound ⇒ limiting is skipped (local dev).

export class RateError extends Error {
  constructor(limit, windowSec) {
    super(`Rate limit reached: ${limit} scans per ${Math.round(windowSec / 60)} min. Try again shortly.`);
    this.status = 429;
    this.retryAfter = windowSec;
  }
}

export async function rateLimit(env, userId, limit = Number(env.RATE_LIMIT) || 10, windowSec = Number(env.RATE_WINDOW) || 3600) {
  if (!env.RL || !userId) return;
  const win = Math.floor(Date.now() / 1000 / windowSec);
  const key = `rl:${userId}:${win}`;
  const current = parseInt((await env.RL.get(key)) || '0', 10);
  if (current >= limit) throw new RateError(limit, windowSec);
  await env.RL.put(key, String(current + 1), { expirationTtl: windowSec + 10 });
}
