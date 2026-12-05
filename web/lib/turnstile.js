// Cloudflare Turnstile server-side verification. A fresh token is required on every scan request
// and is single-use (siteverify consumes it), so each scan needs a new CAPTCHA solve.
const SITEVERIFY = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';

export async function verifyTurnstile(token, secret, remoteIp, fetchImpl = fetch) {
  if (!secret) return { ok: false, reason: 'captcha-not-configured' };
  if (!token || typeof token !== 'string') return { ok: false, reason: 'captcha-missing' };
  const form = new URLSearchParams();
  form.set('secret', secret);
  form.set('response', token);
  if (remoteIp) form.set('remoteip', remoteIp);
  let data;
  try {
    const res = await fetchImpl(SITEVERIFY, { method: 'POST', body: form, headers: { 'content-type': 'application/x-www-form-urlencoded' } });
    data = await res.json();
  } catch {
    return { ok: false, reason: 'captcha-unreachable' };
  }
  return data && data.success ? { ok: true } : { ok: false, reason: 'captcha-failed', codes: (data && data['error-codes']) || [] };
}
