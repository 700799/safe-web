import { NextResponse } from 'next/server';
import { auth } from '@clerk/nextjs/server';
import { getCloudflareContext } from '@opennextjs/cloudflare';
import { authorizeScan } from '@/lib/gate';
import { putQueued } from '@/lib/results';
import { triggerScan } from '@/lib/github';

// POST /api/scan  { url, turnstileToken }
// Gate order: Clerk login → Turnstile CAPTCHA → valid URL → allowlist → rate limit → dispatch.
export async function POST(req) {
  const { userId } = await auth();
  const { env } = getCloudflareContext();
  let body = {};
  try { body = await req.json(); } catch { /* empty body */ }
  const remoteIp = req.headers.get('cf-connecting-ip') || undefined;

  const decision = await authorizeScan({ url: body.url, turnstileToken: body.turnstileToken, remoteIp, env, userId });
  if (!decision.ok) {
    return NextResponse.json({ error: decision.error }, { status: decision.status, headers: decision.retryAfter ? { 'retry-after': String(decision.retryAfter) } : {} });
  }

  const scanId = crypto.randomUUID();
  await putQueued(env, { scanId, host: decision.host, userId });
  try {
    await triggerScan(env, { url: `https://${decision.host}/`, scanId, userId });
  } catch {
    return NextResponse.json({ error: 'Could not start the scan. Try again shortly.' }, { status: 502 });
  }
  return NextResponse.json({ scanId, host: decision.host, status: 'queued' });
}
