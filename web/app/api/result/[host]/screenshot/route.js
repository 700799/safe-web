import { NextResponse } from 'next/server';
import { auth } from '@clerk/nextjs/server';
import { getCloudflareContext } from '@opennextjs/cloudflare';
import { siteKey } from '@/lib/results';

// GET /api/result/:host/screenshot → the page screenshot (signed-in only).
export async function GET(req, { params }) {
  const { userId } = await auth();
  if (!userId) return new NextResponse('Unauthorized', { status: 401 });
  const { env } = getCloudflareContext();
  const { host } = await params;
  const obj = env.RESULTS && (await env.RESULTS.get(siteKey(host, 'screenshot.jpg')));
  if (!obj) return new NextResponse('Not found', { status: 404 });
  return new NextResponse(obj.body, { headers: { 'content-type': 'image/jpeg', 'cache-control': 'private, max-age=60' } });
}
