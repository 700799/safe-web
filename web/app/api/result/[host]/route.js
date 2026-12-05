import { NextResponse } from 'next/server';
import { auth } from '@clerk/nextjs/server';
import { getCloudflareContext } from '@opennextjs/cloudflare';
import { readJson, siteKey } from '@/lib/results';

// GET /api/result/:host → the full private report (signed-in only).
export async function GET(req, { params }) {
  const { userId } = await auth();
  if (!userId) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  const { env } = getCloudflareContext();
  const { host } = await params;
  const report = await readJson(env, siteKey(host, 'latest.json'));
  if (!report) return NextResponse.json({ error: 'No report for this host yet.' }, { status: 404 });
  return NextResponse.json(report);
}
