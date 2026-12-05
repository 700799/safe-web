import { NextResponse } from 'next/server';
import { auth } from '@clerk/nextjs/server';
import { getCloudflareContext } from '@opennextjs/cloudflare';
import { listUserScans } from '@/lib/results';

// GET /api/list → this user's recent scans.
export async function GET() {
  const { userId } = await auth();
  if (!userId) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  const { env } = getCloudflareContext();
  return NextResponse.json({ scans: await listUserScans(env, userId) });
}
