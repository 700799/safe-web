import { NextResponse } from 'next/server';
import { auth } from '@clerk/nextjs/server';
import { getCloudflareContext } from '@opennextjs/cloudflare';
import { readJson, scanKey } from '@/lib/results';

// GET /api/scan/:id → status marker (queued / done / error)
export async function GET(req, { params }) {
  const { userId } = await auth();
  if (!userId) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  const { env } = getCloudflareContext();
  const { id } = await params;
  if (!/^[0-9a-f-]{36}$/i.test(id)) return NextResponse.json({ error: 'Bad scan id.' }, { status: 400 });
  const marker = await readJson(env, scanKey(id));
  if (!marker) return NextResponse.json({ error: 'Unknown scan id.' }, { status: 404 });
  if (marker.requestedBy && marker.requestedBy !== userId) return NextResponse.json({ error: 'Not your scan.' }, { status: 403 });
  return NextResponse.json(marker);
}
