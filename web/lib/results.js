// Private results live in R2 (written by the GitHub Actions scan job). Keys mirror the scanner's
// publish paths so this app can read exactly what the workflow wrote.
import { safeHost } from './allowlist.js';

export const scanKey = (id) => `results/scans/${id}.json`;
export const siteKey = (host, file) => `results/sites/${safeHost(host)}/${file}`;

export async function readJson(env, key) {
  const obj = env.RESULTS && (await env.RESULTS.get(key));
  return obj ? obj.json() : null;
}

export async function putQueued(env, { scanId, host, userId }) {
  if (!env.RESULTS) return;
  await env.RESULTS.put(scanKey(scanId), JSON.stringify({ scanId, host, requestedBy: userId, status: 'queued', queuedAt: new Date().toISOString() }), { httpMetadata: { contentType: 'application/json' } });
}

export async function listUserScans(env, userId, limit = 50) {
  if (!env.RESULTS) return [];
  const listed = await env.RESULTS.list({ prefix: 'results/scans/', limit: 400 });
  const markers = await Promise.all(listed.objects.map((o) => readJson(env, o.key).catch(() => null)));
  return markers.filter((x) => x && x.requestedBy === userId).sort((a, b) => String(b.queuedAt).localeCompare(String(a.queuedAt))).slice(0, limit);
}
