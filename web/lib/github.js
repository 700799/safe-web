// Trigger the scan on GitHub Actions via repository_dispatch. The Worker never scans; it only
// authorises and hands off. The PAT lives in a Worker secret and never reaches the browser.
export async function triggerScan(env, { url, scanId, userId }, fetchImpl = fetch) {
  if (!env.GITHUB_TOKEN || !env.GITHUB_REPO) throw new Error('scanning backend not configured');
  const res = await fetchImpl(`https://api.github.com/repos/${env.GITHUB_REPO}/dispatches`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${env.GITHUB_TOKEN}`,
      accept: 'application/vnd.github+json',
      'content-type': 'application/json',
      'user-agent': 'safe-web-web',
      'x-github-api-version': '2022-11-28',
    },
    body: JSON.stringify({ event_type: 'scan', client_payload: { url, scanId, requestedBy: userId, active: false } }),
  });
  if (!res.ok) throw new Error(`GitHub dispatch failed: ${res.status}`);
}
