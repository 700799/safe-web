// Target authorisation. Logging in proves *who* is asking; the allowlist proves they are
// allowed to scan *this* target. Both gates must pass. Entries are registrable domains
// (e.g. "example.com"); a host is allowed if it equals an entry or is a subdomain of one.
// There is deliberately no "*" / allow-all — that would defeat the point.

export function parseAllowlist(raw) {
  return String(raw || '')
    .split(/[\s,]+/)
    .map((s) => s.trim().toLowerCase().replace(/^\*?\.?/, '').replace(/\.$/, ''))
    .filter((s) => /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(s));
}

export function hostOf(input) {
  let s = String(input || '').trim();
  if (!s) return null;
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = 'https://' + s;
  let u;
  try { u = new URL(s); } catch { return null; }
  if (!/^https?:$/.test(u.protocol)) return null;
  if (u.username || u.password) return null;
  const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  // Never allow private / loopback / internal targets, regardless of the allowlist.
  if (host === 'localhost' || /\.(localhost|local|internal|lan|home\.arpa)$/.test(host)) return null;
  if (/^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.|::1$|fc|fd|fe80)/i.test(host)) return null;
  if (!host.includes('.')) return null;
  return host;
}

export function isAllowed(host, allowlist) {
  if (!host || !allowlist || !allowlist.length) return false;
  return allowlist.some((d) => host === d || host.endsWith('.' + d));
}

// Normalise a host to a safe object-storage key segment. Must match the scanner's
// publish.js slug() exactly, so the Worker reads the same path the workflow wrote.
export function safeHost(host) {
  return String(host).toLowerCase().replace(/:/g, '_').replace(/[^a-z0-9._-]/g, '-').replace(/^\.+/, '').slice(0, 120) || 'unknown';
}
