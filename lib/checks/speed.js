'use strict';
// Speed test: lab measurement from the scanner's network (one unthrottled run).
// Reported separately from the safety barometer — speed is not a security property.

// [good, poor] thresholds — Core Web Vitals where they exist.
const T = { ttfb: [800, 1800], fcp: [1800, 3000], lcp: [2500, 4000], tbt: [200, 600], cls: [0.1, 0.25], weight: [1600000, 4000000], requests: [60, 150] };
const WEIGHTS = { lcp: 30, tbt: 25, fcp: 15, cls: 15, ttfb: 15 };

function rate(metric, v) {
  if (v == null) return null;
  const [g, p] = T[metric];
  return v <= g ? 'good' : v <= p ? 'ok' : 'poor';
}
// 100 at half the "good" threshold, 90 at good, 50 at poor, towards 0 beyond.
function points(metric, v) {
  const [g, p] = T[metric];
  if (v <= g) return 90 + 10 * Math.max(0, Math.min(1, (g - v) / (g / 2)));
  if (v <= p) return 50 + 40 * ((p - v) / (p - g));
  return Math.max(0, 50 - 50 * ((v - p) / p));
}

async function checkSpeed(ctx) {
  const b = ctx.browser;
  const page = b && b.available && b.pages[0];
  const t = page && page.dom && page.dom.timing;
  const data = { available: !!t, metrics: {}, opportunities: [], note: 'Single lab run from the scanner’s datacentre network, no throttling. Real visitors on mobile will see slower numbers.' };
  if (!t) {
    data.metrics.ttfb = { value: ctx.main.ms, rating: rate('ttfb', ctx.main.ms), unit: 'ms', label: 'Server response' };
    data.score = null;
    data.note = 'Headless browser unavailable — only server response time was measured.';
    return { data };
  }
  const reqs = b.requests.filter((r) => r.page === 0 && r.t <= (page.loadedAt || 0) + 6000);
  const bytes = reqs.reduce((n, r) => n + (r.bytes || 0), 0);
  const m = (key, label, value, unit) => { data.metrics[key] = { label, value: value == null ? null : Math.round(value * 1000) / 1000, unit, rating: T[key] ? rate(key, value) : null }; };
  m('ttfb', 'Server response (TTFB)', t.ttfb, 'ms');
  m('fcp', 'First contentful paint', t.fcp, 'ms');
  m('lcp', 'Largest contentful paint', t.lcp || t.fcp, 'ms');
  m('tbt', 'Total blocking time', t.tbt, 'ms');
  m('cls', 'Layout shift (CLS)', t.cls, '');
  m('load', 'Page load', t.load || null, 'ms');
  m('weight', 'Page weight', bytes, 'bytes');
  m('requests', 'Requests', reqs.length, '');
  data.breakdown = { dns: Math.round(t.dns), connect: Math.round(t.connect), tls: Math.round(t.tls), ttfb: Math.round(t.ttfb), download: Math.round(t.download) };
  data.protocol = t.protocol || null;
  data.domNodes = page.dom.domNodes;

  let total = 0, weight = 0;
  for (const [k, w] of Object.entries(WEIGHTS)) {
    const v = data.metrics[k].value;
    if (v == null) continue;
    total += points(k, v) * w;
    weight += w;
  }
  data.score = weight ? Math.round(total / weight) : null;
  data.grade = data.score == null ? null : data.score >= 90 ? 'Fast' : data.score >= 50 ? 'Moderate' : 'Slow';

  const opp = (title, detail) => data.opportunities.push({ title, detail });
  const textTypes = /javascript|css|html|json|svg|xml|text\//;
  const uncompressed = reqs.filter((r) => r.status === 200 && textTypes.test(r.ctype || '') && !r.enc && (r.bytes || 0) > 3000);
  if (uncompressed.length) opp(`Compress ${uncompressed.length} text resource${uncompressed.length === 1 ? '' : 's'}`, 'Enable Brotli or gzip for HTML, CSS, JavaScript and JSON.');
  const statics = reqs.filter((r) => r.status === 200 && ['script', 'stylesheet', 'image', 'font'].includes(r.type));
  const uncached = statics.filter((r) => !/max-age=[1-9]|immutable/.test(r.cache || ''));
  if (statics.length && uncached.length / statics.length > 0.3) opp(`Cache static assets (${uncached.length} of ${statics.length} have no lifetime)`, 'Send Cache-Control: max-age with a long lifetime for fingerprinted assets.');
  if (t.protocol && /^http\/1/.test(t.protocol) && reqs.length > 20) opp('Enable HTTP/2 or HTTP/3', `The page was delivered over ${t.protocol}; multiplexing speeds up pages with many requests.`);
  if (t.ttfb > T.ttfb[0]) opp('Reduce server response time', `The first byte took ${Math.round(t.ttfb)} ms. Add caching or a CDN in front of the origin.`);
  if (t.tbt > T.tbt[0]) opp('Cut main-thread JavaScript work', `${Math.round(t.tbt)} ms of blocking time across ${t.longTasks} long tasks. Defer or split heavy scripts.`);
  if (bytes > T.weight[0]) opp('Shrink page weight', `${(bytes / 1048576).toFixed(1)} MB transferred. Optimise images and remove unused code.`);
  const bigImgs = reqs.filter((r) => r.type === 'image' && (r.bytes || 0) > 400000);
  if (bigImgs.length) opp(`Resize ${bigImgs.length} large image${bigImgs.length === 1 ? '' : 's'}`, 'Serve responsive, modern formats (AVIF/WebP).');
  if (t.cls > T.cls[0]) opp('Stabilise layout', 'Reserve space for images, ads and embeds to stop content jumping.');
  const third = reqs.filter((r) => { try { return !ctx.isFirstParty(new URL(r.url).hostname); } catch { return false; } });
  if (third.length > 40) opp(`Trim third-party requests (${third.length})`, 'Every external tag adds latency and risk.');
  if (page.dom.domNodes > 3000) opp('Reduce DOM size', `${page.dom.domNodes} elements slow down style and layout.`);
  return { data };
}

module.exports = { checkSpeed };
