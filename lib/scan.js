'use strict';
// Orchestrates one scan and returns the full report object.
const { request, registrableDomain, isPrivateHostname, allowPrivate, bareHost } = require('./util');
const { runBrowser } = require('./browser');
const { checkTransport } = require('./checks/transport');
const { checkDns } = require('./checks/dns');
const { checkHeaders } = require('./checks/headers');
const { checkFingerprint } = require('./checks/fingerprint');
const { checkVulns } = require('./checks/vulns');
const { checkCallouts, summariseHosts } = require('./checks/callouts');
const { checkAds } = require('./checks/ads');
const { checkRuntime } = require('./checks/runtime');
const { checkExposure } = require('./checks/exposure');
const { checkIdentity } = require('./checks/identity');
const { checkSpeed } = require('./checks/speed');
const { buildGraph } = require('./graph');
const { triage } = require('./ai');
const Score = require('../site/score.js');

const VERSION = require('../package.json').version;

function normaliseInput(input) {
  let s = String(input || '').trim();
  if (!s) throw new Error('No URL given');
  const explicit = /^[a-z][a-z0-9+.-]*:\/\//i.test(s);
  if (!explicit) s = 'https://' + s;
  let u;
  try { u = new URL(s); } catch { throw new Error(`Not a valid URL: ${input}`); }
  if (!/^https?:$/.test(u.protocol)) throw new Error('Only http:// and https:// URLs can be scanned');
  if (u.username || u.password) throw new Error('URLs with embedded credentials are not accepted');
  if (!allowPrivate() && isPrivateHostname(bareHost(u.hostname))) throw new Error('Private, loopback and internal addresses cannot be scanned');
  return { url: u, explicit };
}

async function safely(name, fn, log) {
  try { return await fn(); } catch (e) {
    log(`${name} check failed: ${e.message}`);
    return { findings: [], data: { error: e.message } };
  }
}

/**
 * @param {string} input URL or bare hostname
 * @param {object} opts { spider: pages to crawl (1 = single page), observeSeconds, active, ai, previous(host) , onProgress }
 */
async function scan(input, opts = {}) {
  const o = {
    spider: Math.max(1, Math.min(50, +opts.spider || 1)),
    observeSeconds: Math.max(3, Math.min(180, +opts.observeSeconds || 15)),
    active: !!opts.active,
    ai: opts.ai !== false,
  };
  const log = opts.onProgress || (() => {});
  const startedAt = new Date();
  const { url, explicit } = normaliseInput(input);

  log(`Fetching ${url.href}`);
  let main;
  try {
    main = await request(url.href, { timeout: 15000 });
  } catch (e) {
    if (explicit || e.code === 'EPRIVATE') throw new Error(`Could not reach ${url.host}: ${e.message}`);
    url.protocol = 'http:';
    try { main = await request(url.href, { timeout: 15000 }); } catch (e2) { throw new Error(`Could not reach ${url.host}: ${e2.message}`); }
  }
  const target = new URL(main.url);
  const site = registrableDomain(target.hostname);
  const ctx = {
    target, main, opts: o,
    isFirstParty: (h) => registrableDomain(String(h || '')) === site,
    previous: typeof opts.previous === 'function' ? opts.previous(target.host) : null,
  };

  log('Inspecting TLS, DNS and loading the site in a headless browser');
  const [transport, dns, browser] = await Promise.all([
    safely('Transport', () => checkTransport(ctx), log),
    safely('DNS', () => checkDns(ctx), log),
    opts.browser === false
      ? { available: false, reason: 'Browser analysis disabled' }
      : runBrowser({ startUrl: target.href, maxPages: o.spider, observeMs: o.observeSeconds * 1000, onProgress: log })
        .catch((e) => ({ available: false, reason: e.message })),
  ]);
  ctx.browser = browser;
  if (!browser.available) log(`Browser analysis unavailable: ${browser.reason}`);

  log(o.active ? 'Running exposure checks and active probes' : 'Running exposure checks');
  const exposure = await safely('Exposure', () => checkExposure(ctx), log);
  const headers = await safely('Headers', () => checkHeaders(ctx), log);
  log('Building software inventory');
  const sbom = await safely('Inventory', () => checkFingerprint(ctx), log);
  ctx.components = (sbom.data && sbom.data.components) || [];
  log(`Matching ${ctx.components.filter((c) => c.version).length} versioned components against CVE databases`);
  const cves = await safely('CVE', () => checkVulns(ctx), log);
  const [callouts, ads, runtime, identity] = await Promise.all([
    safely('Call-outs', () => checkCallouts(ctx), log),
    safely('Ads', () => checkAds(ctx), log),
    safely('Runtime', () => checkRuntime(ctx), log),
    safely('Identity', () => checkIdentity(ctx), log),
  ]);
  const speed = await checkSpeed(ctx).catch((e) => ({ data: { available: false, error: e.message } }));

  const parts = { transport, dns, headers, sbom, cves, callouts, ads, runtime, exposure };
  const findings = [];
  const categories = {};
  for (const [id, r] of Object.entries(parts)) {
    categories[id] = { data: r.data || {} };
    for (const f of r.findings || []) findings.push(f);
  }
  // Identity findings carry their own category (exposure / headers); its data rides along on exposure.
  for (const f of identity.findings || []) findings.push(f);
  categories.exposure.data.identity = identity.data;
  findings.forEach((f, i) => { f.id = `f${i + 1}`; });

  const graph = buildGraph(ctx, categories, browser.pages || []);

  let ai = { status: 'off' };
  if (o.ai) {
    log('Asking the triage model to review findings');
    ai = await triage({ host: target.host, findings }).catch((e) => ({ status: 'unavailable', reason: e.message }));
    if (ai.status !== 'ok') log(`Triage model: ${ai.status}${ai.reason ? ' — ' + ai.reason : ''}`);
  }

  const all = Score.compute(findings, false);
  const reduced = Score.compute(findings, true);
  const finishedAt = new Date();
  const hosts = browser.available ? summariseHosts(ctx).filter((h) => !h.firstParty).map((h) => h.host) : [];

  return {
    schema: 1,
    scannerVersion: VERSION,
    input: String(input),
    url: target.href,
    host: target.host,
    startedAt: startedAt.toISOString(),
    finishedAt: finishedAt.toISOString(),
    durationMs: finishedAt - startedAt,
    options: o,
    redirects: main.redirects,
    pages: (browser.pages || []).map((p) => ({ url: p.url, finalUrl: p.finalUrl, status: p.status, title: p.dom && p.dom.title, error: p.error })),
    score: { all: all.score, reduced: reduced.score, band: all.band, bandReduced: reduced.band, counts: all.counts, countsReduced: reduced.counts },
    speed: speed.data,
    ai,
    findings,
    categories,
    graph,
    thirdPartyHosts: hosts,
    browser: { available: !!browser.available, reason: browser.reason || null, partial: !!browser.partial },
    _screenshot: browser.screenshot || null, // written as a separate file by the publisher, stripped from JSON
  };
}

module.exports = { scan, normaliseInput, VERSION };
