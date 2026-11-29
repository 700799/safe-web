'use strict';
// Call-outs: every host the page contacted, classified, with supply-chain and exfiltration signals.
const { fetchJson, finding, registrableDomain, clip, offline } = require('../util');
const { classify, hostHeuristics } = require('../data/domains');

const C = 'callouts';

let urlhaus = null;
async function loadUrlhaus() {
  if (offline()) return null;
  if (!urlhaus) {
    urlhaus = (async () => {
      try {
        const res = await fetch(process.env.SAFEWEB_URLHAUS_URL || 'https://urlhaus.abuse.ch/downloads/hostfile/', { signal: AbortSignal.timeout(12000) });
        if (!res.ok) return null;
        const set = new Set();
        for (const line of (await res.text()).split('\n')) {
          const m = line.match(/^(?:127\.0\.0\.1|0\.0\.0\.0)\s+(\S+)/);
          if (m) set.add(m[1].toLowerCase());
        }
        return set.size ? set : null;
      } catch { return null; }
    })();
  }
  return urlhaus;
}

// Aggregates raw request records by host. Shared with the ads and runtime checks.
function summariseHosts(ctx) {
  if (ctx.hostSummary) return ctx.hostSummary;
  const hosts = new Map();
  const reqs = (ctx.browser && ctx.browser.requests) || [];
  for (const r of reqs) {
    let u;
    try { u = new URL(r.url); } catch { continue; }
    if (!/^(https?|wss?):$/.test(u.protocol)) continue;
    const host = u.hostname.toLowerCase();
    let h = hosts.get(host);
    if (!h) {
      const cls = classify(host);
      h = {
        host, site: registrableDomain(host), firstParty: ctx.isFirstParty(host), category: cls.category, label: cls.label,
        requests: 0, types: {}, firstSeen: r.t, lastSeen: r.t, posts: 0, postBytes: 0, bytes: 0, failed: 0, insecure: false,
        ips: [], flags: [], sample: clip(r.url, 160), pages: [],
      };
      if (!h.firstParty && cls.category === 'unknown') h.flags = hostHeuristics(host);
      if (u.port && !['80', '443'].includes(u.port)) h.flags.push(`non-standard port ${u.port}`);
      hosts.set(host, h);
    }
    h.requests++;
    h.types[r.type] = (h.types[r.type] || 0) + 1;
    h.lastSeen = r.t;
    if (r.method !== 'GET' && r.method !== 'HEAD' && r.method !== 'OPTIONS') { h.posts++; h.postBytes += r.post || 0; }
    h.bytes += r.bytes || 0;
    if (r.failed) h.failed++;
    if (u.protocol === 'http:' || u.protocol === 'ws:') h.insecure = true;
    if (r.ip && !h.ips.includes(r.ip) && h.ips.length < 4) h.ips.push(r.ip);
    if (!h.pages.includes(r.page)) h.pages.push(r.page);
  }
  for (const e of (ctx.browser && ctx.browser.events) || []) {
    if (e.kind !== 'websocket' && e.kind !== 'beacon') continue;
    try {
      const host = new URL(e.detail, ctx.target.href).hostname.toLowerCase();
      const h = hosts.get(host);
      if (h) h[e.kind === 'websocket' ? 'websocket' : 'beacon'] = true;
      else if (e.kind === 'websocket') {
        const cls = classify(host);
        hosts.set(host, { host, site: registrableDomain(host), firstParty: ctx.isFirstParty(host), category: cls.category, label: cls.label, requests: 1, types: { websocket: 1 }, firstSeen: e.t, lastSeen: e.t, posts: 0, postBytes: 0, bytes: 0, failed: 0, insecure: /^ws:/.test(e.detail), ips: [], flags: [], sample: clip(e.detail, 160), pages: [e.page], websocket: true });
      }
    } catch { /* bad url */ }
  }
  ctx.hostSummary = [...hosts.values()];
  return ctx.hostSummary;
}

async function checkCallouts(ctx) {
  const findings = [];
  if (!ctx.browser || !ctx.browser.available) {
    findings.push(finding(C, 'info', 'Call-outs were not observed (headless browser unavailable)', { detail: (ctx.browser && ctx.browser.reason) || '' }));
    return { findings, data: { hosts: [] } };
  }
  const hosts = summariseHosts(ctx);
  const third = hosts.filter((h) => !h.firstParty);
  const bad = await loadUrlhaus();
  const data = { hosts: hosts.slice().sort((a, b) => a.firstParty - b.firstParty || b.requests - a.requests), thirdPartyHosts: third.length, totalRequests: hosts.reduce((n, h) => n + h.requests, 0), threatFeed: !!bad };

  for (const h of third) {
    if (bad && (bad.has(h.host) || bad.has(h.site))) {
      h.malicious = true;
      findings.push(finding(C, 'critical', `Page contacts a known malware host: ${h.host}`, {
        detail: 'This host is on the abuse.ch URLhaus list of active malware distribution sites.', evidence: h.sample,
        fix: 'Remove the reference immediately and investigate how it got into the site (compromised plugin, ad tag or injected script).',
      }));
    }
    if (h.category === 'compromised') {
      findings.push(finding(C, 'high', `Loads code from a compromised supply-chain domain: ${h.host}`, {
        detail: 'This domain was taken over and used to serve malicious JavaScript to sites that embedded it (e.g. the 2024 polyfill.io incident).',
        evidence: h.sample, fix: 'Remove the reference and self-host the library or use a trusted CDN with Subresource Integrity.',
      }));
    }
  }

  const insecure = third.filter((h) => h.insecure);
  if (insecure.length && ctx.target.protocol === 'https:') {
    findings.push(finding(C, 'medium', `${insecure.length} third-party host${insecure.length === 1 ? '' : 's'} contacted without encryption`, {
      evidence: insecure.slice(0, 6).map((h) => h.host).join(', '), fix: 'Load every sub-resource over HTTPS and add upgrade-insecure-requests to the CSP.',
    }));
  }

  const odd = third.filter((h) => h.flags.length && !h.malicious);
  for (const h of odd.slice(0, 6)) {
    const scripted = h.types.script || h.types.xhr || h.types.fetch || h.websocket;
    findings.push(finding(C, scripted ? 'medium' : 'low', `Suspicious-looking host contacted: ${h.host}`, {
      detail: `Flags: ${h.flags.join('; ')}.`, evidence: h.sample, confidence: 'low',
      fix: 'Review unrecognised third-party hosts and remove any that are not intentional.',
    }));
  }

  const exfil = third.filter((h) => h.category === 'unknown' && (h.postBytes > 512 || h.websocket));
  for (const h of exfil.slice(0, 5)) {
    findings.push(finding(C, 'low', `Data sent to unclassified third party: ${h.host}`, {
      detail: `${h.posts} POST request${h.posts === 1 ? '' : 's'} (${h.postBytes} bytes)${h.websocket ? ', WebSocket opened' : ''}.`, evidence: h.sample, confidence: 'medium',
      fix: 'Review unrecognised third-party hosts and remove any that are not intentional.',
    }));
  }

  // Subresource Integrity on third-party scripts
  const noSri = new Set();
  for (const p of ctx.browser.pages) {
    for (const s of (p.dom && p.dom.scripts) || []) {
      if (!s.src || s.integrity) continue;
      try { const h = new URL(s.src).hostname; if (!ctx.isFirstParty(h)) noSri.add(h); } catch { /* bad url */ }
    }
  }
  data.scriptHostsWithoutSri = [...noSri];
  const execHosts = third.filter((h) => h.types.script);
  if (noSri.size) {
    findings.push(finding(C, 'low', `Third-party scripts from ${noSri.size} host${noSri.size === 1 ? '' : 's'} load without Subresource Integrity`, {
      detail: 'If any of these hosts is compromised, its code runs with full access to this page.',
      evidence: [...noSri].slice(0, 8).join(', '), noisy: true,
      fix: 'Add integrity= hashes to static third-party scripts, or self-host them.',
    }));
  }

  const unknown = third.filter((h) => h.category === 'unknown' && !h.flags.length);
  if (third.length === 0) findings.push(finding(C, 'pass', 'No third-party hosts contacted'));
  else {
    findings.push(finding(C, 'info', `${third.length} third-party host${third.length === 1 ? '' : 's'} contacted (${execHosts.length} run script)`, {
      evidence: third.slice().sort((a, b) => b.requests - a.requests).slice(0, 10).map((h) => h.host).join(', '),
    }));
    if (unknown.length > 8) {
      findings.push(finding(C, 'low', `${unknown.length} unclassified third-party hosts`, {
        evidence: unknown.slice(0, 10).map((h) => h.host).join(', '), confidence: 'low',
        fix: 'Review unrecognised third-party hosts and remove any that are not intentional.',
      }));
    }
    if (!findings.some((f) => ['critical', 'high', 'medium'].includes(f.severity))) findings.push(finding(C, 'pass', 'No known-malicious or compromised hosts contacted'));
  }
  if (!bad && !offline()) findings.push(finding(C, 'info', 'Live malware-host feed (URLhaus) was unreachable', { detail: 'Host reputation used the built-in list only.' }));

  return { findings, data };
}

module.exports = { checkCallouts, summariseHosts };
