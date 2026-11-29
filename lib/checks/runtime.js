'use strict';
// Runtime & processes: what the page did over the observation window, which browser
// processes it spawned, and behaviour that suggests malicious or abusive code.
const { finding, clip } = require('../util');
const { summariseHosts } = require('./callouts');

const C = 'runtime';
const MINER = /coinhive|cryptonight|crypto-?loot|deepminer|webminepool|coinimp|stratum\+tcp|minero\.cc|CoinHive\.Anonymous/i;

function obfuscation(text) {
  const hits = [];
  if (/eval\(\s*(atob|unescape|decodeURIComponent)\s*\(|Function\(\s*atob\s*\(|document\.write\(\s*unescape\s*\(/.test(text)) hits.push({ what: 'decodes and executes hidden code (eval/atob/unescape)', sev: 'medium' });
  if ((text.match(/\b_0x[a-f0-9]{4,6}\b/g) || []).length > 25) hits.push({ what: 'obfuscator-style identifiers (_0x…)', sev: 'low' });
  if (/String\.fromCharCode\((\s*\d{2,3}\s*,){40,}/.test(text)) hits.push({ what: 'long character-code payload', sev: 'medium' });
  if (/eval\(function\(p,a,c,k,e,[dr]\)/.test(text)) hits.push({ what: 'packed script (p,a,c,k,e,d)', sev: 'low' });
  return hits;
}

async function checkRuntime(ctx) {
  const findings = [];
  const b = ctx.browser;
  if (!b || !b.available) {
    findings.push(finding(C, 'info', 'Runtime behaviour was not observed (headless browser unavailable)', { detail: (b && b.reason) || '' }));
    return { findings, data: {} };
  }
  const hosts = summariseHosts(ctx);
  const ev = b.events;
  const first = b.pages[0] || {};
  const windowS = Math.round((first.windowMs || b.observeMs) / 1000);

  // --- activity timeline (page 0), one bucket per second
  const start = first.t || 0;
  const span = Math.max(1, Math.ceil(((first.endedAt || start + b.observeMs) - start) / 1000));
  const timeline = Array.from({ length: span }, () => ({ first: 0, third: 0 }));
  for (const r of b.requests) {
    if (r.page !== 0) continue;
    const i = Math.min(span - 1, Math.max(0, Math.floor((r.t - start) / 1000)));
    let fp = true;
    try { fp = ctx.isFirstParty(new URL(r.url).hostname); } catch { /* keep */ }
    timeline[i][fp ? 'first' : 'third']++;
  }
  const settle = (first.loadedAt || start) + 5000;
  const late = hosts.filter((h) => !h.firstParty && h.pages.includes(0) && h.firstSeen > settle);
  // repeated beacons to the same endpoint
  const rep = new Map();
  for (const r of b.requests) {
    if (r.page !== 0 || r.nav) continue;
    const k = r.url.split('?')[0];
    if (!rep.has(k)) rep.set(k, []);
    rep.get(k).push(r.t);
  }
  const beacons = [...rep.entries()].filter(([, ts]) => ts.length >= 4 && ts[ts.length - 1] - ts[0] > 4000).map(([url, ts]) => ({ url: clip(url, 120), count: ts.length }));

  // --- processes
  const spawned = (b.processes || []).filter((p) => !p.baseline);
  const foreign = spawned.filter((p) => p.foreign);
  const targets = (b.targets || []).filter((t) => !t.baseline && t.type !== 'browser');
  const tcount = {};
  for (const t of targets) tcount[t.type] = (tcount[t.type] || 0) + 1;
  const data = {
    windowSeconds: windowS, pagesVisited: b.pages.length, timeline, lateHosts: late.map((h) => ({ host: h.host, at: Math.round((h.firstSeen - start) / 100) / 10, label: h.label })),
    beacons: beacons.slice(0, 10),
    processes: (b.processes || []).map((p) => ({ pid: p.pid, type: p.type, sub: p.sub || null, exe: p.exe, baseline: p.baseline, firstSeen: Math.round(p.firstSeen / 100) / 10, cpu: Math.round((p.cpu || 0) * 100) / 100, foreign: p.foreign, during: p.during })),
    targets: tcount, events: {},
    screenshot: !!b.screenshot, partial: !!b.partial,
  };
  for (const e of ev) data.events[e.kind] = (data.events[e.kind] || 0) + 1;

  if (foreign.length) {
    findings.push(finding(C, 'critical', `Page caused a non-browser program to start: ${foreign.map((p) => p.exe).join(', ')}`, {
      detail: 'A process outside the browser sandbox appeared under the browser while this page was open. This should never happen on a normal website.',
      evidence: foreign.map((p) => `pid ${p.pid} ${p.exe} at +${Math.round(p.firstSeen / 1000)}s`).join(' | '),
      fix: 'Treat the site as hostile; do not open it outside an isolated environment.',
    }));
  }
  const renderers = spawned.filter((p) => p.type === 'renderer').length;
  findings.push(finding(C, 'info', `${spawned.length} browser process${spawned.length === 1 ? '' : 'es'} spawned while the site was open (${renderers} renderer)`, {
    detail: `Targets created: ${Object.entries(tcount).map(([k, v]) => `${v} ${k}`).join(', ') || 'none'}. All sandboxed Chromium processes${foreign.length ? ' except those flagged above' : ''}.`,
  }));

  // --- downloads / dialogs / navigation
  const dl = ev.filter((e) => e.kind === 'download');
  if (dl.length) {
    const autoDl = dl.filter((e) => !e.gesture);
    findings.push(finding(C, autoDl.length ? 'high' : 'medium', `Page triggered ${dl.length} file download${dl.length === 1 ? '' : 's'}${autoDl.length ? ' automatically' : ''}`, {
      detail: 'Drive-by downloads are a primary malware delivery technique. The download was cancelled.', evidence: clip(dl[0].detail, 200),
      fix: 'Remove automatic downloads; only start downloads from an explicit user click.',
    }));
  }
  const dialogs = ev.filter((e) => e.kind === 'dialog');
  if (dialogs.length) {
    findings.push(finding(C, dialogs.length > 2 ? 'medium' : 'low', `Page raised ${dialogs.length} blocking dialog${dialogs.length === 1 ? '' : 's'}`, {
      detail: 'Repeated alert/confirm dialogs are used by tech-support scams to trap visitors.', evidence: clip(dialogs[0].detail, 160), confidence: 'medium',
    }));
  }
  if (ev.some((e) => e.kind === 'private-network')) {
    const t = [...new Set(ev.filter((e) => e.kind === 'private-network').map((e) => e.detail))];
    findings.push(finding(C, 'high', 'Page tried to reach the local network', {
      detail: 'A public website attempted to connect to private or loopback addresses — used for router attacks and local port scanning. The requests were blocked.',
      evidence: t.slice(0, 5).join(', '), fix: 'Remove code that probes localhost or private IP ranges.',
    }));
  }
  if (ev.filter((e) => e.kind === 'history-push').length > 15) {
    findings.push(finding(C, 'low', 'Heavy history manipulation (possible back-button hijack)', { confidence: 'low' }));
  }
  if (ev.some((e) => e.kind === 'protocol-handler')) {
    findings.push(finding(C, 'medium', 'Page tries to register itself as a protocol handler', { evidence: clip(ev.find((e) => e.kind === 'protocol-handler').detail, 100), confidence: 'medium' }));
  }
  if (first.dom && first.dom.refresh && /url=/i.test(first.dom.refresh)) {
    findings.push(finding(C, 'low', 'Meta refresh redirect', { evidence: clip(first.dom.refresh, 120), confidence: 'medium' }));
  }

  // --- miners and obfuscated code
  const minerHosts = hosts.filter((h) => h.category === 'miners');
  const minerScript = (b.scripts || []).find((s) => MINER.test(s.text.slice(0, 60000)) || MINER.test(s.url));
  const wasm = ev.filter((e) => e.kind === 'wasm').length;
  const workers = ev.filter((e) => e.kind === 'worker').length;
  const hotRenderer = spawned.filter((p) => p.type === 'renderer' && p.cpu > windowS * 0.6);
  if (minerHosts.length || minerScript) {
    findings.push(finding(C, 'high', 'Cryptocurrency miner detected', {
      detail: 'The page loads code that uses visitors’ CPUs to mine cryptocurrency.',
      evidence: minerHosts.length ? minerHosts.map((h) => h.host).join(', ') : clip(minerScript.url, 140),
      fix: 'Remove the mining script and investigate how it was added — it usually indicates a compromise.',
    }));
  } else if (wasm && workers >= 2 && hotRenderer.length) {
    findings.push(finding(C, 'medium', 'Sustained heavy CPU use with WebAssembly workers (possible miner)', {
      evidence: `${workers} workers, ${wasm} WebAssembly modules, renderer CPU ${hotRenderer[0].cpu.toFixed(1)}s over ${windowS}s`, confidence: 'low',
    }));
  }
  const obf = [];
  const scan = (text, where, firstParty) => {
    for (const h of obfuscation(text)) obf.push({ ...h, where, firstParty });
  };
  for (const p of b.pages) for (const s of (p.dom && p.dom.inline) || []) scan(s, `inline script on ${clip(p.url, 80)}`, true);
  for (const s of b.scripts || []) {
    let fp = false;
    try { fp = ctx.isFirstParty(new URL(s.url).hostname); } catch { /* keep */ }
    const cat = (hosts.find((h) => s.url.includes(h.host)) || {}).category;
    if (fp || cat === 'unknown') scan(s.text, clip(s.url, 120), fp);
  }
  const strong = obf.filter((o) => o.sev === 'medium');
  if (strong.length) {
    findings.push(finding(C, 'medium', `Script ${strong[0].what}`, {
      detail: 'Legitimate sites rarely hide code this way; it is typical of injected malware, skimmers and malicious ad tags.',
      evidence: [...new Set(strong.map((o) => o.where))].slice(0, 3).join(' | '), confidence: 'medium',
      fix: 'Review the flagged script; if you did not put it there, treat the site as compromised.',
    }));
  } else if (obf.length) {
    findings.push(finding(C, 'low', `Obfuscated JavaScript (${obf[0].what})`, { evidence: [...new Set(obf.map((o) => o.where))].slice(0, 3).join(' | '), confidence: 'low' }));
  }

  // --- hidden frames
  const hidden = [];
  for (const p of b.pages) for (const f of (p.dom && p.dom.iframes) || []) {
    if (!f.hidden || !f.src || !/^https?:/.test(f.src)) continue;
    try {
      const h = new URL(f.src).hostname;
      if (ctx.isFirstParty(h)) continue;
      const cat = (hosts.find((x) => x.host === h) || {}).category || 'unknown';
      hidden.push({ host: h, cat });
    } catch { /* bad url */ }
  }
  const hiddenUnknown = hidden.filter((h) => h.cat === 'unknown' || h.cat === 'riskyAds' || h.cat === 'miners');
  if (hiddenUnknown.length) {
    findings.push(finding(C, 'medium', `Invisible iframe${hiddenUnknown.length === 1 ? '' : 's'} to unrecognised site${hiddenUnknown.length === 1 ? '' : 's'}`, {
      detail: 'Hidden frames are used for click fraud, cookie stuffing and exploit delivery.',
      evidence: [...new Set(hiddenUnknown.map((h) => h.host))].slice(0, 5).join(', '), confidence: 'medium',
      fix: 'Remove hidden third-party iframes that you did not add intentionally.',
    }));
  } else if (hidden.length) {
    findings.push(finding(C, 'info', `${hidden.length} hidden third-party iframe${hidden.length === 1 ? '' : 's'} (known services)`, { evidence: [...new Set(hidden.map((h) => h.host))].slice(0, 5).join(', ') }));
  }

  // --- activity over time
  if (late.length) {
    const lateBad = late.filter((h) => h.category === 'unknown' || h.category === 'riskyAds');
    findings.push(finding(C, lateBad.length ? 'low' : 'info', `${late.length} new third-party host${late.length === 1 ? '' : 's'} contacted after the page settled`, {
      detail: `Hosts first contacted more than 5 s after load, during a ${windowS}s watch window. Delayed loading can be lazy ads — or code avoiding quick scanners.`,
      evidence: late.slice(0, 8).map((h) => `${h.host} (+${Math.round((h.firstSeen - start) / 1000)}s)`).join(', '), confidence: 'low',
    }));
  }
  if (beacons.length) {
    findings.push(finding(C, 'info', `${beacons.length} endpoint${beacons.length === 1 ? '' : 's'} polled repeatedly`, { evidence: beacons.slice(0, 4).map((x) => `${x.url} ×${x.count}`).join(' | ') }));
  }
  if (ev.some((e) => e.kind === 'service-worker')) {
    findings.push(finding(C, 'info', 'Registers a service worker', { detail: 'Service workers keep running after the tab closes and can intercept future requests.', evidence: clip(ev.find((e) => e.kind === 'service-worker').detail, 120) }));
  }
  if (ev.some((e) => e.kind === 'webrtc')) {
    findings.push(finding(C, 'info', 'Uses WebRTC', { detail: 'Can reveal a visitor’s local/VPN IP address.' }));
  }
  if (b.partial) findings.push(finding(C, 'info', 'Observation ended early (time budget reached)'));

  // --- drift since the previous scan
  const prev = ctx.previous;
  if (prev && Array.isArray(prev.thirdPartyHosts)) {
    const now = hosts.filter((h) => !h.firstParty).map((h) => h.host);
    const added = now.filter((h) => !prev.thirdPartyHosts.includes(h));
    data.drift = { since: prev.finishedAt, newHosts: added, removedHosts: prev.thirdPartyHosts.filter((h) => !now.includes(h)) };
    if (added.length) {
      findings.push(finding(C, 'low', `${added.length} third-party host${added.length === 1 ? '' : 's'} not seen in the previous scan`, {
        detail: `Compared with the scan of ${String(prev.finishedAt).slice(0, 10)}. New call-outs between scans are how supply-chain compromises first show up.`,
        evidence: added.slice(0, 10).join(', '), confidence: 'medium',
      }));
    }
  }

  if (!findings.some((f) => ['critical', 'high', 'medium'].includes(f.severity))) {
    findings.push(finding(C, 'pass', `No malicious behaviour observed over ${windowS}s`));
  }
  return { findings, data };
}

module.exports = { checkRuntime, obfuscation };
