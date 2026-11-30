'use strict';
// Dynamic analysis: load the site in headless Chromium and watch what it does for a while.
// Records every network call-out, risky API use, popups/downloads/dialogs, the browser
// processes spawned while the page runs, and performance metrics for the speed test.
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const dnsp = require('node:dns').promises;
const { isPrivateHostname, isPrivateIp, allowPrivate, bareHost, sleep } = require('./util');

function loadPlaywright() {
  try { return require('playwright'); } catch { return null; }
}

/* ---------- code injected into every frame ---------- */
function initHooks() {
  if (window.__swHooked) return;
  window.__swHooked = true;
  const counts = {};
  const rep = (kind, detail) => {
    counts[kind] = (counts[kind] || 0) + 1;
    if (counts[kind] > 12) return;
    try {
      const g = !!(navigator.userActivation && navigator.userActivation.isActive);
      window.__swReport(kind, String(detail == null ? '' : detail).slice(0, 300), g);
    } catch (e) { /* binding not ready */ }
  };
  const wrap = (obj, name, kind, pick) => {
    try {
      const orig = obj && obj[name];
      if (typeof orig !== 'function') return;
      obj[name] = function (...a) { rep(kind, pick ? pick(a) : ''); return orig.apply(this, a); };
    } catch (e) { /* non-configurable */ }
  };
  const wrapCtor = (name, kind) => {
    try {
      const O = window[name];
      if (typeof O !== 'function') return;
      window[name] = new Proxy(O, {
        construct(t, a, nt) { rep(kind, a && a[0] && (a[0].href || a[0])); return Reflect.construct(t, a, nt); },
      });
    } catch (e) { /* ignore */ }
  };
  wrap(window, 'open', 'window-open', (a) => a[0]);
  wrap(document, 'write', 'document-write', (a) => String(a[0]).slice(0, 160));
  wrap(navigator, 'sendBeacon', 'beacon', (a) => a[0]);
  wrap(navigator, 'registerProtocolHandler', 'protocol-handler', (a) => a[0]);
  if (window.Notification) wrap(Notification, 'requestPermission', 'perm-notification');
  if (window.Geolocation) { wrap(Geolocation.prototype, 'getCurrentPosition', 'perm-geolocation'); wrap(Geolocation.prototype, 'watchPosition', 'perm-geolocation'); }
  if (window.MediaDevices) { wrap(MediaDevices.prototype, 'getUserMedia', 'perm-media'); wrap(MediaDevices.prototype, 'getDisplayMedia', 'perm-media'); }
  if (window.Clipboard) { wrap(Clipboard.prototype, 'readText', 'perm-clipboard'); wrap(Clipboard.prototype, 'read', 'perm-clipboard'); }
  if (window.ServiceWorkerContainer) wrap(ServiceWorkerContainer.prototype, 'register', 'service-worker', (a) => a[0]);
  if (window.WebAssembly) for (const n of ['instantiate', 'instantiateStreaming', 'compile', 'compileStreaming']) wrap(WebAssembly, n, 'wasm');
  wrapCtor('Worker', 'worker');
  wrapCtor('SharedWorker', 'shared-worker');
  wrapCtor('RTCPeerConnection', 'webrtc');
  wrap(HTMLCanvasElement.prototype, 'toDataURL', 'canvas-read');
  if (window.CanvasRenderingContext2D) wrap(CanvasRenderingContext2D.prototype, 'getImageData', 'canvas-read');
  wrap(history, 'pushState', 'history-push');

  // Performance observers for the speed test (top frame only).
  if (window.top === window) {
    const perf = (window.__swPerf = { lcp: 0, cls: 0, tbt: 0, longTasks: 0 });
    const obs = (type, fn) => { try { new PerformanceObserver((l) => l.getEntries().forEach(fn)).observe({ type, buffered: true }); } catch (e) { /* unsupported */ } };
    obs('largest-contentful-paint', (e) => { perf.lcp = e.startTime; });
    obs('layout-shift', (e) => { if (!e.hadRecentInput) perf.cls += e.value; });
    obs('longtask', (e) => { perf.longTasks++; perf.tbt += Math.max(0, e.duration - 50); });
  }
}

/* ---------- evaluated in the page after the observation window ---------- */
function collectDom() {
  const abs = (u) => { try { return new URL(u, document.baseURI).href; } catch (e) { return null; } };
  const all = [...document.scripts];
  const scripts = all.slice(0, 300).map((s) => ({ src: s.src || null, integrity: !!s.integrity, len: s.src ? 0 : s.textContent.length }));
  const inline = all.filter((s) => !s.src && s.textContent.length > 0 && !/json|template/.test(s.type)).slice(0, 60).map((s) => s.textContent.slice(0, 20000));
  const iframes = [...document.querySelectorAll('iframe')].slice(0, 100).map((f) => {
    const r = f.getBoundingClientRect();
    const cs = getComputedStyle(f);
    return {
      src: f.src || null, w: Math.round(r.width), h: Math.round(r.height), sandbox: f.hasAttribute('sandbox'),
      hidden: cs.display === 'none' || cs.visibility === 'hidden' || r.width <= 2 || r.height <= 2 || parseFloat(cs.opacity) === 0 || r.right < 0 || r.bottom < 0,
    };
  });
  const forms = [...document.forms].slice(0, 50).map((f) => ({
    action: abs(f.getAttribute('action') || location.href), method: (f.getAttribute('method') || 'get').toLowerCase(),
    password: !!f.querySelector('input[type=password]'),
    card: !!f.querySelector('input[autocomplete^="cc-"],input[name*="card" i],input[name*="cvv" i]'),
  }));
  const links = [...new Set([...document.querySelectorAll('a[href]')].map((a) => a.href))].slice(0, 600);
  const meta = (sel) => { const m = document.querySelector(sel); return m ? m.getAttribute('content') : null; };
  const L = {};
  const s = (k, f) => { try { const v = f(); if (typeof v === 'string' && /^\d/.test(v)) L[k] = v; } catch (e) { /* not present */ } };
  const jq = window.jQuery;
  s('jquery', () => jq.fn.jquery);
  s('jquery-ui', () => jq.ui.version);
  s('jquery-migrate', () => jq.migrateVersion);
  s('bootstrap', () => (window.bootstrap && window.bootstrap.Tooltip.VERSION) || jq.fn.tooltip.Constructor.VERSION);
  s('datatables.net', () => jq.fn.dataTable.version);
  s('angular', () => window.angular.version.full);
  s('@angular/core', () => document.querySelector('[ng-version]').getAttribute('ng-version'));
  s('react', () => window.React.version);
  s('vue', () => window.Vue.version);
  s(window._ && typeof window._.runInContext === 'function' ? 'lodash' : 'underscore', () => window._.VERSION);
  s('moment', () => window.moment.version);
  s('handlebars', () => window.Handlebars.VERSION);
  s('backbone', () => window.Backbone.VERSION);
  s('d3', () => window.d3.version);
  s('dompurify', () => window.DOMPurify.version);
  s('axios', () => window.axios.VERSION);
  s('knockout', () => window.ko.version);
  s('ember-source', () => window.Ember.VERSION);
  s('tinymce', () => window.tinymce.majorVersion + '.' + window.tinymce.minorVersion);
  s('ckeditor4', () => window.CKEDITOR.version);
  s('next', () => window.next.version);
  s('modernizr', () => window.Modernizr._version);
  s('gsap', () => window.gsap.version);
  s('chart.js', () => window.Chart.version);
  s('video.js', () => window.videojs.VERSION);
  s('pdfjs-dist', () => window.pdfjsLib.version);
  s('highlight.js', () => window.hljs.versionString);
  s('prototype', () => window.Prototype.Version);
  s('mootools', () => window.MooTools.version);

  const nav = performance.getEntriesByType('navigation')[0];
  const fcp = performance.getEntriesByName('first-contentful-paint')[0];
  const p = window.__swPerf || {};
  const timing = nav ? {
    dns: nav.domainLookupEnd - nav.domainLookupStart, connect: nav.connectEnd - nav.connectStart,
    tls: nav.secureConnectionStart ? nav.connectEnd - nav.secureConnectionStart : 0,
    ttfb: nav.responseStart - nav.startTime, download: nav.responseEnd - nav.responseStart,
    domContentLoaded: nav.domContentLoadedEventEnd, load: nav.loadEventEnd, protocol: nav.nextHopProtocol,
    docEncodedSize: nav.encodedBodySize, docDecodedSize: nav.decodedBodySize,
    fcp: fcp ? fcp.startTime : null, lcp: p.lcp || null, cls: p.cls || 0, tbt: p.tbt || 0, longTasks: p.longTasks || 0,
  } : null;

  return {
    title: document.title, scripts, inline, iframes, forms, links, libs: L, timing,
    generator: meta('meta[name="generator" i]'), refresh: meta('meta[http-equiv="refresh" i]'),
    cspMeta: meta('meta[http-equiv="Content-Security-Policy" i]'),
    passwordFields: document.querySelectorAll('input[type=password]').length,
    domNodes: document.getElementsByTagName('*').length,
    hints: {
      wordpress: !!document.querySelector('link[href*="wp-content"],script[src*="wp-content"],script[src*="wp-includes"]'),
      next: !!window.__NEXT_DATA__ || !!document.querySelector('script[src*="/_next/"]'),
      nuxt: !!window.__NUXT__, drupal: !!window.Drupal, shopify: !!window.Shopify,
      react: !!document.querySelector('[data-reactroot]') || !!window.__REACT_DEVTOOLS_GLOBAL_HOOK__ && !!document.querySelector('#root,#__next'),
    },
  };
}

// Pick a spot that is not a link or control, so a synthetic click only triggers
// document-level click hijackers (the pop-under pattern), not real navigation.
function findNeutralPoint() {
  const pts = [[8, 8], [640, 12], [1270, 400], [8, 400], [640, 790], [640, 400], [200, 600], [1000, 200]];
  for (const [x, y] of pts) {
    const el = document.elementFromPoint(x, y);
    if (!el) continue;
    if (!el.closest('a,button,input,select,textarea,label,summary,video,audio,[onclick],[role=button],[role=link]')) return { x, y };
  }
  return null;
}

/* ---------- OS process tree (Linux) ---------- */
function procTree(root) {
  const kids = new Map();
  const info = new Map();
  let dirs;
  try { dirs = fs.readdirSync('/proc'); } catch { return null; }
  for (const d of dirs) {
    if (!/^\d+$/.test(d)) continue;
    try {
      const stat = fs.readFileSync(`/proc/${d}/stat`, 'utf8');
      const rp = stat.lastIndexOf(')');
      const ppid = +stat.slice(rp + 2).split(' ')[1];
      info.set(+d, { ppid, comm: stat.slice(stat.indexOf('(') + 1, rp) });
      if (!kids.has(ppid)) kids.set(ppid, []);
      kids.get(ppid).push(+d);
    } catch { /* raced with exit */ }
  }
  const out = [];
  const stack = [root];
  while (stack.length) {
    const p = stack.pop();
    for (const k of kids.get(p) || []) { out.push({ pid: k, ...info.get(k) }); stack.push(k); }
  }
  return out;
}

function procCmd(pid) {
  try {
    // Chromium rewrites its child command lines with spaces instead of NULs.
    const raw = fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8').replace(/\0/g, ' ').trim();
    const get = (n) => { const m = raw.match(new RegExp(`--${n}=(\\S+)`)); return m ? m[1] : null; };
    return { exe: path.basename(raw.split(' ')[0] || ''), type: get('type'), sub: get('utility-sub-type') };
  } catch { return null; }
}

const SKIP_LINK = /\.(pdf|zip|gz|tgz|rar|7z|exe|dmg|pkg|msi|apk|jpg|jpeg|png|gif|webp|svg|ico|mp4|mp3|avi|mov|css|js|xml|json|docx?|xlsx?|pptx?)(\?|$)/i;
const DANGER_LINK = /(log-?out|sign-?out|delete|remove|unsubscribe|destroy|cancel)/i;

async function runBrowser({ startUrl, maxPages = 1, observeMs = 15000, onProgress = () => {} }) {
  const pw = loadPlaywright();
  if (!pw) return { available: false, reason: 'Playwright is not installed (npm install && npx playwright install chromium)' };

  const out = { available: true, pages: [], requests: [], events: [], targets: [], processes: [], scripts: [], cookies: [], screenshot: null, observeMs, partial: false };
  let browser;
  try {
    // SAFEWEB_BROWSER_PROXY routes the headless browser through a debug proxy (e.g. mitmproxy),
    // so every request/response the page makes can be intercepted and inspected. Debug aid only.
    const proxy = process.env.SAFEWEB_BROWSER_PROXY ? { server: process.env.SAFEWEB_BROWSER_PROXY } : undefined;
    browser = await pw.chromium.launch({ headless: true, proxy });
  } catch (e) {
    return { available: false, reason: 'Chromium failed to launch: ' + e.message.split('\n')[0] };
  }
  const t0 = Date.now();
  const now = () => Date.now() - t0;
  const safe = (fn, d = null) => { try { return fn(); } catch { return d; } };
  let pollTimer = null;

  const work = (async () => {
    const major = (browser.version() || '126').split('.')[0];
    const context = await browser.newContext({
      ignoreHTTPSErrors: true,
      viewport: { width: 1280, height: 800 },
      userAgent: `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${major}.0.0.0 Safari/537.36`,
    });
    let pageIdx = 0;
    let lastClickAt = -1e9;

    await context.exposeBinding('__swReport', (source, kind, detail, gesture) => {
      if (out.events.length > 2000) return;
      out.events.push({ kind, detail, gesture: !!gesture, t: now(), page: pageIdx, frame: safe(() => source.frame.url()), top: safe(() => source.frame === source.page.mainFrame(), false) });
    });
    await context.addInitScript(initHooks);

    // Never let a public page reach into the scanner's own network.
    const dnsCache = new Map();
    const hostIsPrivate = (h) => {
      if (isPrivateHostname(h)) return true;
      if (net.isIP(h)) return false;
      if (!dnsCache.has(h)) dnsCache.set(h, dnsp.lookup(h, { all: true }).then((a) => a.some((x) => isPrivateIp(x.address)), () => false));
      return dnsCache.get(h);
    };
    if (!allowPrivate()) {
      await context.route('**/*', async (route) => {
        try {
          const u = new URL(route.request().url());
          if (/^(https?|wss?):$/.test(u.protocol) && (await hostIsPrivate(bareHost(u.hostname)))) {
            out.events.push({ kind: 'private-network', detail: u.origin, t: now(), page: pageIdx });
            return route.abort('blockedbyclient');
          }
        } catch { /* fall through */ }
        return route.continue();
      });
    }

    let page = null;
    const recOf = new WeakMap();
    context.on('request', (req) => {
      const url = req.url();
      if (/^(data|blob|about|chrome-extension):/.test(url) || out.requests.length >= 4000) return;
      const rec = {
        url, method: req.method(), type: req.resourceType(), t: now(), page: pageIdx, nav: req.isNavigationRequest(),
        post: safe(() => (req.postDataBuffer() || '').length, 0), frame: safe(() => req.frame().url()), status: null,
      };
      recOf.set(req, rec);
      out.requests.push(rec);
    });
    context.on('response', (res) => {
      const rec = recOf.get(res.request());
      if (!rec) return;
      rec.status = res.status();
      const h = res.headers();
      rec.ctype = (h['content-type'] || '').split(';')[0];
      rec.enc = h['content-encoding'] || '';
      rec.cache = h['cache-control'] || '';
      res.serverAddr().then((a) => { if (a) rec.ip = a.ipAddress; }, () => {});
      if (rec.type === 'script' && out.scripts.length < 60) {
        res.text().then((t) => { out.scripts.push({ url: rec.url, size: t.length, text: t.slice(0, 200000) }); }, () => {});
      }
    });
    context.on('requestfinished', (req) => {
      const rec = recOf.get(req);
      if (!rec) return;
      rec.dur = now() - rec.t;
      req.sizes().then((s) => { rec.bytes = s.responseBodySize + s.responseHeadersSize; }, () => {});
    });
    context.on('requestfailed', (req) => {
      const rec = recOf.get(req);
      if (rec) rec.failed = safe(() => req.failure().errorText, 'failed');
    });

    // --- process + target tracing (baseline is taken before any page exists, so the
    // renderer and helpers created for the site itself count as spawned)
    const bcdp = await browser.newBrowserCDPSession();
    const procs = new Map();
    const targets = new Map();
    let rootPid = null;
    let baseline = true;
    let currentUrl = 'about:blank';
    bcdp.on('Target.targetCreated', ({ targetInfo: ti }) => {
      targets.set(ti.targetId, { type: ti.type, url: ti.url, t: now(), page: pageIdx, baseline });
    });
    bcdp.on('Target.targetInfoChanged', ({ targetInfo: ti }) => {
      const t = targets.get(ti.targetId);
      if (t && ti.url && ti.url !== 'about:blank') t.url = ti.url;
    });
    await bcdp.send('Target.setDiscoverTargets', { discover: true }).catch(() => {});
    await pollProcs();
    baseline = false;
    page = await context.newPage();

    page.on('dialog', (d) => { out.events.push({ kind: 'dialog', detail: `${d.type()}: ${d.message().slice(0, 200)}`, t: now(), page: pageIdx }); d.dismiss().catch(() => {}); });
    page.on('download', (d) => {
      out.events.push({ kind: 'download', detail: `${d.suggestedFilename()} ← ${d.url().slice(0, 200)}`, t: now(), page: pageIdx, gesture: now() - lastClickAt < 2500 });
      d.cancel().catch(() => {});
    });
    page.on('websocket', (ws) => { out.events.push({ kind: 'websocket', detail: ws.url(), t: now(), page: pageIdx }); });
    page.on('framenavigated', (f) => {
      if (f === page.mainFrame()) out.events.push({ kind: 'main-nav', detail: f.url(), t: now(), page: pageIdx, gesture: now() - lastClickAt < 2500 });
    });
    context.on('page', async (p) => {
      if (p === page) return;
      const ev = { kind: 'popup', detail: '', t: now(), page: pageIdx, gesture: now() - lastClickAt < 2500 };
      out.events.push(ev);
      try { await p.waitForLoadState('domcontentloaded', { timeout: 2500 }); } catch { /* slow popup */ }
      ev.detail = safe(() => p.url(), '');
      p.close().catch(() => {});
    });

    async function pollProcs() {
      let cdp = [];
      try { cdp = (await bcdp.send('SystemInfo.getProcessInfo')).processInfo || []; } catch { /* closing */ }
      const seen = new Map();
      for (const p of cdp) {
        if (p.type === 'browser') rootPid = rootPid || p.id;
        seen.set(p.id, { type: p.type, cpu: p.cpuTime });
      }
      const tree = rootPid && process.platform === 'linux' ? procTree(rootPid) : null;
      if (rootPid && !seen.has(rootPid)) seen.set(rootPid, { type: 'browser' });
      for (const p of tree || []) if (!seen.has(p.pid)) seen.set(p.pid, { comm: p.comm, ppid: p.ppid });
      for (const [pid, s] of seen) {
        let rec = procs.get(pid);
        if (!rec) {
          const cmd = process.platform === 'linux' ? procCmd(pid) : null;
          const exe = (cmd && cmd.exe) || s.comm || 'chromium';
          rec = {
            pid, type: s.type || (cmd && cmd.type) || 'other', sub: cmd && cmd.sub, exe,
            firstSeen: now(), baseline, during: baseline ? null : currentUrl, cpuStart: s.cpu || 0, cpu: 0,
            // Anything under the browser that is not a browser binary would mean the page escaped into another program.
            foreign: !/chrom|headless|crashpad|nacl|zygote/i.test(exe) && pid !== rootPid,
          };
          procs.set(pid, rec);
        }
        if (s.cpu != null) rec.cpu = Math.max(0, s.cpu - rec.cpuStart);
        rec.lastSeen = now();
      }
    }
    pollTimer = setInterval(() => { pollProcs().catch(() => {}); }, 1000);

    // --- visit pages
    const origin = new URL(startUrl).origin;
    const queue = [startUrl];
    const seenUrls = new Set([startUrl.split('#')[0]]);

    while (queue.length && out.pages.length < maxPages) {
      const url = queue.shift();
      const idx = out.pages.length;
      pageIdx = idx;
      currentUrl = url;
      const windowMs = idx === 0 ? observeMs : Math.min(observeMs, 4000);
      const p = { url, t: now(), status: null, finalUrl: null, error: null, headers: {}, redirectChain: [], windowMs };
      out.pages.push(p);
      onProgress(`Visiting ${url} (${idx + 1}/${maxPages})`);
      let resp = null;
      try { resp = await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 30000 }); } catch (e) { p.error = e.message.split('\n')[0]; }
      p.loadedAt = now();
      if (resp) {
        p.status = resp.status();
        p.headers = resp.headers();
        let r = resp.request();
        while (r.redirectedFrom()) { r = r.redirectedFrom(); p.redirectChain.unshift(r.url()); }
      }
      const end = Date.now() + windowMs;
      await sleep(Math.min(1800, windowMs * 0.3));
      if (idx === 0) {
        try { out.screenshot = (await page.screenshot({ type: 'jpeg', quality: 55, timeout: 5000 })).toString('base64'); } catch { /* skip */ }
      }
      try { await page.mouse.move(420, 320); await page.mouse.wheel(0, 700); } catch { /* page gone */ }
      await sleep(Math.max(0, Math.min(end - Date.now(), windowMs * 0.25)));
      try {
        await page.mouse.wheel(0, -700);
        const pt = await Promise.race([page.evaluate(findNeutralPoint), sleep(2000).then(() => null)]);
        if (pt) { lastClickAt = now(); p.clickAt = lastClickAt; await page.mouse.click(pt.x, pt.y); }
      } catch { /* page gone */ }
      await sleep(Math.max(0, end - Date.now()));
      try {
        p.dom = await Promise.race([page.evaluate(collectDom), sleep(8000).then(() => null)]);
      } catch (e) { p.domError = e.message.split('\n')[0]; }
      try { p.html = (await Promise.race([page.content(), sleep(4000).then(() => '')])).slice(0, 1500000); } catch { p.html = ''; }
      p.finalUrl = safe(() => page.url(), url);
      p.endedAt = now();

      if (p.dom && out.pages.length < maxPages) {
        for (const l of p.dom.links) {
          let u;
          try { u = new URL(l); } catch { continue; }
          if (u.origin !== origin || SKIP_LINK.test(u.pathname) || DANGER_LINK.test(u.pathname + u.search)) continue;
          u.hash = '';
          if (seenUrls.has(u.href) || seenUrls.size > 400) continue;
          seenUrls.add(u.href);
          queue.push(u.href);
        }
      }
    }
    out.discovered = seenUrls.size;
    out.cookies = await context.cookies().catch(() => []);
    await pollProcs();
    out.processes = [...procs.values()];
    out.targets = [...targets.values()];
    out.rootPid = rootPid;
  })();

  const budget = 45000 + maxPages * 40000 + observeMs;
  let budgetTimer;
  try {
    await Promise.race([work, new Promise((r) => { budgetTimer = setTimeout(() => { out.partial = true; r(); }, budget); })]);
  } catch (e) {
    out.error = e.message.split('\n')[0];
    out.partial = true;
  } finally {
    clearInterval(pollTimer);
    clearTimeout(budgetTimer);
    await browser.close().catch(() => {});
  }
  out.durationMs = now();
  return out;
}

module.exports = { runBrowser, loadPlaywright };
