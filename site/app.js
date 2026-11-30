/* safe-web web app. Static: reads the JSON API published next to it and asks GitHub Actions for new scans. */
(function () {
  'use strict';
  var S = window.SafeWebScore;
  var $ = function (id) { return document.getElementById(id); };
  var state = { report: null, history: null, repo: null, poll: null, base: 'api/', apiMode: 'static', api: 'api' };

  // --- data layer. In "worker" mode every call goes to the Clerk-gated Worker API
  // (private results); in "static" mode it reads the published JSON (local/dev).
  function auth() { return window.__SAFEWEB_AUTH || { mode: 'static', api: 'api' }; }
  function apiUrl(p) { return (auth().api || 'api').replace(/\/$/, '') + p; }
  function authFetch(path, opts) {
    opts = opts || {};
    var go = function (tok) {
      var hd = {}; for (var k in (opts.headers || {})) hd[k] = opts.headers[k];
      if (tok) hd.Authorization = 'Bearer ' + tok;
      return fetch(path, { method: opts.method || 'GET', headers: hd, body: opts.body, cache: 'no-store', credentials: 'same-origin' });
    };
    var a = auth();
    return a.getToken ? a.getToken().then(go, function () { return go(null); }) : Promise.resolve(go(null));
  }
  function wResult(host) { return authFetch(apiUrl('/result/' + encodeURIComponent(host))).then(function (r) { return r.ok ? r.json() : null; }).catch(function () { return null; }); }
  function wStatus(id) { return authFetch(apiUrl('/scan/' + id)).then(function (r) { return r.ok ? r.json() : null; }).catch(function () { return null; }); }
  function wList() { return authFetch(apiUrl('/list')).then(function (r) { return r.ok ? r.json() : { scans: [] }; }).catch(function () { return { scans: [] }; }); }

  /* ---------- tiny DOM helpers (all scanned text goes through textContent) ---------- */
  function h(tag, attrs) {
    var el = document.createElement(tag);
    if (attrs) Object.keys(attrs).forEach(function (k) {
      var v = attrs[k];
      if (v == null || v === false) return;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = v;
      else if (k.slice(0, 2) === 'on') el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? '' : v);
    });
    for (var i = 2; i < arguments.length; i++) append(el, arguments[i]);
    return el;
  }
  function append(el, c) {
    if (c == null || c === false) return;
    if (Array.isArray(c)) c.forEach(function (x) { append(el, x); });
    else el.appendChild(typeof c === 'object' ? c : document.createTextNode(String(c)));
  }
  function svg(tag, attrs) {
    var el = document.createElementNS('http://www.w3.org/2000/svg', tag);
    if (attrs) Object.keys(attrs).forEach(function (k) { if (attrs[k] != null) el.setAttribute(k, attrs[k]); });
    for (var i = 2; i < arguments.length; i++) if (arguments[i] != null) el.appendChild(typeof arguments[i] === 'object' ? arguments[i] : document.createTextNode(String(arguments[i])));
    return el;
  }
  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }
  function cssVar(n) { return getComputedStyle(document.documentElement).getPropertyValue(n).trim(); }
  function store(k, v) { try { if (v === undefined) return localStorage.getItem(k); localStorage.setItem(k, v); } catch (e) { return null; } }

  var SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info', pass: 'Passed' };
  var SEV_ICON = { critical: '✕', high: '!', medium: '!', low: '', info: '', pass: '✓' };
  var TILE_STATUS = { critical: 'Critical', high: 'High risk', medium: 'Needs attention', low: 'Minor issues', info: 'Nothing notable', pass: 'Good' };
  function sevChip(sev, text) {
    return h('span', { class: 'chip sev-' + sev }, h('span', { class: 'dot', 'aria-hidden': 'true', text: SEV_ICON[sev] }), text || SEV_LABEL[sev]);
  }
  function dot(sev) { return h('span', { class: 'dot sev-' + sev, 'aria-hidden': 'true', text: SEV_ICON[sev] }); }

  function ago(iso) {
    var s = (Date.now() - new Date(iso)) / 1000;
    if (s < 90) return 'just now';
    if (s < 5400) return Math.round(s / 60) + ' min ago';
    if (s < 129600) return Math.round(s / 3600) + ' h ago';
    return Math.round(s / 86400) + ' days ago';
  }
  function slug(host) { return String(host).toLowerCase().replace(/:/g, '_').replace(/[^a-z0-9._-]/g, '-').replace(/^\.+/, '').slice(0, 120); }
  function parseTarget(input) {
    var s = String(input || '').trim();
    if (!s) return null;
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = 'https://' + s;
    try {
      var u = new URL(s);
      if (!/^https?:$/.test(u.protocol) || !u.hostname.includes('.')) return null;
      return u;
    } catch (e) { return null; }
  }
  function getJson(path) {
    return fetch(path, { cache: 'no-store' }).then(function (r) { return r.ok ? r.json() : null; }).catch(function () { return null; });
  }

  /* ---------- tooltip for chart marks ---------- */
  var tip = $('tip');
  function hover(el, text) {
    el.addEventListener('pointermove', function (e) {
      tip.textContent = text; tip.hidden = false;
      tip.style.left = Math.min(window.innerWidth - tip.offsetWidth - 8, e.clientX + 12) + 'px';
      tip.style.top = (e.clientY - 30) + 'px';
    });
    el.addEventListener('pointerleave', function () { tip.hidden = true; });
  }

  /* ---------- barometer ---------- */
  var ZONES = [
    { from: 0, to: 35, key: 'stormy', label: 'Stormy', color: '--critical' },
    { from: 35, to: 55, key: 'rain', label: 'Rain', color: '--serious' },
    { from: 55, to: 75, key: 'change', label: 'Change', color: '--warning' },
    { from: 75, to: 90, key: 'fair', label: 'Fair', color: '--good-soft' },
    { from: 90, to: 100, key: 'clear', label: 'Clear', color: '--good' },
  ];
  function polar(cx, cy, r, score) {
    var a = Math.PI * (1 - score / 100);
    return [cx + r * Math.cos(a), cy - r * Math.sin(a)];
  }
  function arc(cx, cy, r, a, b) {
    var p = polar(cx, cy, r, a), q = polar(cx, cy, r, b);
    return 'M' + p[0].toFixed(1) + ' ' + p[1].toFixed(1) + ' A' + r + ' ' + r + ' 0 0 1 ' + q[0].toFixed(1) + ' ' + q[1].toFixed(1);
  }
  function renderBarometer(score, band) {
    var cx = 190, cy = 178, r = 122;
    var root = svg('svg', { viewBox: '0 0 380 232', role: 'img', 'aria-label': 'Safety barometer: ' + score + ' out of 100, ' + band.label });
    ZONES.forEach(function (z) {
      var gap = 0.7;
      var seg = svg('path', { d: arc(cx, cy, r, z.from + (z.from ? gap : 0), z.to - (z.to < 100 ? gap : 0)), fill: 'none', stroke: cssVar(z.color), 'stroke-width': 16, opacity: z.key === band.key ? 1 : 0.38 });
      hover(seg, z.label + ': ' + z.from + '–' + z.to);
      root.appendChild(seg);
      var mid = (z.from + z.to) / 2, lp = polar(cx, cy, r + 24, mid);
      root.appendChild(svg('text', { x: lp[0].toFixed(1), y: (lp[1] + 4).toFixed(1), 'text-anchor': mid < 40 ? 'end' : mid > 60 ? 'start' : 'middle', class: 'baro-zone-label' + (z.key === band.key ? ' on' : '') }, z.label));
    });
    for (var t = 0; t <= 100; t += 10) {
      var a = polar(cx, cy, r - 13, t), b = polar(cx, cy, r - (t % 50 === 0 ? 22 : 18), t);
      root.appendChild(svg('line', { x1: a[0], y1: a[1], x2: b[0], y2: b[1], stroke: cssVar('--axis'), 'stroke-width': 1.5 }));
    }
    var tipP = polar(cx, cy, r - 30, score);
    root.appendChild(svg('line', { x1: cx, y1: cy, x2: tipP[0].toFixed(1), y2: tipP[1].toFixed(1), stroke: cssVar('--ink'), 'stroke-width': 3, 'stroke-linecap': 'round' }));
    root.appendChild(svg('circle', { cx: cx, cy: cy, r: 7, fill: cssVar('--ink') }));
    root.appendChild(svg('circle', { cx: cx, cy: cy, r: 2.5, fill: cssVar('--surface') }));
    root.appendChild(svg('text', { x: cx, y: cy - 34, 'text-anchor': 'middle', class: 'baro-score' }, score));
    root.appendChild(svg('text', { x: cx, y: cy + 34, 'text-anchor': 'middle', class: 'baro-band' }, band.label + ' · out of 100'));
    clear($('barometer')).appendChild(root);
  }

  function renderHistory(hist) {
    var box = clear($('history'));
    var scans = hist && hist.scans ? hist.scans.slice(-30) : [];
    if (scans.length < 2) return;
    var noise = $('noise').checked;
    var W = 360, H = 64, pad = 6;
    var x = function (i) { return pad + (i * (W - 2 * pad)) / (scans.length - 1); };
    var y = function (v) { return pad + (1 - v / 100) * (H - 2 * pad); };
    var val = function (s) { return noise ? s.scoreReduced : s.score; };
    var root = svg('svg', { viewBox: '0 0 ' + W + ' ' + H, preserveAspectRatio: 'none', role: 'img', 'aria-label': 'Score across the last ' + scans.length + ' scans' });
    root.appendChild(svg('line', { x1: pad, x2: W - pad, y1: y(75), y2: y(75), stroke: cssVar('--grid'), 'stroke-width': 1 }));
    root.appendChild(svg('path', { d: scans.map(function (s, i) { return (i ? 'L' : 'M') + x(i).toFixed(1) + ' ' + y(val(s)).toFixed(1); }).join(' '), fill: 'none', stroke: cssVar('--series-1'), 'stroke-width': 2, 'vector-effect': 'non-scaling-stroke' }));
    scans.forEach(function (s, i) {
      var c = svg('circle', { cx: x(i), cy: y(val(s)), r: 9, fill: 'transparent' });
      hover(c, new Date(s.finishedAt).toLocaleDateString() + ' · score ' + val(s) + ' · ' + (s.thirdPartyHosts || []).length + ' third-party hosts');
      root.appendChild(svg('circle', { cx: x(i), cy: y(val(s)), r: i === scans.length - 1 ? 3.5 : 2, fill: cssVar('--series-1') }));
      root.appendChild(c);
    });
    box.appendChild(h('div', { class: 'hist-title', text: 'Score over the last ' + scans.length + ' scans (line at 75 = Fair)' }));
    box.appendChild(root);
  }

  /* ---------- speed ---------- */
  var RATE = { good: ['pass', 'Good'], ok: ['medium', 'Needs work'], poor: ['critical', 'Poor'] };
  function fmtMetric(m) {
    if (m.value == null) return '—';
    if (m.unit === 'ms') return m.value >= 1000 ? (m.value / 1000).toFixed(2) + ' s' : Math.round(m.value) + ' ms';
    if (m.unit === 'bytes') return m.value >= 1048576 ? (m.value / 1048576).toFixed(1) + ' MB' : Math.round(m.value / 1024) + ' kB';
    return String(Math.round(m.value * 100) / 100);
  }
  function renderSpeed(sp) {
    var box = clear($('speed'));
    $('speed-note').textContent = sp && sp.protocol ? 'lab run · ' + sp.protocol : 'lab run';
    if (!sp || !sp.metrics) { box.appendChild(h('p', { class: 'empty', text: 'No speed data in this report.' })); return; }
    var metrics = h('div', { class: 'metrics' });
    ['ttfb', 'fcp', 'lcp', 'tbt', 'cls', 'load', 'weight', 'requests'].forEach(function (k) {
      var m = sp.metrics[k];
      if (!m) return;
      var r = m.rating && RATE[m.rating];
      metrics.appendChild(h('div', { class: 'metric' }, h('div', { class: 'k', text: m.label, title: m.label }), h('div', { class: 'v', text: fmtMetric(m) }),
        h('div', { class: 'r' }, r ? [dot(r[0]), r[1]] : ' ')));
    });
    if (sp.score != null) {
      var bar = h('i');
      bar.style.width = sp.score + '%';
      box.appendChild(h('div', { class: 'speed-row' },
        h('div', { class: 'speed-score' }, h('div', { class: 'n', text: sp.score }), h('div', { class: 'muted', text: sp.grade + ' · of 100' }), h('div', { class: 'meter' }, bar)), metrics));
    } else box.appendChild(metrics);
    if (sp.opportunities && sp.opportunities.length) {
      box.appendChild(h('ul', { class: 'opps' }, sp.opportunities.slice(0, 5).map(function (o) { return h('li', null, h('strong', { text: o.title }), ' — ' + o.detail); })));
    }
    if (sp.note) box.appendChild(h('p', { class: 'muted', text: sp.note }));
  }

  /* ---------- main render ---------- */
  function render() {
    var r = state.report;
    if (!r) return;
    var noise = $('noise').checked;
    var sc = S.compute(r.findings, noise);
    var shown = S.visible(r.findings, noise);
    var hidden = r.findings.length - shown.length;
    $('report').hidden = false;
    renderBarometer(sc.score, sc.band);
    $('scan-meta').textContent = 'scanned ' + ago(r.finishedAt);
    var counts = clear($('counts'));
    ['critical', 'high', 'medium', 'low', 'info', 'pass'].forEach(function (s) {
      if (sc.counts[s]) counts.appendChild(sevChip(s, sc.counts[s] + ' ' + SEV_LABEL[s].toLowerCase()));
    });
    renderHistory(state.history);
    $('noise-note').textContent = noise ? (hidden ? hidden + ' low-signal findings hidden' : 'noise reduction on') : 'showing everything, including low-confidence matches';

    $('site-title').textContent = r.host;
    var pages = (r.pages || []).length || 1;
    $('site-sub').textContent = pages + (pages === 1 ? ' page' : ' pages') + ' · ' + r.options.observeSeconds + 's watch' + (r.options.active ? ' · active probes' : ' · passive');
    var shot = $('shot');
    if (r.screenshot) { shot.src = state.apiMode === 'worker' ? apiUrl('/result/' + encodeURIComponent(r.host) + '/screenshot.jpg') : state.base + 'sites/' + slug(r.host) + '/' + r.screenshot; shot.hidden = false; } else shot.hidden = true;
    var v = clear($('verdict'));
    if (r.ai && r.ai.status === 'ok') {
      v.appendChild(h('div', { class: 'v-label', text: 'Model triage · ' + r.ai.model + ' · generated, verify before relying on it' }));
      if (r.ai.verdict) v.appendChild(sevChip({ safe: 'pass', caution: 'medium', risky: 'high', dangerous: 'critical' }[r.ai.verdict], 'Verdict: ' + r.ai.verdict));
      v.appendChild(h('p', { class: 'v-text', text: r.ai.summary }));
      if (r.ai.topActions && r.ai.topActions.length) v.appendChild(h('ul', null, r.ai.topActions.map(function (a) { return h('li', { text: a }); })));
      v.appendChild(h('p', { class: 'muted', text: r.ai.dismissed + ' of ' + r.ai.reviewed + ' reviewed findings marked as noise' + (r.ai.refused ? '; ' + r.ai.refused + ' dismissals refused by guardrail' : '') }));
    } else {
      var worst = shown.filter(function (f) { return f.severity !== 'pass'; }).sort(function (a, b) { return S.RANK[b.severity] - S.RANK[a.severity]; })[0];
      v.appendChild(h('div', { class: 'v-label', text: 'Summary (rule-based — no triage model ran for this scan)' }));
      v.appendChild(h('p', { class: 'v-text', text: worst ? 'Most serious finding: ' + worst.title : 'No issues found by the automated checks.' }));
    }
    renderSpeed(r.speed);

    var act = clear($('actions'));
    act.appendChild(h('button', { type: 'button', class: 'link', text: 'Rescan', onclick: function () { requestScan(r.url); } }));
    if (state.apiMode === 'worker') {
      act.appendChild(h('a', { class: 'link', href: apiUrl('/result/' + encodeURIComponent(r.host)), target: '_blank', rel: 'noopener', text: 'Full report (JSON)' }));
    } else {
      var dir = state.base + 'sites/' + slug(r.host) + '/';
      act.appendChild(h('a', { class: 'link', href: dir + 'latest.json', text: 'Full report (JSON)' }));
      act.appendChild(h('a', { class: 'link', href: dir + 'sbom.json', text: 'SBOM (CycloneDX)' }));
    }
    if (r.graph) act.appendChild(h('button', { type: 'button', class: 'link', text: 'Asset & exploration map', onclick: function () { openGraph(r.graph); } }));
    if (state.apiMode !== 'worker') act.appendChild(h('a', { class: 'link', href: state.base + 'sites/' + slug(r.host) + '/badge.svg', text: 'Badge' }));

    var grid = clear($('grid'));
    S.CATEGORIES.forEach(function (c) {
      var fs = shown.filter(function (f) { return f.category === c.id; }).sort(function (a, b) { return S.RANK[b.severity] - S.RANK[a.severity]; });
      var cs = sc.categories[c.id];
      var issues = fs.filter(function (f) { return f.severity !== 'pass'; });
      var top = (issues.length ? issues : fs).slice(0, 3);
      var rest = fs.length - top.length;
      var tile = h('button', { type: 'button', class: 'tile sev-' + cs.worst, onclick: function () { openDetail(c); } },
        h('div', { class: 'tile-head' }, h('h3', { text: c.name }), sevChip(cs.worst, TILE_STATUS[cs.worst])),
        h('div', { class: 'blurb', text: c.blurb }),
        h('ul', null, top.length ? top.map(function (f) { return h('li', null, dot(f.severity), h('span', { text: f.title })); }) : h('li', null, h('span', { class: 'muted', text: 'Nothing to report.' }))),
        h('div', { class: 'more', text: rest > 0 ? '+' + rest + ' more · open details' : 'Open details' }));
      grid.appendChild(tile);
    });

    var recs = clear($('recs'));
    var list = S.recommendations(r.findings, noise).slice(0, 14);
    if (!list.length) recs.appendChild(h('p', { class: 'empty', text: 'Nothing to fix from this scan.' }));
    list.forEach(function (x) {
      recs.appendChild(h('li', null, h('div', { class: 'fix' }, sevChip(x.severity), x.fix),
        h('div', { class: 'why', text: 'Because: ' + x.findings.slice(0, 3).join(' · ') + (x.findings.length > 3 ? ' · +' + (x.findings.length - 3) + ' more' : '') })));
    });
  }

  /* ---------- detail dialog ---------- */
  function table(cols, rows) {
    return h('div', { class: 'table-wrap' }, h('table', null,
      h('thead', null, h('tr', null, cols.map(function (c) { return h('th', { class: c.num ? 'num' : null, text: c.label }); }))),
      h('tbody', null, rows.map(function (row) {
        return h('tr', null, cols.map(function (c) { var val = c.get(row); return h('td', { class: c.num ? 'num' : null }, val == null || val === '' ? '—' : val); }));
      }))));
  }
  function kv(obj) {
    var dl = h('dl', { class: 'kv' });
    Object.keys(obj).forEach(function (k) {
      var val = obj[k];
      if (val == null || val === '' || (Array.isArray(val) && !val.length)) return;
      dl.appendChild(h('dt', { text: k }));
      dl.appendChild(h('dd', { text: Array.isArray(val) ? val.join(', ') : String(val) }));
    });
    return dl;
  }
  function timeline(tl) {
    var W = 860, H = 130, pl = 28, pb = 18, n = tl.length;
    var max = Math.max.apply(null, tl.map(function (b) { return b.first + b.third; }).concat([4]));
    var bw = Math.max(2, Math.min(24, (W - pl) / n - 2));
    var root = svg('svg', { viewBox: '0 0 ' + W + ' ' + H, role: 'img', 'aria-label': 'Requests per second during the watch window' });
    var y = function (v) { return (H - pb) - (v / max) * (H - pb - 6); };
    [0, max].forEach(function (g) {
      root.appendChild(svg('line', { x1: pl, x2: W, y1: y(g), y2: y(g), stroke: cssVar(g ? '--grid' : '--axis'), 'stroke-width': 1 }));
      root.appendChild(svg('text', { x: pl - 6, y: y(g) + 4, 'text-anchor': 'end', 'font-size': 11, fill: cssVar('--ink-3') }, g));
    });
    tl.forEach(function (b, i) {
      var x = pl + i * ((W - pl) / n) + 1;
      var g = svg('g');
      if (b.first) g.appendChild(svg('rect', { x: x, width: bw, y: y(b.first), height: (H - pb) - y(b.first), fill: cssVar('--series-2') }));
      if (b.third) g.appendChild(svg('rect', { x: x, width: bw, y: y(b.first + b.third), height: Math.max(0, y(b.first) - y(b.first + b.third) - (b.first ? 2 : 0)), fill: cssVar('--series-1'), rx: 2 }));
      g.appendChild(svg('rect', { x: x - 1, width: bw + 2, y: 0, height: H - pb, fill: 'transparent' }));
      hover(g, '+' + i + 's · ' + b.third + ' third-party, ' + b.first + ' first-party requests');
      root.appendChild(g);
      if (i % Math.ceil(n / 10) === 0) root.appendChild(svg('text', { x: x + bw / 2, y: H - 4, 'text-anchor': 'middle', 'font-size': 11, fill: cssVar('--ink-3') }, i + 's'));
    });
    return h('div', { class: 'timeline' }, root, h('div', { class: 'legend' },
      h('span', null, h('i', { class: 'lg1' }), 'Third-party'), h('span', null, h('i', { class: 'lg2' }), 'First-party')));
  }

  var DATA_VIEW = {
    transport: function (d) {
      return [h('h3', { text: 'Connection' }), kv({ Protocol: d.protocol, Cipher: d.cipher, ALPN: d.alpn, 'Certificate subject': d.subject, Issuer: d.issuer, 'Valid from': d.validFrom, 'Valid to': d.validTo, 'Days left': d.daysLeft, 'Key size': d.keyBits, 'Accepts TLS 1.0/1.1': d.legacyTls == null ? null : d.legacyTls ? 'yes' : 'no', HSTS: d.hsts, 'Alt names': d.san })];
    },
    dns: function (d) {
      return [h('h3', { text: 'Records' }), kv({ Host: d.host, 'Registrable domain': d.apex, A: d.a, AAAA: d.aaaa, CNAME: d.cname, NS: d.ns, MX: d.mx, SPF: d.spf, DMARC: d.dmarc, CAA: d.caa, DNSSEC: d.dnssec == null ? null : d.dnssec ? 'validated' : 'not enabled', Registered: d.registered, Expires: d.expires, 'Domain age (days)': d.ageDays })];
    },
    headers: function (d) {
      var out = [h('h3', { text: 'Security-relevant response headers' }), kv(d.headers || {})];
      if (d.cookies && d.cookies.length) {
        out.push(h('h3', { text: 'Cookies' }));
        var yn = function (b) { return b ? 'yes' : 'no'; };
        out.push(table([{ label: 'Name', get: function (c) { return c.name; } }, { label: 'Secure', get: function (c) { return yn(c.secure); } }, { label: 'HttpOnly', get: function (c) { return yn(c.httpOnly); } }, { label: 'SameSite', get: function (c) { return c.sameSite || 'not set'; } }], d.cookies));
      }
      return out;
    },
    sbom: function (d) {
      if (!d.components || !d.components.length) return [];
      return [h('h3', { text: 'Software bill of materials (' + d.components.length + ')' }), table([
        { label: 'Component', get: function (c) { return c.name; } }, { label: 'Version', get: function (c) { return c.version || 'unknown'; } },
        { label: 'Latest', get: function (c) { return c.latest; } },
        { label: 'Status', get: function (c) { return c.eol ? sevChip('high', 'End-of-life' + (c.eolDate ? ' ' + c.eolDate : '')) : c.outdated ? sevChip('low', 'Outdated') : c.version ? sevChip('pass', c.latest ? 'Current' : 'No issue known') : null; } },
        { label: 'Type', get: function (c) { return c.type; } }, { label: 'Detected via', get: function (c) { return (c.sources || []).join(', '); } },
      ], d.components)];
    },
    cves: function (d, noise) {
      var list = (d.cves || []).filter(function (v) { return !noise || v.confidence !== 'low'; });
      if (!(d.cves || []).length) return [];
      return [h('h3', { text: 'CVEs the detected versions are susceptible to (' + list.length + (noise && list.length !== d.cves.length ? ' shown, ' + (d.cves.length - list.length) + ' version-only matches hidden' : '') + ')' }), table([
        { label: 'ID', get: function (v) { return /^https:\/\/(nvd\.nist\.gov|osv\.dev)\//.test(v.url) ? h('a', { href: v.url, target: '_blank', rel: 'noopener noreferrer', text: v.id }) : v.id; } },
        { label: 'Component', get: function (v) { return v.component + ' ' + v.version; } },
        { label: 'Severity', get: function (v) { return sevChip(v.severity, SEV_LABEL[v.severity] + (v.score ? ' ' + v.score : '')); } },
        { label: 'Exploited', get: function (v) { return v.kev ? sevChip('critical', 'In the wild') : null; } },
        { label: 'What', get: function (v) { return v.name; } }, { label: 'Fixed in', get: function (v) { return v.fixed; } },
        { label: 'Confidence', get: function (v) { return v.confidence; } }, { label: 'Source', get: function (v) { return v.source; } },
      ], list.slice(0, 300))];
    },
    callouts: function (d) {
      if (!d.hosts || !d.hosts.length) return [];
      return [h('h3', { text: 'Hosts contacted (' + d.hosts.length + ')' }), table([
        { label: 'Host', get: function (x) { return x.host; } }, { label: 'Party', get: function (x) { return x.firstParty ? 'first' : 'third'; } },
        { label: 'Kind', get: function (x) { return x.firstParty ? '—' : x.label; } }, { label: 'Requests', num: true, get: function (x) { return x.requests; } },
        { label: 'Types', get: function (x) { return Object.keys(x.types || {}).join(', '); } }, { label: 'First seen', num: true, get: function (x) { return '+' + (x.firstSeen / 1000).toFixed(1) + 's'; } },
        { label: 'Sent', num: true, get: function (x) { return x.postBytes ? x.postBytes + ' B' : null; } },
        { label: 'Flags', get: function (x) { return [].concat(x.malicious ? ['known malware host'] : [], x.insecure ? ['unencrypted'] : [], x.failed === x.requests ? ['unreachable'] : [], x.flags || []).join('; '); } },
      ], d.hosts.slice(0, 250))];
    },
    ads: function (d) {
      return [h('h3', { text: 'Advertising & tracking' }), kv({ 'Ad networks': d.adNetworks, 'High-risk ad networks': d.riskyAdNetworks, Trackers: d.trackers, 'Session replay': d.sessionReplay, Fingerprinting: d.fingerprinting, 'Pop-ups opened': d.popups, 'Third-party cookies': d.thirdPartyCookies })];
    },
    runtime: function (d) {
      var out = [];
      if (d.timeline) { out.push(h('h3', { text: 'Network activity during the ' + d.windowSeconds + 's watch window' })); out.push(timeline(d.timeline)); }
      if (d.lateHosts && d.lateHosts.length) { out.push(h('h3', { text: 'Hosts first contacted after the page settled' })); out.push(table([{ label: 'Host', get: function (x) { return x.host; } }, { label: 'At', num: true, get: function (x) { return '+' + x.at + 's'; } }, { label: 'Kind', get: function (x) { return x.label; } }], d.lateHosts)); }
      if (d.processes && d.processes.length) {
        out.push(h('h3', { text: 'Process trace (browser process tree while the site was open)' }));
        out.push(table([
          { label: 'PID', num: true, get: function (p) { return p.pid; } }, { label: 'Process', get: function (p) { return p.type + (p.sub ? ' · ' + p.sub : ''); } },
          { label: 'Binary', get: function (p) { return p.exe; } },
          { label: 'Spawned', get: function (p) { return p.baseline ? 'before the site loaded' : '+' + p.firstSeen + 's, by the site'; } },
          { label: 'CPU', num: true, get: function (p) { return p.cpu ? p.cpu.toFixed(2) + ' s' : null; } },
          { label: 'Flag', get: function (p) { return p.foreign ? sevChip('critical', 'Not a browser process') : null; } },
        ], d.processes));
      }
      if (d.events && Object.keys(d.events).length) { out.push(h('h3', { text: 'Sensitive browser APIs used (call counts)' })); out.push(kv(d.events)); }
      if (d.targets && Object.keys(d.targets).length) { out.push(h('h3', { text: 'Execution contexts created' })); out.push(kv(d.targets)); }
      if (d.drift) { out.push(h('h3', { text: 'Changes since the scan of ' + String(d.drift.since).slice(0, 10) })); out.push(kv({ 'New third-party hosts': d.drift.newHosts.length ? d.drift.newHosts : 'none', 'No longer contacted': d.drift.removedHosts.length ? d.drift.removedHosts : 'none' })); }
      return out;
    },
    exposure: function (d) {
      var out = [];
      var hv = d.harvest || {};
      if (hv.routes && hv.routes.length) {
        out.push(h('h3', { text: 'Internal routes named in client-side code (' + hv.routes.length + ')' }));
        out.push(h('p', { class: 'muted', text: 'Harvested from delivered JavaScript, API specs and runtime config for your attack-surface map. The scanner lists them; it does not call them.' }));
        out.push(h('div', { class: 'ev', text: hv.routes.slice(0, 80).join('   ') }));
      }
      if (hv.apiSpecs && hv.apiSpecs.length) { out.push(h('h3', { text: 'Public API specifications' })); out.push(table([{ label: 'Path', get: function (x) { return x.path; } }, { label: 'Endpoints', num: true, get: function (x) { return x.endpoints; } }, { label: 'Title', get: function (x) { return x.title; } }], hv.apiSpecs)); }
      if (hv.sourceMaps && hv.sourceMaps.length) { out.push(h('h3', { text: 'Source maps' })); out.push(table([{ label: 'URL', get: function (x) { return x.url; } }, { label: 'Source files', num: true, get: function (x) { return x.sources; } }, { label: 'Embeds source', get: function (x) { return x.sourcesContent ? sevChip('medium', 'yes') : 'no'; } }], hv.sourceMaps)); }
      if (hv.runtimeConfig && hv.runtimeConfig.length) { out.push(h('p', null, h('strong', { text: 'Runtime config exposed at: ' }), hv.runtimeConfig.map(function (c) { return c.path; }).join(', '))); }
      if (d.calibration) out.push(h('p', { class: 'muted', text: '404 baseline: ' + (d.calibration.soft404 ? 'server returns 200 for unknown paths (soft 404) — probe hits were confirmed by content signature against this baseline.' : 'normal not-found behaviour; statuses ' + (d.calibration.statuses || []).join('/') + '.') }));

      var id = d.identity;
      if (id) {
        out.push(h('h3', { text: 'Identity & authentication (observed, not tested)' }));
        if (id.idps && id.idps.length) out.push(h('p', null, h('strong', { text: 'Identity provider(s): ' }), id.idps.join(', ')));
        if (id.tokens && id.tokens.length) out.push(table([{ label: 'alg', get: function (t) { return t.alg === 'none' ? sevChip('high', 'none') : t.alg; } }, { label: 'Where', get: function (t) { return t.where; } }, { label: 'HttpOnly', get: function (t) { return t.httpOnly ? 'yes' : 'no'; } }, { label: 'Expires', get: function (t) { return t.exp ? new Date(t.exp * 1000).toLocaleDateString() : '—'; } }, { label: 'Token', get: function (t) { return t.masked; } }], id.tokens));
        if (id.oauth && id.oauth.length) out.push(table([{ label: 'Authorize host', get: function (x) { return x.host; } }, { label: 'response_type', get: function (x) { return x.responseType || '—'; } }, { label: 'PKCE', get: function (x) { return x.pkce ? 'yes' : (x.responseType === 'code' ? sevChip('low', 'no') : '—'); } }], id.oauth));
        if (id.cognito) out.push(kv({ 'Amazon Cognito host': id.cognito.host, 'User pool': id.cognito.userPool, 'Client ID': id.cognito.clientId }));
        if (id.registration && id.registration.length) out.push(h('p', null, h('strong', { text: 'Self-registration pages: ' }), id.registration.join(', ')));
      }

      if (d.probes && d.probes.length) {
        out.push(h('h3', { text: 'Active probes (read-only GET requests)' }));
        out.push(table([{ label: 'Path', get: function (p) { return p.path; } }, { label: 'HTTP status', num: true, get: function (p) { return p.status; } }, { label: 'Result', get: function (p) { return p.exposed ? sevChip('critical', 'Exposed') : 'not exposed'; } }], d.probes));
      }
      if (d.notAssessed && d.notAssessed.length) { out.push(h('h3', { text: 'What a remote scan cannot tell you' })); out.push(h('ul', null, d.notAssessed.map(function (t) { return h('li', { text: t }); }))); }
      return out;
    },
  };

  function openDetail(cat) {
    var r = state.report, noise = $('noise').checked;
    var all = r.findings.filter(function (f) { return f.category === cat.id; }).sort(function (a, b) { return S.RANK[b.severity] - S.RANK[a.severity]; });
    var fs = S.visible(all, noise);
    $('detail-title').textContent = cat.name;
    var body = clear($('detail-body'));
    if (noise && fs.length !== all.length) body.appendChild(h('p', { class: 'muted', text: (all.length - fs.length) + ' low-signal findings hidden by noise reduction. Turn the toggle off to see them.' }));
    fs.forEach(function (f) {
      var isNoise = S.isNoise(f);
      body.appendChild(h('div', { class: 'finding' + (isNoise ? ' noise' : '') },
        h('div', { class: 'f-head' }, sevChip(f.severity), h('span', { class: 'f-title', text: f.title }),
          f.severity !== 'pass' ? h('span', { class: 'tag', text: f.confidence + ' confidence' }) : null, isNoise ? h('span', { class: 'tag', text: 'noise' }) : null),
        f.detail ? h('p', { text: f.detail }) : null,
        f.evidence ? h('div', { class: 'ev', text: f.evidence }) : null,
        f.fix ? h('p', { class: 'fixline' }, h('strong', { text: 'Fix: ' }), f.fix) : null,
        f.ai ? h('p', { class: 'muted', text: 'Model triage: ' + f.ai.decision.replace(/_/g, ' ') + (f.ai.reason ? ' — ' + f.ai.reason : '') }) : null));
    });
    if (!fs.length) body.appendChild(h('p', { class: 'empty', text: 'Nothing to report in this category.' }));
    var view = DATA_VIEW[cat.id];
    var data = (r.categories[cat.id] || {}).data || {};
    if (view) append(body, view(data, noise));
    $('detail').showModal();
  }

  /* ---------- info dialogs ---------- */
  function openInfo(title, nodes) {
    $('info-title').textContent = title;
    append(clear($('info-body')), nodes);
    $('info').showModal();
  }
  var OUTCOME = { exposed: ['critical', 'Exposed'], blocked: ['pass', 'Blocked'], reachable: ['low', 'Reachable'], visited: ['info', 'Visited'], absent: ['pass', 'Not present'], error: ['medium', 'Error'] };
  function metaStr(m) { return Object.keys(m || {}).filter(function (k) { return m[k] !== false && m[k] != null && m[k] !== ''; }).map(function (k) { return k + ': ' + m[k]; }).join(', '); }
  function openGraph(g) {
    var s = g.asset.summary, es = g.exploration.summary;
    var chips = h('div', { class: 'counts' }, [
      sevChip('info', s.hosts + ' hosts'), sevChip('info', s.components + ' components'), sevChip('info', s.endpoints + ' endpoints'),
      sevChip('info', s.idps + ' identity providers'), sevChip(es.exposed ? 'high' : 'pass', es.exposed + ' exposed'), sevChip('info', es.paths + ' paths tested')]);
    openInfo('Asset & exploration map', [
      h('p', { text: g.note }),
      chips,
      h('h3', { text: 'Asset graph — discovered infrastructure' }),
      table([{ label: 'Type', get: function (n) { return n.type; } }, { label: 'Asset', get: function (n) { return n.label; } }, { label: 'Notes', get: function (n) { return metaStr(n.meta); } }], g.asset.nodes.slice(0, 250)),
      h('h3', { text: 'Exploration graph — paths tested' }),
      table([{ label: 'Path', get: function (t) { return t.path; } }, { label: 'Method', get: function (t) { return t.method; } }, { label: 'Status', num: true, get: function (t) { return t.status; } }, { label: 'Outcome', get: function (t) { var o = OUTCOME[t.outcome] || ['info', t.outcome]; return sevChip(o[0], o[1]); } }], g.exploration.tested.slice(0, 250)),
    ]);
  }
  function apiBase() { return new URL(state.base, location.href).href; }
  function showApi() {
    if (state.apiMode === 'worker') {
      var base = apiUrl('');
      return openInfo('API', [
        h('p', { text: 'Results are private. The API below requires a signed-in session (it is served by the gated Worker on this origin), so only you can read your scans.' }),
        table([{ label: 'Endpoint', get: function (x) { return h('code', { text: x[0] }); } }, { label: 'Returns', get: function (x) { return x[1]; } }], [
          ['POST ' + base + '/scan', 'Queue a scan: { "url": "example.com" } → { scanId }. Allowlist + rate limit enforced.'],
          ['GET ' + base + '/scan/{scanId}', 'Scan status (queued / done / error).'],
          ['GET ' + base + '/result/{host}', 'Full private report for a scanned host.'],
          ['GET ' + base + '/list', 'Your recent scans.'],
        ]),
        h('p', { class: 'muted', text: 'Only domains on the allowlist can be scanned, and each account is rate-limited. Requests without a valid Clerk session are rejected.' }),
      ]);
    }
    var b = apiBase(), ex = state.report ? slug(state.report.host) : 'example.com';
    var repo = state.repo || 'OWNER/REPO';
    openInfo('API', [
      h('p', { text: 'Every scan is published as static JSON. No key is needed and cross-origin requests are allowed.' }),
      table([{ label: 'Endpoint', get: function (x) { return h('code', { text: x[0] }); } }, { label: 'Returns', get: function (x) { return x[1]; } }], [
        [b + 'index.json', 'All scanned sites with score, counts and verdict'],
        [b + 'sites/{host}/summary.json', 'Score, barometer band, severity counts, speed score'],
        [b + 'sites/{host}/latest.json', 'Full report: findings, call-outs, process trace, CVEs, speed'],
        [b + 'sites/{host}/sbom.json', 'CycloneDX 1.5 SBOM with vulnerabilities'],
        [b + 'sites/{host}/graph.json', 'Asset graph (infrastructure) and exploration graph (tested paths)'],
        [b + 'sites/{host}/history.json', 'Score and third-party hosts across past scans'],
        [b + 'sites/{host}/badge.svg', 'Embeddable barometer badge'],
      ]),
      h('h3', { text: 'Query a result' }), h('pre', { text: 'curl ' + b + 'sites/' + ex + '/summary.json' }),
      h('h3', { text: 'Send a URL from another site or script' }),
      h('p', { text: 'Link to this page with ?url= to open (or request) a report:' }), h('pre', { text: location.origin + location.pathname + '?url=example.com' }),
      h('p', { text: 'Or queue a scan through the GitHub API (needs a token with access to the repository):' }),
      h('pre', { text: 'curl -X POST https://api.github.com/repos/' + repo + '/dispatches \\\n  -H "Authorization: Bearer $GITHUB_TOKEN" \\\n  -d \'{"event_type":"scan","client_payload":{"url":"example.com","spider":5,"observe":30}}\'' }),
      h('h3', { text: 'Bookmarklet' }), h('p', { text: 'Create a bookmark with this address to inspect whatever site you are on:' }),
      h('pre', { text: "javascript:location.href='" + location.origin + location.pathname + "?url='+encodeURIComponent(location.href)" }),
    ]);
  }
  function showAbout() {
    openInfo('How it works', [
      h('p', { text: 'A GitHub Actions runner fetches the site, inspects TLS and DNS, then opens it in a sandboxed headless browser and watches it for the chosen window: every host it calls, every pop-up, download and permission prompt, and every browser process spawned while it runs.' }),
      h('p', { text: 'Detected software becomes an SBOM, which is matched against built-in rules, OSV.dev and the NVD. A small language model can then review the findings and mark likely false positives; it can annotate but never delete findings or dismiss confirmed critical ones.' }),
      h('h3', { text: 'The barometer' }),
      h('p', { text: 'Starts at 100. Each finding subtracts points by severity, scaled by confidence, capped per category. A confirmed critical finding caps the score at 40. Bands: Stormy 0–34, Rain 35–54, Change 55–74, Fair 75–89, Clear 90–100.' }),
      h('h3', { text: 'Reduce noise & false positives' }),
      h('p', { text: 'Hides informational items, low-confidence matches (for example CVEs matched on a version banner alone, which hosts often back-port fixes for) and anything the triage model dismissed, and recalculates the score from what remains.' }),
      h('h3', { text: 'Limits' }),
      h('p', { text: 'A remote scan cannot see server-side processes or prove injection flaws. Active probes for exposed files only run when a repository maintainer starts the scan with that option, for sites they are authorised to test.' }),
    ]);
  }

  /* ---------- loading & requesting scans ---------- */
  function setStatus(nodes) { append(clear($('status')), nodes); }
  function issueUrl(url) {
    var body = 'spider: ' + $('opt-spider').value + '\nobserve: ' + $('opt-observe').value + '\n\nRequested from the safe-web app.';
    return 'https://github.com/' + state.repo + '/issues/new?title=' + encodeURIComponent('scan: ' + url) + '&body=' + encodeURIComponent(body) + '&labels=scan';
  }
  function workerScan(url) {
    var u = parseTarget(url);
    if (!u) return setStatus('Enter a valid website address.');
    setStatus('Requesting scan of ' + u.host + '…');
    clearInterval(state.poll);
    authFetch(apiUrl('/scan'), { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ url: u.href }) })
      .then(function (r) { return r.json().then(function (j) { return { ok: r.ok, body: j }; }); })
      .then(function (res) {
        if (!res.ok) return setStatus((res.body && res.body.error) || 'Scan was not accepted.');
        var id = res.body.scanId;
        setStatus('Scan of ' + u.host + ' queued — this takes a few minutes…');
        var tries = 0;
        state.poll = setInterval(function () {
          if (++tries > 80) { clearInterval(state.poll); return setStatus('Still running. Search ' + u.host + ' again in a moment.'); }
          wStatus(id).then(function (m) {
            if (!m) return;
            if (m.status === 'done') { clearInterval(state.poll); load(u, true); }
            else if (m.status === 'error') { clearInterval(state.poll); setStatus('The scan of ' + u.host + ' failed. Check the workflow run.'); }
          });
        }, 15000);
      }, function () { setStatus('Could not reach the scan service.'); });
  }
  function requestScan(url) {
    if (state.apiMode === 'worker') return workerScan(url);
    if (!state.repo) { setStatus('Scans are queued through GitHub. This preview is not connected to a repository — run: node bin/scan.js ' + url + ' --out site/api'); return; }
    window.open(issueUrl(url), '_blank', 'noopener');
    var u = parseTarget(url);
    var before = state.report && slug(state.report.host) === slug(u.host) ? state.report.finishedAt : null;
    setStatus('Submit the issue that just opened to queue the scan. This page will show the report when it is published (usually 2–4 minutes).');
    clearInterval(state.poll);
    var tries = 0;
    state.poll = setInterval(function () {
      if (++tries > 60) return clearInterval(state.poll);
      getJson(state.base + 'sites/' + slug(u.host) + '/summary.json').then(function (s) {
        if (s && s.finishedAt !== before) { clearInterval(state.poll); load(u, true); }
      });
    }, 20000);
  }
  function load(u, quiet) {
    if (state.apiMode === 'worker') {
      if (!quiet) setStatus('Looking up ' + u.host + '…');
      return wResult(u.host).then(function (rep) {
        if (!rep) {
          state.report = null; $('report').hidden = true;
          setStatus(['No report for ' + u.host + ' yet.', h('button', { type: 'button', class: 'primary', text: 'Scan it', onclick: function () { requestScan(u.href); } })]);
          return;
        }
        state.report = rep; state.history = null;
        setStatus('Report for ' + rep.host + ', scanned ' + ago(rep.finishedAt) + '.');
        render();
        try { history.replaceState(null, '', '?url=' + encodeURIComponent(u.host)); } catch (e) { /* ignore */ }
      });
    }
    var dir = state.base + 'sites/' + slug(u.host) + '/';
    if (!quiet) setStatus('Looking up ' + u.host + '…');
    return Promise.all([getJson(dir + 'latest.json'), getJson(dir + 'history.json')]).then(function (res) {
      if (!res[0]) {
        state.report = null;
        $('report').hidden = true;
        setStatus(['No report for ' + u.host + ' yet.', state.repo
          ? h('button', { type: 'button', class: 'primary', text: 'Request a scan', onclick: function () { requestScan(u.href); } })
          : ' Run: node bin/scan.js ' + u.host + ' --out site/api']);
        return;
      }
      state.report = res[0];
      state.history = res[1];
      setStatus('Report for ' + res[0].host + ', scanned ' + ago(res[0].finishedAt) + '.');
      render();
      try { history.replaceState(null, '', '?url=' + encodeURIComponent(u.host)); } catch (e) { /* file:// */ }
    });
  }

  function renderRecent(index) {
    if (!index || !index.sites || !index.sites.length) return;
    $('recent-wrap').hidden = false;
    var box = clear($('recent'));
    index.sites.slice(0, 24).forEach(function (s) {
      var band = S.band(s.scoreReduced);
      box.appendChild(h('button', { type: 'button', onclick: function () { $('url').value = s.host; load(parseTarget(s.url) || parseTarget(s.host)); window.scrollTo({ top: 0, behavior: 'smooth' }); } },
        h('span', { class: 'h', text: s.host }), h('span', { class: 's', text: s.scoreReduced + ' · ' + band.label })));
    });
  }

  function renderRecentWorker(list) {
    var scans = (list && list.scans) || [];
    if (!scans.length) return;
    $('recent-wrap').hidden = false;
    var box = clear($('recent'));
    scans.slice(0, 24).forEach(function (s) {
      var label = s.status === 'done' && s.score != null ? (s.score + ' · ' + (s.band || S.band(s.score).label)) : (s.status || 'queued');
      box.appendChild(h('button', { type: 'button', onclick: function () { $('url').value = s.host; load(parseTarget(s.host)); window.scrollTo({ top: 0, behavior: 'smooth' }); } },
        h('span', { class: 'h', text: s.host }), h('span', { class: 's', text: label })));
    });
  }

  function init() {
    state.apiMode = auth().mode === 'worker' ? 'worker' : 'static';
    state.api = (auth().api || 'api').replace(/\/$/, '');
    if (state.apiMode !== 'worker') {
      var m = location.hostname.match(/^([a-z0-9-]+)\.github\.io$/i);
      var seg = location.pathname.split('/').filter(Boolean)[0];
      if (m && seg) state.repo = m[1] + '/' + seg;
      getJson('config.json').then(function (c) { if (c && /^[\w.-]+\/[\w.-]+$/.test(c.repo || '')) state.repo = c.repo; });
    }

    var saved = store('safeweb-noise');
    if (saved != null) $('noise').checked = saved === '1';
    $('noise').addEventListener('change', function () { store('safeweb-noise', $('noise').checked ? '1' : '0'); render(); });
    $('scan-form').addEventListener('submit', function (e) {
      e.preventDefault();
      var u = parseTarget($('url').value);
      if (!u) return setStatus('Enter a website address such as example.com.');
      state.apiMode === 'worker' ? requestScan(u.href) : load(u);
    });
    $('open-api').addEventListener('click', showApi);
    $('open-about').addEventListener('click', showAbout);
    document.querySelectorAll('[data-close]').forEach(function (b) { b.addEventListener('click', function () { b.closest('dialog').close(); }); });
    document.querySelectorAll('dialog').forEach(function (d) { d.addEventListener('click', function (e) { if (e.target === d) d.close(); }); });
    window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', render);

    var q = new URLSearchParams(location.search).get('url');
    var u = q && parseTarget(q);
    if (state.apiMode === 'worker') {
      wList().then(renderRecentWorker);
      if (u) { $('url').value = u.host; load(u); }
    } else {
      getJson(state.base + 'index.json').then(function (index) {
        renderRecent(index);
        if (u) { $('url').value = u.host; load(u); }
      });
    }
  }

  var started = false;
  function start() { if (started) return; started = true; init(); }
  window.SafeWebApp = { start: start };
  // Fallback: if no auth layer boots us within a tick (e.g. opened as a plain static file), start in static mode.
  setTimeout(function () { if (!started && (!window.__SAFEWEB_CONFIG || window.__SAFEWEB_CONFIG.mode !== 'private')) start(); }, 60);
})();
